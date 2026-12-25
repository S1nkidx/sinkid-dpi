//! Servis ile arayüz arasındaki yerel kanal: 4 bayt uzunluk + UTF-8 metin.

use crate::sys::{last_error, wide, Owned, Security};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::FromRawHandle;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_TERMINATE};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES};

// Testler, bu bilgisayarda çalışan gerçek servisle konuşmasın.
const NAME: &str = if cfg!(test) { r"\\.\pipe\SinkidDPI-test" } else { r"\\.\pipe\SinkidDPI" };
const MAX: usize = 512 * 1024;
/// Okuma + yazma, yeni kanal örneği açma hakkı olmadan.
const CLIENT_ACCESS: u32 = 0x0012_019B;

fn read_text(f: &mut File) -> io::Result<String> {
    let mut n = [0; 4];
    f.read_exact(&mut n)?;
    let n = u32::from_le_bytes(n) as usize;
    if n > MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut b = vec![0; n];
    f.read_exact(&mut b)?;
    String::from_utf8(b).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn write_text(f: &mut File, s: &str) -> io::Result<()> {
    let mut b = (s.len() as u32).to_le_bytes().to_vec();
    b.extend_from_slice(s.as_bytes());
    f.write_all(&b)
}

/// Bağlı istemcilere bakan iş parçacıkları ve okuma/yazma için son anları. Komut işlenirken süre işlemez.
#[derive(Default)]
struct Clients {
    list: Mutex<Vec<Client>>,
    changed: Condvar,
}

struct Client {
    thread: u32,
    handle: Owned,
    deadline: Option<Instant>,
}

impl Clients {
    /// Çağıran iş parçacığını kaydeder.
    fn enter(&self) -> bool {
        // SAFETY: kendi iş parçacığımız; tutamaç denetleniyor.
        let (thread, h) = unsafe { (GetCurrentThreadId(), OpenThread(THREAD_TERMINATE, 0, GetCurrentThreadId())) };
        if h.is_null() {
            return false;
        }
        self.list.lock().unwrap().push(Client { thread, handle: Owned(h), deadline: None });
        self.limit(Some(Instant::now() + IO_LIMIT));
        true
    }

    fn limit(&self, deadline: Option<Instant>) {
        // SAFETY: bağımsız değişkensiz sorgu.
        let me = unsafe { GetCurrentThreadId() };
        if let Some(c) = self.list.lock().unwrap().iter_mut().find(|c| c.thread == me) {
            c.deadline = deadline;
        }
        self.changed.notify_one();
    }

    fn leave(&self) {
        // SAFETY: bağımsız değişkensiz sorgu.
        let me = unsafe { GetCurrentThreadId() };
        self.list.lock().unwrap().retain(|c| c.thread != me);
    }

    /// Süresi dolan okuma ve yazmaları keser; yoksa susan istemciler kanalı doldurabilirdi.
    /// (Bekleyen bir okuma varken DisconnectNamedPipe kendisi kilitlenir, o yüzden kullanılmaz.)
    fn watch(&self) {
        let mut l = self.list.lock().unwrap();
        loop {
            let now = Instant::now();
            for c in l.iter_mut().filter(|c| c.deadline.is_some_and(|d| d <= now)) {
                // SAFETY: tutamaç listede olduğu sürece açıktır.
                unsafe { CancelSynchronousIo(c.handle.0) };
                c.deadline = Some(now + Duration::from_millis(200)); // iki işlem arasına denk geldiyse yeniden
            }
            l = match l.iter().filter_map(|c| c.deadline).min() {
                Some(d) => self.changed.wait_timeout(l, d.saturating_duration_since(Instant::now())).unwrap().0,
                None => self.changed.wait(l).unwrap(),
            };
        }
    }
}
const IO_LIMIT: Duration = Duration::from_secs(5);

/// Kanalın öbür ucundaki program yönetici olarak mı çalışıyor? İsteği okunmuş kanalda çağrılmalıdır.
fn client_is_admin(pipe: usize) -> bool {
    use windows_sys::Win32::Security::{CheckTokenMembership, CreateWellKnownSid, RevertToSelf, WinBuiltinAdministratorsSid};
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    let mut sid = [0u64; 9];
    let mut n = size_of_val(&sid) as u32;
    let mut member = 0;
    // SAFETY: tampon boyutu doğru; kimliğe bürünme aynı blokta geri alınır.
    unsafe {
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), sid.as_mut_ptr() as _, &mut n) == 0 || ImpersonateNamedPipeClient(pipe as _) == 0 {
            return false;
        }
        let ok = CheckTokenMembership(std::ptr::null_mut(), sid.as_mut_ptr() as _, &mut member);
        if RevertToSelf() == 0 {
            std::process::abort(); // başkasının kimliğiyle çalışmayı sürdürmektense dur; Windows yeniden başlatır
        }
        ok != 0 && member != 0
    }
}

/// Komutları süresiz dinler. `handler` isteği ve isteyenin yönetici olup olmadığını söyleyen işlevi alır. Kanal adı başkasındaysa boşalmasını bekler.
pub fn serve(handler: impl Fn(&str, &dyn Fn() -> bool) -> String + Send + Sync + 'static) -> ! {
    let handler = Arc::new(handler);
    // Ağdan erişim yok; oturum açmış yerel kullanıcılar okuyup yazabilir.
    let sddl = format!("D:(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;{CLIENT_ACCESS:#x};;;IU)");
    let security = Security::from_sddl(&sddl).expect("geçerli SDDL");
    let name = wide(NAME);
    let clients = Arc::new(Clients::default());
    let watcher = clients.clone();
    std::thread::spawn(move || watcher.watch());
    let mut first = FILE_FLAG_FIRST_PIPE_INSTANCE;
    loop {
        // SAFETY: ad sıfırla biter, güvenlik tanımı döngü boyunca yaşar.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first,
                PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                &security.attributes(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        first = 0;
        let h = Owned(h);
        // SAFETY: eşzamanlı çalışan kanal.
        let connected = unsafe { ConnectNamedPipe(h.0, std::ptr::null_mut()) } != 0
            || last_error().raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32);
        if !connected || clients.list.lock().unwrap().len() >= 32 {
            continue;
        }
        // SAFETY: sahiplik File'a geçiyor.
        let mut f = unsafe { File::from_raw_handle(h.0) };
        let raw = h.0 as usize;
        std::mem::forget(h);
        let (handler, clients) = (handler.clone(), clients.clone());
        let _ = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || {
            if !clients.enter() {
                return;
            }
            if let Ok(msg) = read_text(&mut f) {
                clients.limit(None);
                let reply = handler(&msg, &|| client_is_admin(raw));
                clients.limit(Some(Instant::now() + IO_LIMIT));
                if write_text(&mut f, &reply).is_ok() {
                    // SAFETY: f hâlâ açık. Karşı taraf okumadan kapatılırsa yanıt kaybolur.
                    unsafe { FlushFileBuffers(raw as _) };
                }
            }
            clients.leave();
        });
    }
}

/// Komut gönderir; dinleyen yoksa None.
pub fn ask(msg: &str) -> Option<String> {
    let start = Instant::now();
    let mut f = loop {
        let r = OpenOptions::new().access_mode(CLIENT_ACCESS).security_qos_flags(SECURITY_IDENTIFICATION).open(NAME);
        match r {
            Ok(f) => break f,
            // Kısa süreliğine boş örnek kalmamış olabilir.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) || e.kind() == io::ErrorKind::NotFound => {
                if start.elapsed() > Duration::from_millis(300) {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            Err(_) => return None,
        }
    };
    write_text(&mut f, msg).ok()?;
    read_text(&mut f).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_many() {
        std::thread::spawn(|| serve(|m, admin| if m == "admin" { admin().to_string() } else { format!("yanıt:{m}") }));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(ask("admin"), Some(crate::sys::is_admin().to_string()));
        let big = "ş".repeat(50_000);
        std::thread::scope(|s| {
            for i in 0..8 {
                let big = &big;
                s.spawn(move || assert_eq!(ask(&format!("{i}{big}")), Some(format!("yanıt:{i}{big}"))));
            }
        });
        // Yarım bağlanıp susan istemciler yeni gelenleri engellememeli.
        let open = || OpenOptions::new().access_mode(CLIENT_ACCESS).open(NAME);
        let mut stuck = vec![];
        let start = Instant::now();
        while stuck.len() < 32 && start.elapsed() < Duration::from_secs(4) {
            match open() {
                Ok(f) => stuck.push(f),
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        assert_eq!(stuck.len(), 32);
        std::thread::sleep(IO_LIMIT + Duration::from_millis(500));
        assert_eq!(ask("x").as_deref(), Some("yanıt:x"));
    }
}
