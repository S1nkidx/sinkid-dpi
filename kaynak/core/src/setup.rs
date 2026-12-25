//! Kurulum, kaldırma ve çakışan programların yönetimi. Değiştiren her şey yönetici olarak çalışır.

use crate::config::Config;
use crate::i18n::{self, msg};
use crate::sys::{self, last_error, wide, wide_path, Security};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST};
use windows_sys::Win32::Security::{
    SetFileSecurityW, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Registry::{
    RegDeleteKeyValueW, RegDeleteTreeW, RegGetValueW, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Services::*;

pub const SERVICE: &str = "SinkidDPI";
pub const EXE: &str = "Sinkid DPI.exe";
const TITLE: &str = "Sinkid DPI";
const ARP: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sinkid DPI";
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const USER: &str = r"Software\Sinkid DPI";
/// Yerine yenisi konmuş eski program; açık pencere onu kullanırken silinemez.
const OLD_EXE: &str = "Sinkid DPI.eski.exe";
/// İndirilip imzası doğrulanmış yeni sürüm. Klasöre yalnızca yöneticiler yazabilir.
const NEW_EXE: &str = "Sinkid DPI.yeni.exe";
const PAUSED: &str = "DurdurulanServisler";
const RIVAL_SERVICES: [&str; 6] = ["GoodbyeDPI", "zapret", "zapret2", "winws1", "winws2", "KarasuDPI"];
const RIVAL_PROCESSES: [&str; 3] = ["goodbyedpi.exe", "winws.exe", "winws2.exe"];

static DLL: &[u8] = include_bytes!("../../assets/windivert/WinDivert.dll");
static DRIVER: &[u8] = include_bytes!("../../assets/windivert/WinDivert64.sys");

type Res<T = ()> = Result<T, String>;

/// Son Windows hatasını içeren mesaj.
fn win(key: &str) -> String {
    msg(key, &[&last_error().to_string()])
}

pub fn dir() -> PathBuf {
    sys::program_files().join(TITLE)
}

pub fn exe() -> PathBuf {
    dir().join(EXE)
}

fn shortcut() -> PathBuf {
    sys::common_programs().join("Sinkid DPI.lnk")
}

pub fn installed() -> bool {
    exe().exists() && service_state(SERVICE).is_some()
}

/// Bu dosya, kurulu olandan farklı ve ondan eski olmayan bir sürüm mü?
pub fn is_newer_build() -> bool {
    let Ok(me) = std::env::current_exe() else { return false };
    let installed = get_text(HKEY_LOCAL_MACHINE, ARP, "DisplayVersion").and_then(|v| crate::update::parse(&v));
    me != exe() && installed <= crate::update::parse(env!("CARGO_PKG_VERSION")) && std::fs::read(me).ok() != std::fs::read(exe()).ok()
}

static PINNED: OnceLock<std::fs::File> = OnceLock::new();

/// Yönetici işlemi başlar başlamaz kendi dosyasını kilitler: kurulana kadar başkası değiştiremez.
pub fn pin_exe() -> Res {
    const SHARE_READ: u32 = 1;
    let f = std::env::current_exe().and_then(|p| std::fs::OpenOptions::new().read(true).share_mode(SHARE_READ).open(p));
    let _ = PINNED.set(f.map_err(|e| e.to_string())?);
    Ok(())
}

fn own_bytes() -> Res<Vec<u8>> {
    let mut f = PINNED.get().ok_or("dosya kilitlenmedi")?;
    let mut v = vec![];
    f.seek(SeekFrom::Start(0)).and_then(|_| f.read_to_end(&mut v)).map_err(|e| e.to_string())?;
    Ok(v)
}

/// WinDivert dosyalarını yalnızca yöneticilerin yazabildiği program klasörüne çıkarır.
pub fn unpack() -> Res<PathBuf> {
    let d = dir();
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    for (name, data) in [("WinDivert.dll", DLL), ("WinDivert64.sys", DRIVER)] {
        write_if_changed(&d.join(name), data)?;
    }
    Ok(d)
}

fn write_if_changed(path: &Path, data: &[u8]) -> Res {
    // Sürücü yüklüyken dosyası kilitlidir; aynıysa yazmaya gerek yok.
    if std::fs::read(path).is_ok_and(|old| old == data) {
        return Ok(());
    }
    let mut tries = 0;
    while let Err(e) = std::fs::write(path, data) {
        tries += 1;
        if tries > 10 {
            return Err(format!("{}: {e}", path.display()));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

/// Çalışan dosya silinemez ama adı değiştirilebilir. Yazılamazsa eskisi yerine konur.
fn replace_exe(data: &[u8]) -> Res {
    let (path, old) = (exe(), dir().join(OLD_EXE));
    if std::fs::read(&path).is_ok_and(|now| now == data) {
        return Ok(());
    }
    let _ = std::fs::remove_file(&old);
    let had = path.exists();
    if had {
        std::fs::rename(&path, &old).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Err(e) = write_if_changed(&path, data) {
        if had {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::rename(&old, &path);
        }
        return Err(e);
    }
    let _ = std::fs::remove_file(&old); // açık pencere kullanıyorsa servis sonra siler
    Ok(())
}

/// Servis açılışında: önceki güncellemeden kalanlar.
pub fn clean_leftovers() {
    for f in [OLD_EXE, NEW_EXE] {
        let _ = std::fs::remove_file(dir().join(f));
    }
}

/// `keep_ui`: güncellemeyi başlatan kurulu pencere açık kalsın ve sonucu göstersin.
pub fn install(c: &Config, keep_ui: bool) -> Res {
    stop_service(SERVICE)?;
    if !keep_ui {
        close_installed_ui();
    }
    unpack()?;
    replace_exe(&own_bytes()?)?;
    prepare_data_dir()?;
    c.save().map_err(|e| e.to_string())?;
    create_service()?;

    let text = |k: &str, v: &str| set_text(HKEY_LOCAL_MACHINE, ARP, k, v);
    text("DisplayName", TITLE)?;
    text("DisplayVersion", env!("CARGO_PKG_VERSION"))?;
    text("DisplayIcon", &exe().to_string_lossy())?;
    text("Publisher", "Sinkid")?;
    text("InstallLocation", &dir().to_string_lossy())?;
    text("UninstallString", &format!("\"{}\" --uninstall", exe().display()))?;
    set_number(HKEY_LOCAL_MACHINE, ARP, "NoModify", 1)?;
    set_number(HKEY_LOCAL_MACHINE, ARP, "NoRepair", 1)?;

    // Bilgisayar yeniden açılınca çakışmasınlar.
    let mut paused: Vec<String> = paused_list();
    for s in RIVAL_SERVICES {
        if start_type(s) == Some(SERVICE_AUTO_START) {
            set_start_type(s, SERVICE_DEMAND_START)?;
            if !paused.iter().any(|p| p == s) {
                paused.push(s.into());
            }
        }
    }
    text(PAUSED, &paused.join(" "))?;
    create_shortcut(&shortcut(), &exe())?;
    start_service(SERVICE)
}

/// Kurulu sürümü bu dosyayla değiştirir, ayarlar kalır.
pub fn update(keep_ui: bool) -> Res {
    pin_exe()?;
    pause_rivals();
    install(&Config::load(), keep_ui).inspect_err(|_| {
        let _ = start_service(SERVICE); // güncellenemediyse eski sürüm çalışmaya devam etsin
    })
}

/// Kurulu program yönetici olarak: yeni sürümü indirir, imzasını doğrular ve onu çalıştırarak kurar.
/// Dosya yalnızca yöneticilerin yazabildiği klasörden geçer; doğrulamadan sonra değiştirilemez.
pub fn fetch_update(version: &str) -> Res {
    if !installed() || std::env::current_exe().ok().as_deref() != Some(exe().as_path()) {
        return Err(msg("err.fetch", &[]));
    }
    let data = crate::update::download(version).ok_or_else(|| msg("err.fetch", &[]))?;
    let new = dir().join(NEW_EXE);
    let _ = std::fs::remove_file(&new);
    std::fs::write(&new, &data).map_err(|e| format!("{}: {e}", new.display()))?;
    let ok = std::process::Command::new(&new).arg("--install-update").current_dir(sys::system_dir()).status().is_ok_and(|s| s.success());
    let _ = std::fs::remove_file(&new);
    if ok { Ok(()) } else { Err(msg("err.update", &[])) }
}

pub fn uninstall() -> Res {
    stop_service(SERVICE)?;
    close_installed_ui();
    if service_state(SERVICE).is_some() {
        let s = open_service(SERVICE, SERVICE_ALL_ACCESS)?;
        // SAFETY: açık tutamaç.
        if unsafe { DeleteService(s.0) } == 0 {
            return Err(win("err.svc-delete"));
        }
    }
    stop_our_driver();
    for s in paused_list() {
        if RIVAL_SERVICES.contains(&s.as_str()) && service_state(&s).is_some() {
            // Eski program bu arada silinmiş olabilir; kaldırma yarıda kalmasın.
            let _ = set_start_type(&s, SERVICE_AUTO_START);
            let _ = start_service(&s);
        }
    }
    // SAFETY: dizeler sıfırla biter.
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(ARP).as_ptr()) };
    let _ = set_autostart(false);
    // SAFETY: dizeler sıfırla biter.
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(USER).as_ptr()) };
    let _ = std::fs::remove_file(shortcut());
    let _ = std::fs::remove_file(Config::dir().join("ayarlar.txt"));
    let _ = std::fs::remove_file(Config::dir().join("ayarlar.tmp"));
    let _ = std::fs::remove_dir(Config::dir());

    remove_files()
}

/// Sürücü bizim klasörümüzden yüklendiyse boşaltır; yoksa dosyası silinemez. Başkasınınkine dokunmaz.
pub fn stop_our_driver() {
    let ours = dir().to_string_lossy().to_lowercase();
    if service_path("WinDivert").is_some_and(|p| p.to_lowercase().contains(&ours)) {
        let _ = stop_service("WinDivert");
    }
}

/// Çalışan exe kendini ve yüklü DLL'i silemez; işlem kapandıktan sonra yalnızca kendi dosyalarımız silinir.
pub fn remove_files() -> Res {
    let del: Vec<String> = [EXE, OLD_EXE, NEW_EXE, "WinDivert.dll", "WinDivert64.sys"].iter().map(|f| format!("del /f /q \"{}\"", dir().join(f).display())).collect();
    let line = format!("/d /c \"ping -n 4 127.0.0.1 >nul & {} & rd \"{}\"\"", del.join(" & "), dir().display());
    sys::system_tool("cmd.exe")
        .raw_arg(line)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Ayarları yalnızca servis ve yöneticiler okuyup yazabilir; bilgisayarın diğer kullanıcıları göremez.
fn prepare_data_dir() -> Res {
    let d = Config::dir();
    // Klasör yerine başka yere yönlendiren bir bağlantı konmuş olabilir.
    if std::fs::symlink_metadata(&d).is_ok_and(|m| m.file_type().is_symlink()) {
        std::fs::remove_dir(&d).map_err(|e| e.to_string())?;
    }
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    let s = Security::from_sddl("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").map_err(|e| e.to_string())?;
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: yol sıfırla biter, tanım geçerli.
    match unsafe { SetFileSecurityW(wide_path(&d).as_ptr(), what, s.descriptor()) } {
        0 => return Err(win("err.data-dir")),
        _ => {}
    }
    // Klasörü kurulumdan önce başkası açıp içine kendi yazabildiği dosyalar koymuş olabilir. Onların izni
    // değişmez ve servis yazarken aynı dosyayı kullanırdı. (ayarlar.txt zaten yenisiyle değiştirilir.)
    match std::fs::remove_file(d.join("ayarlar.tmp")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(msg("err.data-dir", &[&e.to_string()])),
        _ => Ok(()),
    }
}

fn create_shortcut(link: &Path, target: &Path) -> Res {
    let q = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$l=(New-Object -ComObject WScript.Shell).CreateShortcut('{}');$l.TargetPath='{}';$l.WorkingDirectory='{}';$l.Save()",
        q(link),
        q(target),
        q(target.parent().unwrap_or(target))
    );
    let ok = sys::system_tool(r"WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .is_ok_and(|s| s.success());
    if ok { Ok(()) } else { Err(msg("err.shortcut", &[])) }
}

fn close_installed_ui() {
    let target = exe();
    for (pid, name) in sys::processes() {
        if pid != std::process::id() && name == EXE.to_lowercase() && sys::process_path(pid).is_some_and(|p| p == target) {
            sys::kill(pid);
        }
    }
}

// ---- Çakışan programlar ----

/// Aynı paketlere dokunan, şu an çalışan başka program.
pub fn rival() -> Option<String> {
    let service = RIVAL_SERVICES.iter().find(|s| service_state(s) == Some(SERVICE_RUNNING)).map(|s| s.to_string());
    service.or_else(|| sys::processes().into_iter().map(|p| p.1).find(|n| RIVAL_PROCESSES.contains(&n.as_str())).map(|n| n.trim_end_matches(".exe").into()))
}

/// Çakışanları durdurur; durdurulan servisleri döndürür.
pub fn pause_rivals() -> Vec<String> {
    let mut v = vec![];
    for s in RIVAL_SERVICES {
        if service_state(s) == Some(SERVICE_RUNNING) && stop_service(s).is_ok() {
            v.push(s.to_string());
        }
    }
    for (pid, name) in sys::processes() {
        if RIVAL_PROCESSES.contains(&name.as_str()) {
            sys::kill(pid);
        }
    }
    v
}

pub fn resume_rivals(list: &[String]) {
    for s in list {
        let _ = start_service(s);
    }
}

fn paused_list() -> Vec<String> {
    get_text(HKEY_LOCAL_MACHINE, ARP, PAUSED).unwrap_or_default().split_whitespace().map(String::from).collect()
}

// ---- Servisler ----

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: tutamaç bize ait.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> Res<Sc> {
    // SAFETY: yerel bilgisayar, varsayılan veritabanı.
    let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if h.is_null() { Err(win("err.svc-manager")) } else { Ok(Sc(h)) }
}

fn open_service(name: &str, access: u32) -> Res<Sc> {
    let m = manager(SC_MANAGER_CONNECT)?;
    // SAFETY: ad sıfırla biter.
    let h = unsafe { OpenServiceW(m.0, wide(name).as_ptr(), access) };
    if h.is_null() { Err(format!("{name}: {}", last_error())) } else { Ok(Sc(h)) }
}

fn query(s: &Sc) -> Option<u32> {
    // SAFETY: çıktı yapısı geçerli.
    unsafe {
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        (QueryServiceStatus(s.0, &mut st) != 0).then_some(st.dwCurrentState)
    }
}

/// None: servis yok.
pub fn service_state(name: &str) -> Option<u32> {
    query(&open_service(name, SERVICE_QUERY_STATUS).ok()?)
}

fn wait_state(s: &Sc, want: u32, name: &str) -> Res {
    let t = Instant::now();
    while query(s) != Some(want) {
        if t.elapsed() > Duration::from_secs(20) {
            return Err(msg("err.svc-timeout", &[name]));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Ok(())
}

pub fn start_service(name: &str) -> Res {
    let s = open_service(name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    // SAFETY: bağımsız değişken yok.
    if unsafe { StartServiceW(s.0, 0, std::ptr::null()) } == 0 && last_error().raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
        return Err(msg("err.svc-start", &[name, &last_error().to_string()]));
    }
    wait_state(&s, SERVICE_RUNNING, name)
}

fn stop_service(name: &str) -> Res {
    let s = match open_service(name, SERVICE_STOP | SERVICE_QUERY_STATUS) {
        Ok(s) => s,
        Err(_) if last_error().raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => return Ok(()),
        Err(e) => return if service_state(name).is_none() { Ok(()) } else { Err(e) },
    };
    if query(&s) == Some(SERVICE_STOPPED) {
        return Ok(());
    }
    // SAFETY: çıktı yapısı geçerli.
    unsafe {
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        ControlService(s.0, SERVICE_CONTROL_STOP, &mut st);
    }
    wait_state(&s, SERVICE_STOPPED, name)
}

fn with_service_config<T>(name: &str, read: impl FnOnce(&QUERY_SERVICE_CONFIGW) -> T) -> Option<T> {
    let s = open_service(name, SERVICE_QUERY_CONFIG).ok()?;
    let mut buf = vec![0u64; 1024];
    let mut need = 0;
    // SAFETY: tampon hizalı ve boyutu doğru; yapı yalnızca tampon yaşarken okunur.
    unsafe {
        let p = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
        (QueryServiceConfigW(s.0, p, 8192, &mut need) != 0).then(|| read(&*p))
    }
}

fn start_type(name: &str) -> Option<u32> {
    with_service_config(name, |c| c.dwStartType)
}

fn service_path(name: &str) -> Option<String> {
    with_service_config(name, |c| {
        // SAFETY: Windows sıfırla biten bir dize verir.
        unsafe {
            let n = (0..).take_while(|i| *c.lpBinaryPathName.add(*i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(c.lpBinaryPathName, n))
        }
    })
}

fn set_start_type(name: &str, kind: u32) -> Res {
    let s = open_service(name, SERVICE_CHANGE_CONFIG)?;
    let n = std::ptr::null();
    // SAFETY: boş işaretçiler "değiştirme" demektir.
    match unsafe { ChangeServiceConfigW(s.0, SERVICE_NO_CHANGE, kind, SERVICE_NO_CHANGE, n, n, std::ptr::null_mut(), n, n, n, n) } {
        0 => Err(format!("{name}: {}", last_error())),
        _ => Ok(()),
    }
}

fn create_service() -> Res {
    let bin = wide(&format!("\"{}\" --service", exe().display()));
    let n = std::ptr::null();
    if service_state(SERVICE).is_none() {
        let m = manager(SC_MANAGER_CREATE_SERVICE)?;
        // SAFETY: dizeler çağrı boyunca yaşar.
        let h = unsafe {
            CreateServiceW(
                m.0,
                wide(SERVICE).as_ptr(),
                wide(TITLE).as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin.as_ptr(),
                n,
                std::ptr::null_mut(),
                n,
                n, // LocalSystem
                n,
            )
        };
        if h.is_null() {
            return Err(win("err.svc-create"));
        }
        drop(Sc(h));
    }
    let s = open_service(SERVICE, SERVICE_ALL_ACCESS)?;
    let mut text = wide(&i18n::t("svc.info"));
    let desc = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
    let act = |ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms };
    let mut acts = [act(2000), act(10_000), act(60_000)];
    let fail = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: 3,
        lpsaActions: acts.as_mut_ptr(),
    };
    // SAFETY: yapılar çağrı boyunca yaşar.
    unsafe {
        if ChangeServiceConfigW(s.0, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, bin.as_ptr(), n, std::ptr::null_mut(), n, n, n, n) == 0 {
            return Err(win("err.svc-config"));
        }
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, &desc as *const _ as _);
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, &fail as *const _ as _);
    }
    Ok(())
}

// ---- Kayıt defteri ----

fn reg(code: u32) -> Res {
    if code == 0 { Ok(()) } else { Err(msg("err.registry", &[&std::io::Error::from_raw_os_error(code as i32).to_string()])) }
}

fn set_text(root: HKEY, key: &str, name: &str, v: &str) -> Res {
    let v = wide(v);
    // SAFETY: uzunluk bayt cinsinden, sonlandırıcı dahil.
    reg(unsafe { RegSetKeyValueW(root, wide(key).as_ptr(), wide(name).as_ptr(), REG_SZ, v.as_ptr() as _, v.len() as u32 * 2) })
}

fn set_number(root: HKEY, key: &str, name: &str, v: u32) -> Res {
    // SAFETY: 4 baytlık değer.
    reg(unsafe { RegSetKeyValueW(root, wide(key).as_ptr(), wide(name).as_ptr(), REG_DWORD, &v as *const u32 as _, 4) })
}

fn get_text(root: HKEY, key: &str, name: &str) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut n = size_of_val(&buf) as u32;
    // SAFETY: tampon boyutu bayt cinsinden.
    let r = unsafe { RegGetValueW(root, wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr() as _, &mut n) };
    (r == 0).then(|| String::from_utf16_lossy(&buf[..(n as usize / 2).saturating_sub(1)]))
}

/// Kullanıcıya özel arayüz tercihi: "Dil", "Tema", "Bildirim", "Guncelleme".
pub fn preference(name: &str) -> Option<String> {
    get_text(HKEY_CURRENT_USER, USER, name)
}

pub fn set_preference(name: &str, value: &str) -> Res {
    set_text(HKEY_CURRENT_USER, USER, name, value)
}

pub fn windows_build() -> String {
    get_text(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild").unwrap_or_default()
}

/// Windows'un açık tema ayarı. `system` görev çubuğunu, değilse uygulamaları sorar.
pub fn windows_is_light(system: bool) -> bool {
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let name = wide(if system { "SystemUsesLightTheme" } else { "AppsUseLightTheme" });
    let (mut v, mut n) = (0u32, 4u32);
    // SAFETY: 4 baytlık çıktı.
    unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), &mut v as *mut u32 as _, &mut n) };
    v == 1
}

pub fn autostart() -> bool {
    get_text(HKEY_CURRENT_USER, RUN, TITLE).is_some()
}

pub fn set_autostart(on: bool) -> Res {
    if on {
        return set_text(HKEY_CURRENT_USER, RUN, TITLE, &format!("\"{}\" --tray", exe().display()));
    }
    // SAFETY: dizeler sıfırla biter.
    match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(RUN).as_ptr(), wide(TITLE).as_ptr()) } {
        2 => Ok(()), // zaten yok
        r => reg(r),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_without_user_environment() {
        let d = std::env::temp_dir();
        let link = d.join(format!("sinkid 'test {}.lnk", std::process::id())); // tırnak ve boşluk da sınansın
        create_shortcut(&link, &sys::system_dir().join("notepad.exe")).unwrap();
        assert!(std::fs::metadata(&link).unwrap().len() > 100);
        std::fs::remove_file(link).unwrap();
    }

    #[test]
    fn reads_services_without_admin() {
        assert!(service_state("Dnscache").is_some());
        assert_eq!(service_state("boyle-bir-servis-yok"), None);
        assert!(start_type("Dnscache").is_some());
        assert!(service_path("Dnscache").unwrap().to_lowercase().contains("svchost"));
        assert!(sys::processes().iter().any(|p| p.0 == std::process::id()));
        assert!(!sys::program_files().as_os_str().is_empty());
    }
}
