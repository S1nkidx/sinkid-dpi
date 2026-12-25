//! Küçük Windows yardımcıları.

use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Globalization::IdnToAscii;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::ProcessStatus::{K32EmptyWorkingSet, K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, SetProcessMitigationPolicy, SetThreadPriority, THREAD_PRIORITY_HIGHEST, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_CommonPrograms, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System, SHGetKnownFolderPath};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain([0]).collect()
}

pub fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// Ortam değişkeni yerine Windows'a sorulur; yönetici işlemi değiştirilmiş bir ortamla başlatılmış olabilir.
fn known_folder(id: &GUID) -> PathBuf {
    let mut p = std::ptr::null_mut();
    // SAFETY: başarılıysa p sıfırla biten bir dizedir ve bizim bırakmamız gerekir.
    unsafe {
        assert_eq!(SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p), 0, "klasör bulunamadı");
        let n = (0..).take_while(|i| *p.add(*i) != 0).count();
        let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(p, n)).into();
        CoTaskMemFree(p as _);
        path
    }
}

pub fn program_data() -> PathBuf {
    known_folder(&FOLDERID_ProgramData)
}

pub fn program_files() -> PathBuf {
    known_folder(&FOLDERID_ProgramFiles)
}

pub fn system_dir() -> PathBuf {
    known_folder(&FOLDERID_System)
}

/// Windows araçlarını (System32) pencere açmadan ve kullanıcının ortam değişkenleri olmadan hazırlar.
/// Yönetici olarak çalışırken önemlidir: COR_PROFILER gibi değişkenler araca yabancı kod yükletebilir.
pub fn system_tool(relative: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let dir = system_dir();
    let mut c = std::process::Command::new(dir.join(relative));
    c.env_clear().current_dir(&dir).creation_flags(NO_WINDOW);
    if let Some(root) = dir.parent() {
        c.env("SystemRoot", root).env("windir", root);
    }
    c
}

pub fn common_programs() -> PathBuf {
    known_folder(&FOLDERID_CommonPrograms)
}

pub fn to_ascii_domain(s: &str) -> Option<String> {
    if s.is_ascii() {
        return Some(s.to_string());
    }
    let input: Vec<u16> = s.encode_utf16().collect();
    let mut out = [0u16; 256];
    // SAFETY: uzunluklar tamponlarla uyumlu.
    let n = unsafe { IdnToAscii(0, input.as_ptr(), input.len() as i32, out.as_mut_ptr(), out.len() as i32) };
    (n > 0).then(|| String::from_utf16_lossy(&out[..n as usize]))
}

/// Kapanınca bırakılan çekirdek tutamacı.
pub struct Owned(pub HANDLE);

// SAFETY: çekirdek tutamaçları iş parçacıkları arasında taşınabilir.
unsafe impl Send for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: tutamaç bize ait.
        unsafe { CloseHandle(self.0) };
    }
}

pub struct Security {
    descriptor: PSECURITY_DESCRIPTOR,
}

impl Security {
    pub fn from_sddl(s: &str) -> io::Result<Security> {
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: dize sıfırla biter.
        match unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(s).as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) } {
            0 => Err(last_error()),
            _ => Ok(Security { descriptor }),
        }
    }

    pub fn descriptor(&self) -> PSECURITY_DESCRIPTOR {
        self.descriptor
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.descriptor, bInheritHandle: 0 }
    }
}

impl Drop for Security {
    fn drop(&mut self) {
        // SAFETY: LocalAlloc ile ayrılmıştı.
        unsafe { LocalFree(self.descriptor) };
    }
}

/// Bundan sonra adıyla yüklenen DLL'ler yalnızca Windows klasöründen gelir, programın yanındakiler yok sayılır.
pub fn system_dlls_only() {
    // SAFETY: yalnızca bu işlemin arama sırasını değiştirir.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
}

/// Servis ve yönetici işlemleri için: başka programların bu işleme eski usul eklenti (AppInit, pencere kancası)
/// takmasını ve ağdan ya da düşük yetkili bir yerden gelen DLL'leri Windows'a engelletir. Sonradan kapatılamaz.
/// Arayüzde kullanılmaz: klavye dilleri ve dosya penceresi eklentileri buna dayanabilir.
pub fn harden() -> bool {
    const EXTENSION_POINTS: i32 = 6;
    const IMAGE_LOAD: i32 = 10;
    let set = |kind: i32, flags: u32| {
        // SAFETY: iki ilke de 4 baytlık bir bayrak alanıdır.
        unsafe { SetProcessMitigationPolicy(kind, &flags as *const u32 as _, 4) != 0 }
    };
    let (a, b) = (set(EXTENSION_POINTS, 1), set(IMAGE_LOAD, 0b111));
    a && b
}

/// Çağıran iş parçacığını diğerlerinin önüne alır.
pub fn raise_priority() {
    // SAFETY: kendi iş parçacığımız.
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) };
}

pub fn is_admin() -> bool {
    let mut token = std::ptr::null_mut();
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut n = 0;
    // SAFETY: çıktı boyutu doğru veriliyor.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let token = Owned(token);
        GetTokenInformation(token.0, TokenElevation, &mut e as *mut _ as _, size_of_val(&e) as u32, &mut n) != 0 && e.TokenIsElevated != 0
    }
}

/// Çalışan işlemler: (kimlik, küçük harfle dosya adı).
pub fn processes() -> Vec<(u32, String)> {
    let mut v = vec![];
    // SAFETY: dwSize doldurulmuş durumda.
    unsafe {
        let snap = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.0, &mut e);
        while ok != 0 {
            let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(0);
            v.push((e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..n]).to_lowercase()));
            ok = Process32NextW(snap.0, &mut e);
        }
    }
    v
}

pub fn process_path(pid: u32) -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let mut n = buf.len() as u32;
    // SAFETY: tampon boyutu veriliyor.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let h = Owned(h);
        (QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut n) != 0).then(|| std::ffi::OsString::from_wide(&buf[..n as usize]).into())
    }
}

pub fn kill(pid: u32) {
    // SAFETY: tutamaç denetleniyor.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
        if !h.is_null() {
            let h = Owned(h);
            TerminateProcess(h.0, 1);
            WaitForSingleObject(h.0, 3000);
        }
    }
}

/// İşlem kapanana kadar bekler; açılamıyorsa hemen döner.
pub fn wait_exit(pid: u32) {
    // SAFETY: tutamaç denetleniyor.
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !h.is_null() {
            WaitForSingleObject(Owned(h).0, INFINITE);
        }
    }
}

/// Açılıştan kalan ve artık kullanılmayan belleği Windows'a geri verir.
pub fn trim_memory() {
    // SAFETY: kendi işlemimiz.
    unsafe { K32EmptyWorkingSet(GetCurrentProcess()) };
}

/// Bu işlemin kullandığı fiziksel bellek (MB).
pub fn memory_mb() -> f32 {
    // SAFETY: cb doğru veriliyor.
    unsafe {
        let mut m: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        m.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        K32GetProcessMemoryInfo(GetCurrentProcess(), &mut m, m.cb);
        m.WorkingSetSize as f32 / 1_048_576.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Önlemler geri alınamadığı için ayrı bir işlemde: açıkken sürücü DLL'i, DNS ve Windows araçları çalışmalı.
    #[test]
    fn hardened_process_still_works() {
        let me = std::env::current_exe().unwrap();
        let out = std::process::Command::new(me).args(["--exact", "sys::tests::hardened_child", "--ignored"]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
    }

    #[test]
    #[ignore = "hardened_process_still_works çalıştırır"]
    fn hardened_child() {
        system_dlls_only();
        assert!(harden());
        crate::divert::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/windivert")).unwrap();
        crate::divert::check_filter(crate::engine::MAIN_FILTER).unwrap();
        assert!(crate::dns::Doh::new().unwrap().resolve("example.com", "cloudflare").is_some());
        assert!(system_tool("ipconfig.exe").arg("/all").stdout(std::process::Stdio::null()).status().unwrap().success());
    }
}
