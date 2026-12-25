//! WinDivert.dll bağlantısı. DLL çalışma anında, yalnızca verilen klasörden yüklenir.

use crate::i18n::msg;
use crate::sys::{last_error, wide_path};
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::Path;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH};

/// WINDIVERT_ADDRESS (80 bayt).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Addr {
    time: i64,
    bits: u32,
    reserved: u32,
    data: [u64; 8],
}

const OUTBOUND: u32 = 1 << 17;
const CHECKSUMS: u32 = 7 << 21;

impl Addr {
    pub fn zero() -> Addr {
        Addr { time: 0, bits: 0, reserved: 0, data: [0; 8] }
    }

    pub fn outbound(&self) -> bool {
        self.bits & OUTBOUND != 0
    }

    pub fn set_inbound(&mut self) {
        self.bits &= !OUTBOUND;
    }

    /// Sürücüye "checksum'lara dokunma" der.
    pub fn seal_checksums(&mut self) {
        self.bits |= CHECKSUMS;
    }
}

type Raw = *mut c_void;

struct Api {
    open: unsafe extern "C" fn(*const c_char, i32, i16, u64) -> Raw,
    recv: unsafe extern "C" fn(Raw, *mut u8, u32, *mut u32, *mut Addr) -> i32,
    send: unsafe extern "C" fn(Raw, *const u8, u32, *mut u32, *const Addr) -> i32,
    shutdown: unsafe extern "C" fn(Raw, i32) -> i32,
    close: unsafe extern "C" fn(Raw) -> i32,
    checksums: unsafe extern "C" fn(*mut u8, u32, *mut Addr, u64) -> i32,
    compile: unsafe extern "C" fn(*const c_char, i32, *mut c_char, u32, *mut *const c_char, *mut u32) -> i32,
}

static API: OnceLock<Api> = OnceLock::new();

/// DLL'i yükler. Klasörü yalnızca yöneticiler yazabilmelidir.
pub fn load(dir: &Path) -> Result<(), String> {
    if API.get().is_some() {
        return Ok(());
    }
    let path = wide_path(&dir.join("WinDivert.dll"));
    // SAFETY: path sıfırla biter; işlev imzaları WinDivert 2.2 başlık dosyasıyla aynıdır.
    let api = unsafe {
        let lib = LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
        if lib.is_null() {
            return Err(msg("err.dll", &[&last_error().to_string()]));
        }
        macro_rules! f {
            ($n:literal) => {
                std::mem::transmute(GetProcAddress(lib, concat!($n, "\0").as_ptr()).ok_or_else(|| msg("err.dll", &[$n]))?)
            };
        }
        Api {
            open: f!("WinDivertOpen"),
            recv: f!("WinDivertRecv"),
            send: f!("WinDivertSend"),
            shutdown: f!("WinDivertShutdown"),
            close: f!("WinDivertClose"),
            checksums: f!("WinDivertHelperCalcChecksums"),
            compile: f!("WinDivertHelperCompileFilter"),
        }
    };
    let _ = API.set(api);
    Ok(())
}

fn api() -> &'static Api {
    API.get().expect("önce divert::load çağrılmalı")
}

pub fn checksums(packet: &mut [u8], a: &mut Addr) {
    // SAFETY: dilim ve adres geçerli.
    unsafe { (api().checksums)(packet.as_mut_ptr(), packet.len() as u32, a, 0) };
}

pub fn check_filter(filter: &str) -> Result<(), String> {
    let f = CString::new(filter).unwrap();
    let (mut err, mut pos) = (std::ptr::null(), 0);
    // SAFETY: nesne istenmiyor; hata metni DLL içindeki sabit bir dizedir.
    unsafe {
        if (api().compile)(f.as_ptr(), 0, std::ptr::null_mut(), 0, &mut err, &mut pos) != 0 {
            return Ok(());
        }
        Err(format!("{} (konum {pos})", CStr::from_ptr(err).to_string_lossy()))
    }
}

pub struct Handle(Raw);

// SAFETY: WinDivert tutamaçları birden çok iş parçacığından kullanılabilir.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn open(filter: &str, priority: i16) -> Result<Handle, u32> {
        let f = CString::new(filter).unwrap();
        // SAFETY: filtre sıfırla biter.
        let h = unsafe { (api().open)(f.as_ptr(), 0, priority, 0) };
        if h == INVALID_HANDLE_VALUE { Err(last_error().raw_os_error().unwrap_or(0) as u32) } else { Ok(Handle(h)) }
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, Addr), u32> {
        let (mut n, mut a) = (0, Addr::zero());
        // SAFETY: tampon ve çıktılar çağrı boyunca geçerli.
        match unsafe { (api().recv)(self.0, buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut a) } {
            0 => Err(last_error().raw_os_error().unwrap_or(0) as u32),
            _ => Ok((n as usize, a)),
        }
    }

    pub fn send(&self, packet: &[u8], a: &Addr) {
        // SAFETY: dilim geçerli. Gönderilemeyen paketi TCP zaten yeniden yollar.
        unsafe { (api().send)(self.0, packet.as_ptr(), packet.len() as u32, std::ptr::null_mut(), a) };
    }

    /// Bekleyen recv çağrısını sonlandırır.
    pub fn shutdown(&self) {
        // SAFETY: tutamaç açık.
        unsafe { (api().shutdown)(self.0, 3) };
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: tutamaç bize ait ve bir kez kapatılıyor.
        unsafe { (api().close)(self.0) };
    }
}
