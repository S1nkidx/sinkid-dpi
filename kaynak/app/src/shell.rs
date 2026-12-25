//! Pencere yeri, tek örnek, yetki yükseltme, pano ve dosya seçimi.

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use sinkid_core::sys::{last_error, wide, wide_path, Owned};
use sinkid_core::{pipe, setup};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use windows_sys::Win32::Foundation::{GlobalFree, ERROR_ALREADY_EXISTS, HWND, POINT, RECT};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Threading::{CreateMutexW, GetExitCodeProcess, OpenMutexW, WaitForSingleObject, INFINITE, SYNCHRONIZATION_SYNCHRONIZE};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OPENFILENAMEW,
};
use windows_sys::Win32::UI::HiDpi::GetDpiForSystem;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON, VK_RBUTTON};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetCursorPos, GetForegroundWindow, GetWindowRect, MessageBoxW, PostMessageW, SetForegroundWindow, SetWindowPos, ShowWindow, SystemParametersInfoW,
    MB_ICONERROR, SPI_GETWORKAREA, SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOWNORMAL, WM_CLOSE,
};

pub const TRAY_MUTEX: &str = r"Local\SinkidDPI.Tepsi";
pub const TRAY_CLASS: &str = "SinkidDPITepsi";
/// Aynı adlı bir Explorer klasörüyle karışmasın diye pencere sınıfıyla aranır.
pub const WINDOW_CLASS: &str = "SinkidDPIPencere";
const WINDOW_MUTEX: &str = r"Local\SinkidDPI.Pencere";
const MARGIN: i32 = 12;

/// İlk örnekse tutamacı döndürür; işlem boyunca saklanmalıdır.
pub fn single_instance(name: &str) -> Option<Owned> {
    // SAFETY: ad sıfırla biter.
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, wide(name).as_ptr());
        let exists = last_error().raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32);
        if h.is_null() {
            return None;
        }
        let h = Owned(h);
        (!exists).then_some(h)
    }
}

/// Pencere zaten açıksa öne getirir. Kapanmakta olan mini pencereyi kısa süre bekler.
/// `replace`: açık olan eski sürümün penceresidir; güncelleme ekranı görünsün diye kapatılır.
pub fn show_existing_window(replace: bool) -> bool {
    for i in 0..if replace { 40 } else { 8 } {
        if let Some(h) = single_instance(WINDOW_MUTEX) {
            std::mem::forget(h); // işlem kapanınca Windows bırakır
            return false;
        }
        if replace && i == 0 {
            close_window(WINDOW_CLASS);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // SAFETY: sınıf adı sıfırla biter.
    unsafe {
        let w = FindWindowW(wide(WINDOW_CLASS).as_ptr(), std::ptr::null());
        if !w.is_null() {
            ShowWindow(w, SW_RESTORE);
            SetForegroundWindow(w);
        }
    }
    true
}

pub fn hwnd(h: &impl HasWindowHandle) -> Option<HWND> {
    match h.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(w) => Some(w.hwnd.get() as HWND),
        _ => None,
    }
}

/// Pencerenin görev çubuğunun üstünde, sağ alt köşedeki yeri: x, y, genişlik, yükseklik (piksel).
pub fn corner((w, h): (f32, f32)) -> (i32, i32, i32, i32) {
    let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    // SAFETY: çıktı yapısı geçerli.
    let scale = unsafe {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut r as *mut _ as _, 0);
        GetDpiForSystem() as f32 / 96.0
    };
    let (w, h) = ((w * scale).round() as i32, (h * scale).round() as i32);
    let h = h.min(r.bottom - r.top - 2 * MARGIN);
    ((r.right - w - MARGIN).max(r.left), (r.bottom - h - MARGIN).max(r.top), w, h)
}

pub fn dock(w: HWND, size: (f32, f32)) {
    let (x, y, cx, cy) = corner(size);
    // SAFETY: kendi penceremiz.
    unsafe { SetWindowPos(w, std::ptr::null_mut(), x, y, cx, cy, SWP_NOZORDER) };
}

pub fn focus(w: HWND) {
    // SAFETY: kendi penceremiz.
    unsafe { SetForegroundWindow(w) };
}

pub fn has_focus(w: HWND) -> bool {
    // SAFETY: bağımsız değişkensiz sorgu.
    unsafe { GetForegroundWindow() == w }
}

/// Son çağrıdan beri fare tuşuna pencerenin dışında basıldı mı?
pub fn clicked_outside(w: HWND) -> bool {
    // SAFETY: çıktı yapıları geçerli.
    unsafe {
        let left = GetAsyncKeyState(VK_LBUTTON as i32);
        let right = GetAsyncKeyState(VK_RBUTTON as i32);
        let mut p = POINT { x: 0, y: 0 };
        let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        let known = GetCursorPos(&mut p) != 0 && GetWindowRect(w, &mut r) != 0;
        let inside = (r.left..r.right).contains(&p.x) && (r.top..r.bottom).contains(&p.y);
        (left != 0 || right != 0) && known && !inside
    }
}

pub fn close_tray() {
    close_window(TRAY_CLASS);
}

fn close_window(class: &str) {
    // SAFETY: sınıf adı sıfırla biter.
    unsafe {
        let w = FindWindowW(wide(class).as_ptr(), std::ptr::null());
        if !w.is_null() {
            PostMessageW(w, WM_CLOSE, 0, 0);
        }
    }
}

pub fn error_box(text: &str) {
    // SAFETY: dizeler sıfırla biter.
    unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide("Sinkid DPI").as_ptr(), MB_ICONERROR) };
}

/// Yalnızca kendi sabit https adreslerimiz için.
pub fn open_url(url: &str) {
    let n = std::ptr::null();
    // SAFETY: dizeler sıfırla biter.
    unsafe { ShellExecuteW(std::ptr::null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), n, n, SW_SHOWNORMAL) };
}

pub fn copy_text(text: &str) -> bool {
    const UNICODE: u32 = 13;
    let data = wide(text);
    // SAFETY: tahsis edilen alan metin kadar; SetClipboardData başarılıysa sahiplik Windows'a geçer.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return false;
        }
        EmptyClipboard();
        let m = GlobalAlloc(GMEM_MOVEABLE, data.len() * 2);
        let p = GlobalLock(m) as *mut u16;
        let mut ok = false;
        if !p.is_null() {
            std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
            GlobalUnlock(m);
            ok = !SetClipboardData(UNICODE, m).is_null();
        }
        if !ok && !m.is_null() {
            GlobalFree(m);
        }
        CloseClipboard();
        ok
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Pick {
    Save,
    Open,
    Program,
}

/// Dosya seçme penceresi. Vazgeçilirse None.
pub fn pick_file(kind: Pick) -> Option<PathBuf> {
    let save = kind == Pick::Save;
    let filter = if kind == Pick::Program { "*.exe\0*.exe\0\0" } else { "Sinkid DPI (*.sinkid)\0*.sinkid\0\0" };
    let filter: Vec<u16> = filter.encode_utf16().collect();
    let ext = wide(if kind == Pick::Program { "exe" } else { "sinkid" });
    let mut buf = [0u16; 1024];
    if save {
        for (o, c) in buf.iter_mut().zip(wide("ayarlar.sinkid")) {
            *o = c;
        }
    }
    // SAFETY: yapı sıfırlanmış, tamponlar çağrı boyunca yaşar.
    let ok = unsafe {
        let mut o: OPENFILENAMEW = std::mem::zeroed();
        o.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        o.lpstrFilter = filter.as_ptr();
        o.lpstrFile = buf.as_mut_ptr();
        o.nMaxFile = buf.len() as u32;
        o.lpstrDefExt = ext.as_ptr();
        o.Flags = OFN_NOCHANGEDIR | if save { OFN_OVERWRITEPROMPT } else { OFN_FILEMUSTEXIST };
        if save { GetSaveFileNameW(&mut o) } else { GetOpenFileNameW(&mut o) }
    };
    let n = buf.iter().position(|c| *c == 0)?;
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..n]).into())
}

pub fn ensure_tray() {
    // SAFETY: ad sıfırla biter.
    let h = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, wide(TRAY_MUTEX).as_ptr()) };
    if h.is_null() {
        let _ = Command::new(setup::exe()).arg("--tray").spawn();
    } else {
        drop(Owned(h));
    }
}

/// Kendini yönetici olarak çalıştırır. `wait` ise başarıyla bitmesini de bekler.
pub fn elevate(args: &str, wait: bool) -> bool {
    std::env::current_exe().is_ok_and(|me| run_as_admin(&me, args, wait))
}

/// Program klasöründeki kurulu sürümü yönetici olarak çalıştırır ve bitmesini bekler.
pub fn elevate_installed(args: &str) -> bool {
    run_as_admin(&setup::exe(), args, true)
}

/// Bu işlem kapanınca kurulu sürümün penceresini açar.
pub fn relaunch() {
    let _ = Command::new(setup::exe()).args(["--after", &std::process::id().to_string()]).spawn();
}

fn run_as_admin(file: &std::path::Path, args: &str, wait: bool) -> bool {
    let (file, verb, args) = (wide_path(file), wide("runas"), wide(args));
    // SAFETY: yapı sıfırlanmış, dizeler çağrı boyunca yaşar.
    unsafe {
        let mut i: SHELLEXECUTEINFOW = std::mem::zeroed();
        i.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        i.fMask = SEE_MASK_NOCLOSEPROCESS;
        i.lpVerb = verb.as_ptr();
        i.lpFile = file.as_ptr();
        i.lpParameters = args.as_ptr();
        i.nShow = SW_HIDE;
        if ShellExecuteExW(&mut i) == 0 {
            return false; // kullanıcı onay vermedi
        }
        if i.hProcess.is_null() {
            return !wait;
        }
        let p = Owned(i.hProcess);
        if !wait {
            return true;
        }
        let mut code = 1;
        WaitForSingleObject(p.0, INFINITE);
        GetExitCodeProcess(p.0, &mut code);
        code == 0
    }
}

/// Yönetici onayıyla kaldırır. Kullanıcıya ait başlangıç kaydını kendi oturumunda da siler:
/// yönetici işlemi başka bir hesapla açılmış olabilir.
pub fn uninstall() -> bool {
    let ok = elevate("--uninstall-now", true);
    if ok {
        let _ = setup::set_autostart(false);
    }
    ok
}

/// Kurulumdan önceki geçici yönetici işlemini başlatır ve yanıt vermesini bekler.
pub fn ensure_trial() -> bool {
    if pipe::ask("STATUS").is_some() {
        return true;
    }
    if !elevate(&format!("--trial {}", std::process::id()), false) {
        return false;
    }
    // Çakışan servisin durması birkaç saniye sürebilir.
    (0..60).any(|_| {
        std::thread::sleep(Duration::from_millis(250));
        pipe::ask("STATUS").is_some()
    })
}
