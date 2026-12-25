//! Saatin yanındaki simge. Yalnızca Win32 kullanır; pencereler ayrı işlem olarak açılır.
//! Sol tık kumandayı, sağ tık mini pencereyi açar. Servisteki olayları bildirim olarak gösterir.

use crate::logo::{self, Dot};
use crate::shell;
use sinkid_core::controller::Status;
use sinkid_core::i18n::{self, render, t};
use sinkid_core::setup::{preference, windows_is_light};
use sinkid_core::sys::{trim_memory, wide};
use sinkid_core::{pipe, setup, update};
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_NOSOUND, NIIF_USER, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIN_BALLOONUSERCLICK,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const EVENT: u32 = WM_APP + 1;
const CHANGED: u32 = WM_APP + 2;
const BALLOON: u32 = WM_APP + 3;

const DEAD: u8 = 0;
const OFF: u8 = 1;
const ON: u8 = 2;
const FAILED: u8 = 3;
const PAUSED: u8 = 4;
static STATE: AtomicU8 = AtomicU8::new(DEAD);
static MESSAGE: Mutex<String> = Mutex::new(String::new());
/// Gezgin yeniden başlayınca gelen ileti; simge yeniden eklenmelidir.
static TASKBAR: AtomicU32 = AtomicU32::new(0);

pub fn run() {
    let Some(_one) = shell::single_instance(shell::TRAY_MUTEX) else { return };
    let class = wide(shell::TRAY_CLASS);
    // SAFETY: tek iş parçacıklı, standart Win32 pencere ve ileti döngüsü.
    unsafe {
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(proc);
        wc.hInstance = GetModuleHandleW(std::ptr::null());
        wc.lpszClassName = class.as_ptr();
        RegisterClassW(&wc);
        TASKBAR.store(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()), Ordering::Relaxed);
        let n = std::ptr::null_mut();
        let w = CreateWindowExW(0, class.as_ptr(), class.as_ptr(), 0, 0, 0, 0, 0, n, n, wc.hInstance, n as _);
        if w.is_null() {
            return;
        }
        notify(w, NIM_ADD, None);
        let target = w as usize;
        let _ = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || watch(target));
        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, n, 0, 0) > 0 {
            DispatchMessageW(&m);
        }
        notify(w, NIM_DELETE, None);
    }
}

fn on(name: &str) -> bool {
    preference(name).as_deref() != Some("0")
}

fn watch(window: usize) {
    let post = |m: u32| {
        // SAFETY: pencere işlem boyunca yaşar.
        unsafe { PostMessageW(window as HWND, m, 0, 0) };
    };
    let balloon = |text: String| {
        *MESSAGE.lock().unwrap() = text;
        post(BALLOON);
    };
    let mut look = None;
    let mut event: Option<String> = None;
    let mut next_update = Instant::now() + Duration::from_secs(120);
    loop {
        let st = pipe::ask("STATUS").map(Status::new);
        let s = match &st {
            None => DEAD,
            Some(s) if s.flag("running") => ON,
            Some(s) if s.flag("enabled") && s.get("pause") != "0" => PAUSED,
            Some(s) if s.flag("enabled") => FAILED,
            Some(_) => OFF,
        };
        STATE.store(s, Ordering::Relaxed);
        i18n::load(); // dil pencereden değiştirilmiş olabilir
        let now = Some((s, i18n::current(), windows_is_light(true)));
        if look != now {
            let first = look.is_none();
            look = now;
            post(CHANGED);
            if first {
                trim_memory();
            }
        }
        if let Some(st) = &st {
            let id = st.get("event").to_string();
            let text = render(st.get("event_text"));
            // İlk okumada eski olayı gösterme.
            if event.as_ref().is_some_and(|e| *e != id) && !text.is_empty() && on("Bildirim") {
                balloon(text);
            }
            event = Some(id);
        }
        if update::REPO.is_some() && Instant::now() >= next_update {
            next_update = Instant::now() + Duration::from_secs(24 * 3600);
            if on("Guncelleme") {
                if let Some(v) = update::check() {
                    balloon(i18n::f("update.available", &[&v]));
                }
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn copy_to(out: &mut [u16], text: &str) {
    let room = out.len() - 1;
    for (o, c) in out[..room].iter_mut().zip(text.encode_utf16()) {
        *o = c;
    }
}

unsafe fn notify(w: HWND, action: u32, balloon: Option<&str>) {
    let s = STATE.load(Ordering::Relaxed);
    let mut d: NOTIFYICONDATAW = std::mem::zeroed();
    d.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    d.hWnd = w;
    d.uID = 1;
    d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    d.uCallbackMessage = EVENT;
    let icon = logo::icon(match s {
        ON => Dot::Good,
        FAILED => Dot::Bad,
        _ => Dot::None,
    });
    d.hIcon = icon;
    let tip = match s {
        ON => "head.on",
        OFF => "head.off",
        PAUSED => "head.paused",
        FAILED => "head.failed",
        _ => "head.dead",
    };
    copy_to(&mut d.szTip, &format!("Sinkid DPI: {}", t(tip)));
    if let Some(text) = balloon {
        d.uFlags |= NIF_INFO;
        d.dwInfoFlags = NIIF_USER | NIIF_NOSOUND;
        copy_to(&mut d.szInfoTitle, "Sinkid DPI");
        copy_to(&mut d.szInfo, text);
    }
    Shell_NotifyIconW(action, &d);
    DestroyIcon(icon);
}

fn open(arg: Option<&str>) {
    if let Ok(p) = Command::new(setup::exe()).args(arg).spawn() {
        // SAFETY: tıklamayla gelen öne geçme hakkı yeni pencereye verilir.
        unsafe { AllowSetForegroundWindow(p.id()) };
    }
}

unsafe extern "system" fn proc(w: HWND, m: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match m {
        EVENT if lp as u32 == WM_LBUTTONUP || lp as u32 == NIN_BALLOONUSERCLICK => open(None),
        EVENT if lp as u32 == WM_RBUTTONUP => open(Some("--mini")),
        CHANGED => notify(w, NIM_MODIFY, None),
        BALLOON => {
            let text = MESSAGE.lock().unwrap().clone();
            notify(w, NIM_MODIFY, Some(&text));
        }
        WM_CLOSE => {
            DestroyWindow(w);
        }
        WM_DESTROY => PostQuitMessage(0),
        _ if m != 0 && m == TASKBAR.load(Ordering::Relaxed) => notify(w, NIM_ADD, None),
        _ => return DefWindowProcW(w, m, wp, lp),
    }
    0
}
