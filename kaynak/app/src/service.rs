//! Windows servisinin giriş noktası.

use sinkid_core::controller::Controller;
use sinkid_core::sys::wide;
use sinkid_core::{divert, setup};
use std::sync::mpsc::{channel, Sender};
use std::sync::OnceLock;
use windows_sys::Win32::System::Services::*;

static STOP: OnceLock<Sender<()>> = OnceLock::new();

pub fn run() {
    let mut name = wide(setup::SERVICE);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: tablo boş girişle biter ve çağrı boyunca yaşar.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    if matches!(code, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
        if let Some(s) = STOP.get() {
            let _ = s.send(());
        }
    }
    0
}

unsafe extern "system" fn main(_: u32, _: *mut windows_sys::core::PWSTR) {
    let (tx, rx) = channel();
    let _ = STOP.set(tx);
    let h = RegisterServiceCtrlHandlerExW(wide(setup::SERVICE).as_ptr(), Some(control), std::ptr::null());
    let report = |state: u32, exit: u32| {
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWin32ExitCode: exit,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: if state == SERVICE_STOP_PENDING { 10_000 } else { 0 },
        };
        SetServiceStatus(h, &s);
    };
    let started = divert::load(&setup::dir()).and_then(|_| Controller::new(false));
    let Ok(c) = started else {
        report(SERVICE_STOPPED, 2); // dosya bulunamadı: servis yöneticisi günlüğe yazar
        return;
    };
    report(SERVICE_RUNNING, 0);
    setup::clean_leftovers();
    c.start();
    let _ = rx.recv();
    report(SERVICE_STOP_PENDING, 0);
    c.stop();
    report(SERVICE_STOPPED, 0);
}
