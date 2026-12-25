//! Tek dosyada dört görev: servis, tepsi simgesi, kumanda penceresi ve kurulum.
#![windows_subsystem = "windows"]

mod gui;
mod logo;
mod service;
mod shell;
mod tray;

use sinkid_core::{controller, i18n, pipe, setup, sys, windns};
use std::process::ExitCode;

fn main() -> ExitCode {
    sys::system_dlls_only();
    i18n::load();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let elevated = ["--service", "--trial", "--update", "--fetch-update", "--install-update", "--set-dns", "--uninstall-now", "--start", "--reset-dns", "--stop-rivals"];
    if args.first().is_some_and(|a| elevated.contains(&a.as_str())) {
        sys::harden();
    }
    let result: Result<(), String> = match args.first().map(String::as_str) {
        Some("--service") => {
            service::run();
            Ok(())
        }
        Some("--tray") => {
            tray::run();
            Ok(())
        }
        // Aşağıdakiler yönetici olarak, arayüz tarafından başlatılır.
        Some("--trial") => controller::run_trial(args.get(1).and_then(|p| p.parse().ok()).unwrap_or(0)),
        Some("--update") => setup::update(false),
        Some("--install-update") => setup::update(true),
        Some("--fetch-update") => setup::fetch_update(args.get(1).map_or("", String::as_str)),
        // Servis bu isteği yalnızca yönetici işleminden kabul eder.
        Some("--set-dns") => match pipe::ask(&format!("SETDNS\n{}", args.get(1).map_or("", String::as_str))).as_deref() {
            Some("ok") => Ok(()),
            Some(e) => Err(e.trim_start_matches("hata=").to_string()),
            None => Err("err.no-reply".into()),
        },
        // Güncellemeden sonra: eski pencere kapanınca yenisi açılır.
        Some("--after") => {
            sys::wait_exit(args.get(1).and_then(|p| p.parse().ok()).unwrap_or(0));
            gui::run(false).map_err(|e| e.to_string())
        }
        Some("--uninstall-now") => setup::uninstall(),
        Some("--start") => setup::start_service(setup::SERVICE),
        Some("--reset-dns") => windns::reset(),
        Some("--stop-rivals") => {
            setup::pause_rivals();
            Ok(())
        }
        // Windows'un "Uygulamalar" listesinden gelir.
        Some("--uninstall") if sys::is_admin() => setup::uninstall(),
        Some("--uninstall") => {
            shell::uninstall();
            Ok(())
        }
        #[cfg(feature = "shots")]
        Some("--shots") => {
            i18n::use_code(&args[2]);
            gui::shots(std::path::Path::new(&args[1]), args.get(3).is_none_or(|t| t != "acik")).map_err(|e| e.to_string())
        }
        Some("--mini") => gui::run(true).map_err(|e| e.to_string()),
        _ => gui::run(false).map_err(|e| e.to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            shell::error_box(&i18n::render(&e));
            ExitCode::FAILURE
        }
    }
}
