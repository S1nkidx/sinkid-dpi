//! Kumanda penceresi ve sağ tıkla açılan mini hali. Ayrı bir işlemdir: kapanınca belleği geri verilir.

use crate::shell;
use sinkid_core::config::{clean_app, clean_name, normalize_domain, Config, Quic, Site, MAX_OWN};
use sinkid_core::controller::Status;
use sinkid_core::feedback::{Feedback, MAX_MESSAGE};
use sinkid_core::methods::{Own, Strategy, NONE};
use sinkid_core::speed::{self, Progress, Speed};
use sinkid_core::i18n::{self, f, render, t};
use sinkid_core::quality::{self, History};
use sinkid_core::{apps, dns, methods, pipe, setup, update, windns};
use slint::winit_030::winit;
use slint::{ComponentHandle, LogicalSize, Model, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

slint::include_modules!();
use State as Ui;

const FULL: (f32, f32) = (380.0, 640.0);
const MINI: (f32, f32) = (320.0, 404.0);

struct Panel {
    app: App,
    /// Servisteki ayar.
    saved: Config,
    /// Henüz uygulanmamış değişikliklerle birlikte.
    draft: Config,
    status: Option<Status>,
    /// Servisten ayar en az bir kez okundu mu?
    loaded: bool,
    polling: bool,
    was_busy: bool,
    rival: Option<String>,
    ticks: u32,
    /// Bağlantı ekranının ölçümleri ve sürmekte olan ölçüm.
    history: History,
    measuring: bool,
    connection_open: bool,
    /// Son DNS karşılaştırması: kimlik ve süre.
    dns_times: Vec<(String, Option<u32>)>,
    /// Son geri bildirimin gönderildiği an; art arda gönderimi önler.
    sent: Option<Instant>,
    /// Sürmekte olan hız testi ve son sonucu.
    speed: Option<Running>,
    speed_result: Option<Speed>,
}

struct Running {
    progress: Arc<Progress>,
    start: Instant,
    /// Son yarım saniyenin hızı için: an ve bayt.
    marks: Vec<(Instant, u64)>,
    phase: u8,
}

// Güncelleme bitti: bu pencere kapanınca kurulu yeni sürüm açılsın.
thread_local!(static RELAUNCH: Cell<bool> = const { Cell::new(false) });
thread_local!(static PANEL: RefCell<Option<Panel>> = const { RefCell::new(None) });

fn with<R>(f: impl FnOnce(&mut Panel) -> R) -> Option<R> {
    PANEL.with(|s| s.borrow_mut().as_mut().map(f))
}

/// `work` arka planda, `then` arayüz iş parçacığında çalışır.
fn background<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static, then: impl FnOnce(&mut Panel, T) + Send + 'static) {
    std::thread::spawn(move || {
        let r = work();
        let _ = slint::invoke_from_event_loop(move || {
            with(|s| then(s, r));
        });
    });
}

/// Liste değiştiyse yenisini verir. Durum saniyede bir okunur; aynı liste yeniden kurulursa
/// satırlar baştan oluşur, o an basılan düğme ve klavye odağı kaybolur.
fn renewed<T: Clone + PartialEq + 'static>(old: ModelRc<T>, new: Vec<T>) -> Option<ModelRc<T>> {
    (!old.iter().eq(new.iter().cloned())).then(|| ModelRc::new(VecModel::from(new)))
}

fn choices<'a>(it: impl Iterator<Item = (&'a str, String, String)>) -> ModelRc<Choice> {
    let v: Vec<Choice> = it.map(|(id, name, info)| Choice { id: id.into(), name: name.into(), info: info.into() }).collect();
    ModelRc::new(VecModel::from(v))
}

/// Pencere ilk karesinden itibaren sağ alt köşede ve doğru boyda oluşsun.
fn select_backend(mini: bool) -> Result<(), slint::PlatformError> {
    use winit::platform::windows::{CornerPreference, WindowAttributesExtWindows};
    let (x, y, w, h) = shell::corner(if mini { MINI } else { FULL });
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .with_winit_window_attributes_hook(move |a| {
            a.with_position(winit::dpi::PhysicalPosition::new(x, y))
                .with_inner_size(winit::dpi::PhysicalSize::new(w as u32, h as u32))
                .with_corner_preference(CornerPreference::Round)
                .with_undecorated_shadow(true)
                .with_skip_taskbar(mini)
                .with_class_name(shell::WINDOW_CLASS)
        })
        .select()
}

pub fn run(mini: bool) -> Result<(), slint::PlatformError> {
    let setup_needed = !setup::installed();
    let update = !setup_needed && setup::is_newer_build();
    if shell::show_existing_window(update) {
        return Ok(());
    }
    let mini = mini && !setup_needed && !update;
    select_backend(mini)?;
    let app = create()?;
    let ui = app.global::<Ui>();
    if setup_needed || update {
        app.set_page("kurulum".into());
        ui.set_update_mode(update);
        ui.set_isp("".into());
        ui.set_rival(setup::rival().unwrap_or_default().into());
    } else {
        app.set_page(if mini { "mini" } else { "ana" }.into());
        shell::ensure_tray();
    }
    let size = if mini { MINI } else { FULL };
    app.window().set_size(LogicalSize::new(size.0, size.1));
    app.show()?;

    let weak = app.as_weak();
    slint::Timer::single_shot(Duration::from_millis(1), move || {
        if let Some(w) = weak.upgrade().and_then(|a| shell::hwnd(&a.window().window_handle())) {
            shell::dock(w, size);
            shell::focus(w);
        }
    });
    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(1200), poll);
    let pings = slint::Timer::default();
    pings.start(slint::TimerMode::Repeated, Duration::from_secs(1), measure);
    let speedometer = slint::Timer::default();
    speedometer.start(slint::TimerMode::Repeated, Duration::from_millis(200), show_speed);
    let blur = slint::Timer::default();
    if mini {
        // Menü gibi: başka bir yere tıklanınca kapanır.
        let weak = app.as_weak();
        let (mut focused, mut turn) = (false, 0);
        blur.start(slint::TimerMode::Repeated, Duration::from_millis(100), move || {
            let Some(a) = weak.upgrade() else { return };
            let Some(w) = shell::hwnd(&a.window().window_handle()) else { return };
            if a.get_page() != "mini" {
                return;
            }
            turn += 1;
            // Windows odağı vermese bile dışarı tıklama yakalanır; ilk turlar simgeye yapılan tıklamadır.
            let clicked = shell::clicked_outside(w) && turn > 4;
            let has = shell::has_focus(w);
            if clicked || (focused && !has) {
                quit();
            }
            focused |= has;
        });
    }
    poll();
    app.run()?;
    with(|s| s.stop_speed());
    if RELAUNCH.get() {
        shell::close_tray();
        shell::relaunch();
    }
    Ok(())
}

/// Pencereyi kurar ve düğmeleri bağlar; görüntü testi de bunu kullanır.
fn create() -> Result<App, slint::PlatformError> {
    let app = App::new()?;
    let ui = app.global::<Ui>();
    app.global::<Tr>().on_text(|key, value, _| f(&key, &[&value]).into());
    ui.set_langs(choices(i18n::LANGS.iter().map(|l| (l.code, l.name.to_string(), String::new()))));
    set_texts(&app);
    ui.set_version(env!("CARGO_PKG_VERSION").into());
    ui.set_can_update(update::REPO.is_some());
    show_preferences(&app);
    wire(&app);
    let panel = Panel {
        app: app.clone_strong(),
        saved: Config::default(),
        draft: Config::default(),
        status: None,
        loaded: false,
        polling: false,
        was_busy: false,
        rival: None,
        ticks: 0,
        history: History::default(),
        measuring: false,
        connection_open: false,
        dns_times: vec![],
        sent: None,
        speed: None,
        speed_result: None,
    };
    PANEL.with(|s| *s.borrow_mut() = Some(panel));
    with(|s| s.show());
    Ok(app)
}

/// "8 sa", "7 sa 55 dk", "15 dk"
fn duration(minutes: i32) -> String {
    let (h, m) = ((minutes / 60).to_string(), (minutes % 60).to_string());
    match (minutes / 60, minutes % 60) {
        (0, _) => f("time.m", &[&m]),
        (_, 0) => f("time.h", &[&h]),
        _ => format!("{} {}", f("time.h", &[&h]), f("time.m", &[&m])),
    }
}

fn isp_name(i: &methods::Isp) -> String {
    let key = format!("isp.{}", i.id);
    let v = t(&key);
    if v == key { i.name.into() } else { v }
}

/// Dile bağlı listeleri doldurur; dil değişince yeniden çağrılır.
fn set_texts(app: &App) {
    let ui = app.global::<Ui>();
    let lang = &i18n::LANGS[i18n::current()];
    app.global::<Tr>().set_lang(i18n::current() as i32);
    ui.set_lang(lang.code.into());
    ui.set_lang_name(lang.name.into());
    ui.set_pauses(choices([("15", 15), ("30", 30), ("60", 60), ("120", 120), ("240", 240), ("480", 480)].into_iter().map(|(id, m)| (id, duration(m), String::new()))));
    ui.set_isps(choices(methods::ISPS.iter().map(|i| (i.id, isp_name(i), String::new()))));
    ui.set_methods(choices(methods::METHODS.iter().map(|m| (m.id, t(&format!("method.{}", m.id)), t(&format!("method.{}.info", m.id))))));
}

/// Listedeki uzun ad ve satırlardaki kısa ad.
fn dns_name(p: &dns::Provider, short: bool) -> String {
    match (p.id, short) {
        ("adguard", false) => t("net.dns.adguard"),
        ("guvenli", false) => t("net.dns.safe"),
        ("guvenli", true) => t("net.dns.safe.short"),
        _ => p.name.into(),
    }
}

/// Yöntemin adı; kullanıcınınki olduğu gibi yazılır.
fn method_name(c: &Config, id: &str) -> String {
    c.own.iter().find(|o| o.id == id).map_or_else(|| t(&format!("method.{id}")), |o| o.name.clone())
}

/// Kendi yöntemin listede ne yaptığını özetleyen satır.
fn describe(s: &Strategy) -> String {
    let mut v = vec![];
    let mut add = |on: bool, text: String| {
        if on {
            v.push(text);
        }
    };
    add(s.split2, t("own.split2"));
    add(s.split_sni, t("method.sni"));
    add(s.reverse, t("method.ters"));
    add(s.auto_ttl, t("method.ototl"));
    add(s.ttl > 0, format!("{} {}", t("own.range"), s.ttl));
    add(s.md5, t("own.md5"));
    add(s.bad_sum, t("own.badsum"));
    add(s.bad_seq, t("own.badseq"));
    add(s.repeat > 1 && s.fakes(), format!("x{}", s.repeat));
    v.join(", ")
}

const THEMES: [&str; 3] = ["sistem", "acik", "koyu"];

/// Kullanıcıya özel, servisi ilgilendirmeyen tercihler.
fn show_preferences(app: &App) {
    let ui = app.global::<Ui>();
    let theme = setup::preference("Tema").and_then(|v| THEMES.iter().position(|x| *x == v)).unwrap_or(0);
    ui.set_theme(theme as i32);
    app.invoke_follow_theme(match theme {
        0 => !setup::windows_is_light(false),
        n => n == 2,
    });
    let on = |name| setup::preference(name).as_deref() != Some("0");
    ui.set_autostart(setup::autostart());
    ui.set_notify(on("Bildirim"));
    ui.set_check_updates(on("Guncelleme"));
}

fn quit() {
    let _ = slint::quit_event_loop();
}

fn wire(app: &App) {
    let ui = app.global::<Ui>();
    ui.on_close_window(quit);
    ui.on_open_full(|| {
        with(|s| {
            s.app.set_page("ana".into());
            s.app.window().set_size(LogicalSize::new(FULL.0, FULL.1));
            if let Some(w) = shell::hwnd(&s.app.window().window_handle()) {
                shell::dock(w, FULL);
            }
        });
    });
    ui.on_hide_icon(|| {
        shell::close_tray();
        quit();
    });
    ui.on_toggle(|| {
        with(|s| {
            let ui = s.app.global::<Ui>();
            let on = !ui.get_enabled() || ui.get_pause() > 0;
            s.app.global::<Ui>().set_waiting(true);
            background(move || pipe::ask(if on { "TOGGLE\n1" } else { "TOGGLE\n0" }), |s, _| {
                s.app.global::<Ui>().set_waiting(false);
                s.loaded = false;
                poll_later();
            });
        });
    });
    ui.on_set_pause(|minutes| {
        with(|s| {
            s.app.global::<Ui>().set_waiting(true);
            background(move || pipe::ask(&format!("PAUSE\n{minutes}")), |s, _| {
                s.app.global::<Ui>().set_waiting(false);
                poll_later();
            });
        });
    });
    ui.on_reset_windows_dns(|| {
        with(|s| {
            s.app.global::<Ui>().set_waiting(true);
            background(
                || (shell::elevate("--reset-dns", true), windns::is_local()),
                |s, (ok, local)| {
                    let ui = s.app.global::<Ui>();
                    ui.set_waiting(false);
                    ui.set_local_dns(local);
                    if ok {
                        s.say(&t("windns.done"), false);
                    }
                },
            );
        });
    });
    ui.on_test_dns(|| {
        with(|s| {
            s.app.global::<Ui>().set_dns_testing(true);
            background(|| pipe::ask("DNSTEST"), |s, r| {
                s.app.global::<Ui>().set_dns_testing(false);
                match r {
                    Some(r) if !r.starts_with("hata=") => {
                        s.dns_times = r.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.parse().ok())).collect();
                        s.say("", false);
                    }
                    _ => s.say(&t("err.dns-test"), true),
                }
                s.show();
            });
        });
    });
    ui.on_pick_lang(|code| {
        with(|s| {
            if i18n::use_code(&code) {
                let _ = setup::set_preference("Dil", &code);
                set_texts(&s.app);
                s.say("", false);
                let ui = s.app.global::<Ui>();
                if !ui.get_tested() {
                    ui.set_setup_message("".into()); // eski dilde kalmış ipucu
                }
                s.show();
            }
        });
    });
    ui.on_pick_theme(|i| {
        with(|s| {
            let _ = setup::set_preference("Tema", THEMES[(i as usize).min(2)]);
            show_preferences(&s.app);
        });
    });
    ui.on_set_preference(|name, v| {
        with(|s| {
            let _ = match name.as_str() {
                "Simge" => setup::set_autostart(v),
                n => setup::set_preference(n, if v { "1" } else { "0" }),
            };
            show_preferences(&s.app);
        });
    });
    ui.on_check(|| command("CHECK".into()));

    // Durum sayfası ve mini penceredeki seçimler hemen, diğerleri Uygula'yla geçerli olur.
    ui.on_set_only_selected(|v| {
        with(|s| s.save_now(|c| c.only_selected = v));
    });
    ui.on_quick_dns(|id| {
        with(|s| s.save_now(move |c| c.dns = id.to_string()));
    });
    ui.on_apply(|| {
        with(|s| {
            let ui = s.app.global::<Ui>();
            let search = search_after(&s.saved, &s.draft, ui.get_running());
            if search.is_some() {
                ui.set_tab(3); // arama ilerlemesi burada görünür
            }
            s.send(s.draft.clone(), search);
        });
    });
    ui.on_discard(|| {
        with(|s| {
            s.draft = s.saved.clone();
            s.say("", false);
            s.show();
        });
    });
    ui.on_set_flag(|name, v| {
        edit(|d| match name.as_str() {
            "http" => d.http = v,
            "voice" => d.voice = v,
            "pernet" => d.per_network = v,
            _ => d.autofix = v,
        })
    });
    ui.on_set_quic(|i| edit(|d| d.quic = [Quic::All, Quic::Listed, Quic::Off][i.clamp(0, 2) as usize]));
    ui.on_new_own(|| {
        with(|s| {
            if s.saved.own.len() >= MAX_OWN {
                return s.say(&t("own.err.full"), true);
            }
            s.show_editor("", "", &Strategy { split2: true, reverse: true, ..NONE });
        });
    });
    ui.on_edit_own(|id| {
        with(|s| {
            if let Some(o) = s.saved.own.iter().find(|o| o.id == id.as_str()).cloned() {
                s.show_editor(&o.id, &o.name, &o.strategy);
            }
        });
    });
    ui.on_save_own(|| {
        with(|s| s.save_own());
    });
    ui.on_delete_own(|id| {
        with(|s| {
            s.app.global::<Ui>().set_tab(3);
            s.save_now(move |c| c.remove_own(&id));
        });
    });
    ui.on_try_own(|id| command(format!("TRY\n{id}")));
    ui.on_set_site_method(|i, m| {
        edit(|d| {
            if let Some(x) = d.sites.get_mut(i as usize) {
                x.method = m.into();
            }
        })
    });
    ui.on_run_diag(|| {
        with(|s| s.run_diag());
    });
    ui.on_diag_add(|| {
        with(|s| {
            let ui = s.app.global::<Ui>();
            let Some(d) = normalize_domain(&ui.get_diag_host()) else { return };
            ui.set_tab(3);
            if s.saved.sites.iter().any(|x| x.on && x.domains.contains(&d)) {
                return command(format!("TEST\n{}", s.saved.isp));
            }
            let isp = s.saved.isp.clone();
            s.save_then(
                move |c| {
                    if let Some(x) = c.sites.iter_mut().find(|x| x.domains.contains(&d)) {
                        x.on = true;
                    } else {
                        c.sites.insert(0, Site { name: d.chars().take(40).collect(), domains: vec![d.clone()], on: true, method: String::new() });
                    }
                },
                Some(format!("TEST\n{isp}")),
            );
        });
    });
    ui.on_pick_app(|| {
        background(
            || shell::pick_file(shell::Pick::Program),
            |s, p| {
                if let Some(p) = p {
                    s.add_app(&p.to_string_lossy());
                }
            },
        )
    });
    ui.on_list_apps(|| {
        background(apps::running, |s, v| {
            let v: Vec<SharedString> = v.into_iter().filter(|a| !s.draft.apps.contains(a)).map(Into::into).collect();
            s.app.global::<Ui>().set_running_apps(ModelRc::new(VecModel::from(v)));
        })
    });
    ui.on_add_app(|a| {
        with(|s| s.add_app(&a));
    });
    ui.on_remove_app(|a| edit(|d| d.apps.retain(|x| x != a.as_str())));
    ui.on_set_dns_url(|| {
        with(|s| {
            let ui = s.app.global::<Ui>();
            let url = ui.get_dns_url().trim().to_string();
            if dns::split_url(&url).is_none() {
                return s.say(&t("err.dns-url"), true);
            }
            ui.set_waiting(true);
            // Adres yalnızca harf, rakam ve ./-_ içerir; komut satırında ayrıştırılacak bir şey yoktur.
            background(move || shell::elevate(&format!("--set-dns {url}"), true), |s, ok| {
                s.app.global::<Ui>().set_waiting(false);
                s.say(&if ok { t("info.dns-own") } else { String::new() }, false);
                if ok {
                    s.draft.dns = dns::OWN.into();
                    s.saved.dns = dns::OWN.into();
                }
                s.loaded = false;
                poll_later();
            });
        });
    });
    ui.on_remove_dns_url(|| {
        with(|s| {
            s.app.global::<Ui>().set_dns_url("".into());
            s.save_now(|c| {
                c.dns_url.clear();
                if c.dns == dns::OWN {
                    c.dns = Config::default().dns;
                }
            });
        });
    });
    ui.on_run_speed(|| {
        with(|s| s.run_speed());
    });
    ui.on_stop_speed(|| {
        with(|s| s.stop_speed());
    });
    ui.on_self_update(|| {
        with(|s| {
            let ui = s.app.global::<Ui>();
            let v = ui.get_new_version();
            ui.set_updating(true);
            background(move || shell::elevate_installed(&format!("--fetch-update {v}")), |s, ok| {
                s.app.global::<Ui>().set_updating(false);
                if ok {
                    RELAUNCH.set(true);
                    quit();
                } else {
                    s.say(&t("err.fetch"), true);
                    if let Some(u) = update::page() {
                        shell::open_url(&u);
                    }
                }
            });
        });
    });
    ui.on_pick_isp(|id| {
        with(|s| {
            let ui = s.app.global::<Ui>();
            if s.app.get_page() == "kurulum" {
                ui.set_isp(id);
                ui.set_setup_message("".into());
                return;
            }
            // Yöntem değişmez: çalışan bir yöntem, denenmemiş bir öneri uğruna bırakılmaz. Uygulayınca yenisi aranır.
            if methods::isp(&id).is_some() {
                s.draft.isp = id.into();
            }
            s.show();
        });
    });
    ui.on_pick_dns(|id| edit(|d| d.dns = id.into()));
    ui.on_pick_method(|id| edit(|d| d.method = id.into()));
    ui.on_toggle_site(|i, v| {
        edit(|d| {
            if let Some(x) = d.sites.get_mut(i as usize) {
                x.on = v;
            }
        })
    });
    ui.on_remove_site(|i| {
        edit(|d| {
            if (i as usize) < d.sites.len() {
                d.sites.remove(i as usize);
            }
        })
    });
    ui.on_add_site(|text| with(|s| s.add_site(&text)).unwrap_or(false));

    ui.on_run_test(|| {
        with(|s| {
            if s.app.get_page() != "kurulum" {
                return command(format!("TEST\n{}", s.saved.isp));
            }
            let ui = s.app.global::<Ui>();
            let isp = ui.get_isp();
            if isp.is_empty() {
                ui.set_setup_message(t("setup.pick").into());
                return;
            }
            ui.set_waiting(true);
            ui.set_setup_message(t("setup.consent").into());
            let msg = format!("TEST\n{isp}");
            background(move || shell::ensure_trial() && pipe::ask(&msg).is_some_and(|r| r == "ok"), |s, ok| {
                let ui = s.app.global::<Ui>();
                ui.set_waiting(false);
                ui.set_setup_message(if ok { t("setup.begin") } else { t("err.trial") }.into());
                ui.set_busy(ok);
                poll_later();
            });
        });
    });
    ui.on_stop_test(|| command("STOP".into()));
    ui.on_install(|| {
        with(|s| {
            let ui = s.app.global::<Ui>();
            ui.set_waiting(true);
            ui.set_setup_message(t("setup.wait").into());
            background(|| pipe::ask("INSTALL").unwrap_or("hata=err.trial-gone".into()), Panel::finish_setup);
        });
    });
    ui.on_update(|| {
        with(|s| {
            s.app.global::<Ui>().set_waiting(true);
            background(|| if shell::elevate("--update", true) { "ok".to_string() } else { "hata=err.update".into() }, Panel::finish_setup);
        });
    });
    ui.on_uninstall(|| {
        with(|s| {
            s.app.global::<Ui>().set_waiting(true);
            background(
                shell::uninstall,
                |s, ok| {
                    s.app.global::<Ui>().set_waiting(false);
                    if ok {
                        quit();
                    }
                },
            );
        });
    });
    ui.on_banner_clicked(|| {
        with(|s| {
            s.app.global::<Ui>().set_waiting(true);
            let arg = if s.rival.is_some() { "--stop-rivals" } else { "--start" };
            background(move || shell::elevate(arg, true), |s, _| {
                s.app.global::<Ui>().set_waiting(false);
                s.ticks = 0;
                poll_later();
            });
        });
    });
    ui.on_open_release(|| {
        if let Some(u) = update::page() {
            shell::open_url(&u);
        }
    });
    ui.on_export_settings(|| {
        with(|s| {
            // Ağ kayıtları bu bilgisayara özeldir, dosyaya girmez.
            let text = format!("{MARK}\n{}", shareable(&s.saved).encode());
            background(
                move || shell::pick_file(shell::Pick::Save).map(|p| std::fs::write(p, text)),
                |s, r| match r {
                    Some(Ok(())) => s.say(&t("info.exported"), false),
                    Some(Err(e)) => s.say(&f("err.file", &[&e.to_string()]), true),
                    None => {}
                },
            );
        });
    });
    ui.on_import_settings(|| {
        background(
            || shell::pick_file(shell::Pick::Open).map(read_settings),
            |s, r| match r {
                Some(Ok(c)) => {
                    let old = &s.saved;
                    let mut c = Config { networks: old.networks.clone(), good: old.good.clone(), auto: old.auto.clone(), dns_url: old.dns_url.clone(), enabled: old.enabled, ..c };
                    c.merge_own(&old.own);
                    s.draft = c;
                    s.say(&t("info.imported"), false);
                    s.show();
                }
                Some(Err(e)) => s.say(&render(&e), true),
                None => {}
            },
        );
    });
    ui.on_send_feedback(|| {
        with(send_feedback);
    });
    ui.on_copy_report(|| {
        with(|s| {
            let ok = shell::copy_text(&s.report());
            s.say(&if ok { t("info.copied") } else { f("err.file", &["clipboard"]) }, !ok);
        });
    });
}

/// Geri bildirim ekranındaki Gönder.
fn send_feedback(s: &mut Panel) {
    let ui = s.app.global::<Ui>();
    let say = |ui: &Ui, key: &str, bad: bool| {
        ui.set_fb_message(f(key, &[&MAX_MESSAGE.to_string()]).into());
        ui.set_fb_bad(bad);
    };
    let form = Feedback {
        kind: ui.get_fb_kind().max(0) as usize,
        message: ui.get_fb_text().into(),
        email: ui.get_fb_email().into(),
        report: if ui.get_fb_report() { s.report() } else { String::new() },
        lang: i18n::LANGS[i18n::current()].code,
    };
    if let Some(key) = form.problem() {
        return say(&ui, key, true);
    }
    if s.sent.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
        return say(&ui, "fb.wait", true);
    }
    ui.set_fb_message("".into());
    ui.set_fb_sending(true);
    background(move || form.send(), move |s, r| {
        let ui = s.app.global::<Ui>();
        ui.set_fb_sending(false);
        match r {
            Ok(()) => {
                s.sent = Some(Instant::now());
                ui.set_fb_text("".into());
                say(&ui, "fb.sent", false);
            }
            Err(key) => say(&ui, key, true), // yazılan metin yerinde kalır
        }
    });
}

/// Başkasına verilebilecek ayar: ağ kayıtları ve kendi DNS adresin (kişisel kimlik içerebilir) girmez.
fn shareable(c: &Config) -> Config {
    let dns = if c.dns == dns::OWN { Config::default().dns } else { c.dns.clone() };
    Config { networks: vec![], good: vec![], auto: vec![], dns_url: String::new(), dns, enabled: true, ..c.clone() }
}

/// Sağlayıcı değiştiyse ve kullanıcı yöntemi kendisi seçmediyse, kaydettikten sonra o sağlayıcı için arama yapılır.
fn search_after(saved: &Config, draft: &Config, running: bool) -> Option<String> {
    (running && saved.isp != draft.isp && saved.method == draft.method).then(|| format!("TEST\n{}", draft.isp))
}

fn d_method(name: Option<String>) -> String {
    name.map_or(String::new(), |n| format!(", {n}"))
}

const MARK: &str = "# Sinkid DPI ayarlari";

fn read_settings(p: std::path::PathBuf) -> Result<Config, String> {
    let size = std::fs::metadata(&p).map_or(0, |m| m.len());
    if size > 512 * 1024 {
        return Err("err.import".into());
    }
    let text = std::fs::read(&p).map_err(|e| i18n::msg("err.file", &[&e.to_string()]))?;
    let text = String::from_utf8(text).map_err(|_| "err.import".to_string())?;
    if text.starts_with(MARK) { Ok(Config::decode(&text)) } else { Err("err.import".into()) }
}

/// Taslağı değiştirir; Uygula'ya basılana kadar servise gitmez.
fn edit(change: impl FnOnce(&mut Config)) {
    with(|s| {
        change(&mut s.draft);
        s.show();
    });
}

fn command(msg: String) {
    background(move || pipe::ask(&msg), |_, _| poll_later());
}

/// Bağlantı ekranı açıkken saniyede bir ölçer; başka zaman ağa hiçbir şey göndermez.
fn measure() {
    with(|s| {
        if s.app.get_page() != "ana" || s.app.global::<Ui>().get_tab() != 5 {
            s.connection_open = false;
            return;
        }
        if !s.connection_open {
            s.connection_open = true;
            s.history = History::default(); // eski ölçümler "son 1 dakika" sayılmasın
        }
        if s.measuring {
            return;
        }
        s.measuring = true;
        background(quality::measure, |s, sample| {
            s.measuring = false;
            s.history.push(sample);
            s.show_connection();
        });
    });
}

/// Hız testi sürerken canlı rakamı yazar.
fn show_speed() {
    with(|s| {
        let Some(r) = &mut s.speed else { return };
        let now = Instant::now();
        let phase = r.progress.phase.load(Ordering::Relaxed);
        if phase != r.phase {
            r.phase = phase;
            r.marks.clear();
        }
        r.marks.push((now, r.progress.bytes()));
        r.marks.retain(|m| now - m.0 < Duration::from_millis(900));
        let (first, last) = (r.marks[0], r.marks[r.marks.len() - 1]);
        let time = (last.0 - first.0).as_secs_f32();
        let ui = s.app.global::<Ui>();
        ui.set_speed_phase(phase as i32);
        ui.set_speed_part((r.start.elapsed().as_secs_f32() / 21.0).min(1.0));
        ui.set_speed_now(if phase == 0 || time < 0.15 { "-".into() } else { mbps(last.1.saturating_sub(first.1) as f32 * 8.0 / time / 1e6).into() });
    });
}

/// 9.4, 94, 941
fn mbps(v: f32) -> String {
    if v < 9.95 { format!("{v:.1}") } else { format!("{v:.0}") }
}

/// Panel ödünç alınmışken çağrılabilsin diye bir sonraki tura bırakır.
fn poll_later() {
    slint::Timer::single_shot(Duration::from_millis(1), poll);
}

fn poll() {
    with(|s| {
        if s.polling {
            return;
        }
        s.polling = true;
        let need_config = !s.loaded;
        let look = s.ticks % 5 == 0;
        // Pencere açıldıktan kısa süre sonra bir kez.
        let updates = s.ticks == 2 && s.app.global::<Ui>().get_check_updates();
        s.ticks += 1;
        if updates {
            background(update::check, |s, v| s.app.global::<Ui>().set_new_version(v.unwrap_or_default().into()));
        }
        background(
            move || {
                let status = pipe::ask("STATUS");
                let config = if need_config && status.is_some() { pipe::ask("CONFIG") } else { None };
                (status, config, look.then(|| (setup::rival(), windns::is_local())))
            },
            |s, (status, config, rival)| {
                s.polling = false;
                if let Some((r, local)) = rival {
                    s.rival = r;
                    s.app.global::<Ui>().set_local_dns(local);
                }
                s.status = status.map(Status::new);
                if let Some(c) = config {
                    let new = Config::decode(&c);
                    if s.changes() == 0 {
                        s.draft = new.clone();
                    }
                    s.saved = new;
                    s.loaded = true;
                }
                let get = |k| s.status.as_ref().map_or("", |x| x.get(k));
                let busy = get("busy") == "1";
                // Arama ya da ağ değişimi yöntemi değiştirmiş olabilir.
                let moved = s.loaded && s.status.is_some() && (get("method") != s.saved.method || get("isp") != s.saved.isp);
                if (s.was_busy && !busy) || (moved && !busy) {
                    s.loaded = false;
                    poll_later();
                }
                s.was_busy = busy;
                s.show();
            },
        );
    });
}

impl Panel {
    fn say(&self, text: &str, bad: bool) {
        let ui = self.app.global::<Ui>();
        ui.set_message(text.into());
        ui.set_message_bad(bad);
    }

    fn show_editor(&self, id: &str, name: &str, s: &Strategy) {
        let ui = self.app.global::<Ui>();
        ui.set_ed_id(id.into());
        ui.set_ed_name(name.into());
        ui.set_ed_split(s.split2);
        ui.set_ed_sni(s.split_sni);
        ui.set_ed_reverse(s.reverse);
        ui.set_ed_overlap(s.overlap);
        ui.set_ed_range(if s.auto_ttl { 1 } else if s.ttl > 0 { 2 } else { 0 });
        ui.set_ed_ttl(if s.ttl > 0 { s.ttl as i32 } else { 5 });
        ui.set_ed_md5(s.md5);
        ui.set_ed_badsum(s.bad_sum);
        ui.set_ed_badseq(s.bad_seq);
        ui.set_ed_repeat(s.repeat as i32);
        ui.set_ed_message("".into());
        ui.set_tab(10);
    }

    fn save_own(&mut self) {
        let ui = self.app.global::<Ui>();
        let split = ui.get_ed_split() || ui.get_ed_sni();
        let range = ui.get_ed_range();
        let strategy = Strategy {
            split2: ui.get_ed_split(),
            split_sni: ui.get_ed_sni(),
            reverse: split && ui.get_ed_reverse(),
            overlap: split && ui.get_ed_reverse() && ui.get_ed_overlap(),
            ttl: if range == 2 { ui.get_ed_ttl().clamp(1, 12) as u8 } else { 0 },
            auto_ttl: range == 1,
            md5: ui.get_ed_md5(),
            bad_sum: ui.get_ed_badsum(),
            bad_seq: ui.get_ed_badseq(),
            repeat: ui.get_ed_repeat().clamp(1, 3) as u8,
        };
        if !strategy.works() {
            return ui.set_ed_message(t("own.err.nothing").into());
        }
        let old = ui.get_ed_id();
        let id = if old.is_empty() { self.saved.next_own_id() } else { old.into() };
        let name = clean_name(&ui.get_ed_name());
        let name = if name.is_empty() { format!("{} {}", t("tile.method"), id.trim_start_matches("ozel")) } else { name };
        if self.saved.own.iter().any(|o| o.id != id && o.name == name) {
            return ui.set_ed_message(t("own.err.name").into());
        }
        let own = Own { id, name, strategy };
        ui.set_tab(3);
        self.save_now(move |c| match c.own.iter_mut().find(|o| o.id == own.id) {
            Some(o) => *o = own.clone(),
            None => c.own.push(own.clone()),
        });
    }

    fn add_app(&mut self, path: &str) {
        match clean_app(path) {
            Some(a) if a == "sinkid dpi.exe" || a == "svchost.exe" => self.say(&t("apps.err"), true),
            Some(a) => {
                if !self.draft.apps.contains(&a) {
                    self.draft.apps.push(a);
                }
                self.app.global::<Ui>().set_running_apps(ModelRc::default());
                self.say("", false);
                self.show();
            }
            None => self.say(&t("apps.err"), true),
        }
    }

    fn run_diag(&mut self) {
        let ui = self.app.global::<Ui>();
        ui.set_diag_title("".into());
        ui.set_diag_advice("".into());
        ui.set_diag_stuck(false);
        ui.set_diag_rows(ModelRc::default());
        let Some(host) = normalize_domain(&ui.get_diag_host()) else {
            ui.set_diag_bad(true);
            return ui.set_diag_title(t("sites.invalid").into());
        };
        ui.set_diag_host(host.as_str().into());
        ui.set_diag_busy(true);
        background(move || pipe::ask(&format!("DIAG\n{host}")), |s, r| {
            s.app.global::<Ui>().set_diag_busy(false);
            s.show_diag(r.unwrap_or_else(|| "hata=err.no-answer".into()));
        });
    }

    fn show_diag(&self, r: String) {
        let ui = self.app.global::<Ui>();
        let st = Status::new(r);
        let v = st.get("verdict");
        if v.is_empty() {
            ui.set_diag_bad(true);
            return ui.set_diag_title(render(st.get("hata")).into());
        }
        ui.set_diag_title(t(v).into());
        ui.set_diag_advice(t(&format!("{v}.info")).into());
        ui.set_diag_bad(!matches!(v, "diag.open" | "diag.dns" | "diag.dpi"));
        ui.set_diag_stuck(v == "diag.stuck");
        let row = |name: &str, value: &str| {
            let id = match value {
                "diag.yes" | "diag.dns.right" => "ok",
                "diag.no" | "diag.dns.wrong" => "bad",
                _ => "",
            };
            (id, t(name), t(value))
        };
        let rows = [("diag.row.dns", "dns"), ("diag.row.reach", "reach"), ("diag.row.bare", "bare"), ("diag.row.protected", "protected")];
        ui.set_diag_rows(choices(rows.iter().filter(|r| !st.get(r.1).is_empty()).map(|r| row(r.0, st.get(r.1)))));
    }

    fn run_speed(&mut self) {
        if self.speed.is_some() {
            return;
        }
        let progress = Arc::new(Progress::default());
        self.speed = Some(Running { progress: progress.clone(), start: Instant::now(), marks: vec![], phase: 0 });
        self.speed_result = None;
        let ui = self.app.global::<Ui>();
        ui.set_speed_message("".into());
        ui.set_speed_part(0.0);
        ui.set_speed_now("-".into());
        ui.set_speed_busy(true);
        self.show_speed_result();
        background(move || (speed::run(&progress), progress.stop.load(Ordering::Relaxed)), |s, (r, stopped)| {
            s.speed = None;
            s.speed_result = r;
            let ui = s.app.global::<Ui>();
            ui.set_speed_busy(false);
            ui.set_speed_message(if r.is_none() && !stopped { t("speed.fail") } else { String::new() }.into());
            s.show_speed_result();
        });
    }

    fn stop_speed(&self) {
        if let Some(r) = &self.speed {
            r.progress.stop.store(true, Ordering::Relaxed);
        }
    }

    fn show_speed_result(&self) {
        let ui = self.app.global::<Ui>();
        let r = self.speed_result;
        ui.set_speed_down(r.map_or(String::new(), |r| mbps(r.down)).into());
        ui.set_speed_up(r.map_or(String::new(), |r| mbps(r.up)).into());
        ui.set_speed_ping(r.map_or(String::new(), |r| format!("{} ms", r.ping)).into());
        ui.set_speed_jitter(r.map_or(String::new(), |r| format!("{} ms", r.jitter)).into());
    }

    /// Bekleyen taslağa dokunmadan tek bir değişikliği hemen kaydeder.
    fn save_now(&mut self, change: impl Fn(&mut Config)) {
        self.save_then(change, None);
    }

    fn save_then(&mut self, change: impl Fn(&mut Config), next: Option<String>) {
        change(&mut self.draft);
        let mut c = self.saved.clone();
        change(&mut c);
        self.send(c, next);
    }

    /// `next`: ayar kaydedilince servise gönderilecek komut.
    fn send(&mut self, c: Config, next: Option<String>) {
        self.app.global::<Ui>().set_waiting(true);
        let msg = format!("SAVE\n{}", c.encode());
        background(
            move || pipe::ask(&msg),
            move |s, r| {
                s.app.global::<Ui>().set_waiting(false);
                match r.as_deref() {
                    Some("ok") => {
                        s.saved = c;
                        s.say("", false);
                        s.loaded = false; // servis bazı alanları kendisi düzeltmiş olabilir
                        match next {
                            Some(n) => command(n),
                            None => poll_later(),
                        }
                    }
                    Some(e) => s.say(&render(e.trim_start_matches("hata=")), true),
                    None => s.say(&t("err.no-reply"), true),
                }
                s.show();
            },
        );
    }

    fn add_site(&mut self, text: &str) -> bool {
        let Some(d) = normalize_domain(text) else {
            self.say(&t("sites.invalid"), true);
            return false;
        };
        if let Some(s) = self.draft.sites.iter().find(|s| s.domains.contains(&d)) {
            self.say(&f("sites.duplicate", &[&d, &s.name]), true);
            return false;
        }
        self.say("", false);
        self.draft.sites.insert(0, Site { name: d.chars().take(40).collect(), domains: vec![d], on: true, method: String::new() });
        self.show();
        true
    }

    fn finish_setup(&mut self, reply: String) {
        let ui = self.app.global::<Ui>();
        ui.set_waiting(false);
        if reply != "ok" {
            ui.set_setup_message(render(reply.trim_start_matches("hata=")).into());
            return;
        }
        let _ = setup::set_autostart(true);
        ui.set_autostart(true);
        shell::ensure_tray();
        self.loaded = false;
        self.status = None;
        self.rival = None;
        self.app.set_page("ana".into());
        self.show();
        poll_later();
    }

    /// Başkasıyla paylaşılabilecek özet. Kullanıcının eklediği siteler ve ağ bilgisi girmez.
    fn report(&self) -> String {
        let get = |k: &str| self.status.as_ref().map_or(String::new(), |s| render(s.get(k)));
        let builtin = Config::default().sites;
        let sites: Vec<String> = builtin
            .iter()
            .filter_map(|b| {
                let open = self.status.as_ref()?.site(&b.name)?;
                Some(format!("{}={}", b.name, if open { "open" } else { "blocked" }))
            })
            .collect();
        // Kendi yönteminin adı ve muaf programların adları kişisel olabilir; yalnızca ne yaptıkları ve sayıları girer.
        let method = self.saved.own.iter().find(|o| o.id == self.saved.method).map_or(self.saved.method.clone(), |o| format!("own ({})", o.strategy.encode()));
        let special = self.saved.sites.iter().filter(|s| self.saved.site_method(s).is_some()).count();
        format!(
            "Sinkid DPI {}\nWindows build: {}\nProvider: {}\nMethod: {}, special sites: {special}, exempt apps: {}\nTried (opened/blocked): {}\nSites: {}\nDNS: {}, {} ms\nMode: {}\nQUIC blocked: {:?}, HTTP: {}, voice: {}, auto repair: {}\nOther tool running: {}\nError: {}\n",
            env!("CARGO_PKG_VERSION"),
            setup::windows_build(),
            self.saved.isp,
            method,
            self.saved.apps.len(),
            get("trials"),
            sites.join(", "),
            self.saved.dns,
            get("dns_ms"),
            if self.saved.only_selected { "selected sites" } else { "all sites" },
            self.saved.quic,
            self.saved.http,
            self.saved.voice,
            self.saved.autofix,
            self.rival.as_deref().unwrap_or("-"),
            get("error"),
        )
    }

    /// Bilinen her şeyi pencereye yazar.
    fn show(&self) {
        let (a, d) = (self.app.global::<Ui>(), &self.draft);
        let setup_page = self.app.get_page() == "kurulum";
        let st = self.status.as_ref();
        let flag = |k| st.is_some_and(|s| s.flag(k));
        let get = |k| st.map_or("", |s| s.get(k));
        let (enabled, running, busy) = (flag("enabled"), flag("running"), flag("busy"));
        a.set_alive(st.is_some());
        a.set_enabled(enabled);
        a.set_running(running);
        let pause: i32 = get("pause").parse().unwrap_or(0);
        a.set_pause(pause);
        a.set_pause_left(duration(pause).into());
        if !a.get_waiting() {
            a.set_busy(busy);
        }
        a.set_trial(flag("trial"));
        a.set_result(get("result").into());
        a.set_report(render(get("text")).into());
        if setup_page {
            if flag("trial") && !a.get_waiting() && !get("text").is_empty() {
                a.set_setup_message(render(get("text")).into());
                a.set_tested(!busy && !get("result").is_empty());
            }
        } else {
            a.set_isp(d.isp.as_str().into());
        }

        let (head, sub): (&str, SharedString) = match (st.is_some(), running, enabled) {
            (false, ..) => ("head.dead", t("sub.dead").into()),
            (_, true, _) if self.saved.only_selected => ("head.on", t("sub.selected").into()),
            (_, true, _) => ("head.on", t("sub.all").into()),
            (_, _, true) if pause > 0 => ("head.paused", f("sub.paused", &[&duration(pause)]).into()),
            (_, _, true) => ("head.failed", render(get("error")).into()),
            _ => ("head.off", t("sub.off").into()),
        };
        a.set_headline(t(head).into());
        a.set_sub(sub);
        let (text, button) = if let Some(r) = &self.rival {
            (f("banner.rival", &[r]), t("banner.stop"))
        } else if st.is_none() && self.ticks > 1 {
            (t("banner.dead"), t("banner.start"))
        } else {
            (String::new(), String::new())
        };
        a.set_banner(text.into());
        a.set_banner_button(button.into());

        let state = |name: &str| match st.and_then(|s| s.site(name)) {
            Some(true) => 1,
            Some(false) => 2,
            None => 0,
        };
        let rows: Vec<SiteRow> = d
            .sites
            .iter()
            .map(|x| SiteRow {
                name: x.name.as_str().into(),
                detail: {
                    let d = match x.domains.len() {
                        1 => x.domains[0].clone(),
                        n => format!("{} +{}", x.domains[0], n - 1),
                    };
                    d + &d_method(self.draft.site_method(x).map(|m| method_name(&self.draft, m)))
                }
                .into(),
                domains: x.domains.join(", ").into(),
                method: x.method.as_str().into(),
                on: x.on,
                changed: !self.saved.sites.contains(x),
                state: state(&x.name),
            })
            .collect();
        let tried = self.saved.sites.iter().filter(|x| x.on && state(&x.name) != 0).count();
        let open = self.saved.sites.iter().filter(|x| x.on && state(&x.name) == 1).count();
        let summary =
            if tried > 0 { f("tile.sites.open", &[&open.to_string(), &tried.to_string()]) } else { f("tile.sites.count", &[&self.saved.sites.len().to_string()]) };
        a.set_sites_summary(summary.into());
        if let Some(m) = renewed(a.get_sites(), rows) {
            a.set_sites(m);
        }

        let own = d.own.iter().map(|o| Choice { id: o.id.as_str().into(), name: o.name.as_str().into(), info: describe(&o.strategy).into() }).collect();
        if let Some(m) = renewed(a.get_own(), own) {
            a.set_own(m);
        }
        let apps = d.apps.iter().map(|x| SharedString::from(x.as_str())).collect();
        if let Some(m) = renewed(a.get_apps(), apps) {
            a.set_apps(m);
        }
        self.show_dns_list();
        self.show_connection();
        a.set_dns(d.dns.as_str().into());
        a.set_dns_name(match self.saved.dns.as_str() {
            dns::OWN => t("net.dns.own"),
            id => dns::provider(id).map_or_else(|| t("net.dns.off.short"), |p| dns_name(p, true)),
        }.into());
        a.set_dns_ms(get("dns_ms").into());
        a.set_method(d.method.as_str().into());
        a.set_method_name(method_name(&self.saved, &self.saved.method).into());
        a.set_ready_name(if d.own.iter().any(|o| o.id == d.method) { String::new() } else { method_name(d, &d.method) }.into());
        a.set_isp_name(methods::isp(&self.saved.isp).map_or(String::new(), isp_name).into());
        a.set_only_selected(d.only_selected);
        a.set_quic(match d.quic {
            Quic::All => 0,
            Quic::Listed => 1,
            Quic::Off => 2,
        });
        a.set_http(d.http);
        a.set_voice(d.voice);
        a.set_autofix(d.autofix);
        a.set_per_network(d.per_network);
        a.set_changes(self.changes());
        a.set_stats(if st.is_some() { f("main.stats", &[get("connections"), get("memory")]).into() } else { "".into() });
    }

    fn show_connection(&self) {
        let ui = self.app.global::<Ui>();
        let h = &self.history;
        let ms = |l: quality::Line| l.median.map_or(if h.is_empty() { String::new() } else { "-".into() }, |v| if v == 0 { "<1 ms".into() } else { format!("{v} ms") });
        let net = h.line(|s| s.internet);
        ui.set_conn_internet(ms(net).into());
        ui.set_conn_modem(ms(h.line(|s| s.modem)).into());
        ui.set_conn_dns(ms(h.line(|s| s.dns)).into());
        ui.set_conn_loss(if h.is_empty() { "".into() } else { f("conn.percent", &[&net.loss.to_string()]).into() });
        let verdict = h.verdict();
        ui.set_conn_verdict(t(verdict).into());
        ui.set_conn_bad(!matches!(verdict, "conn.good" | "conn.measuring"));
        ui.set_conn_max(net.max.to_string().into());
        // Ölçek en az 50 ms: 13 ile 15 ms arasındaki fark dağ gibi görünmesin.
        let top = net.max.max(50) as f32;
        let bars: Vec<f32> = h.internet().map(|v| v.map_or(-1.0, |v| v as f32 / top)).collect();
        ui.set_conn_bars(ModelRc::new(VecModel::from(bars)));
    }

    /// DNS seçenekleri; karşılaştırma yapıldıysa süreleriyle.
    fn show_dns_list(&self) {
        let ui = self.app.global::<Ui>();
        let time = |id: &str| self.dns_times.iter().find(|x| x.0 == id).map(|x| x.1);
        let list = dns::PROVIDERS.iter().map(|p| {
            let note = time(p.id).map_or(String::new(), |ms| ms.map_or_else(|| t("net.dns.noreply"), |v| format!("{v} ms")));
            (p.id, dns_name(p, false), note)
        });
        ui.set_own_dns(!self.saved.dns_url.is_empty());
        let own = dns::split_url(&self.saved.dns_url).map(|u| (dns::OWN, t("net.dns.own"), u.0.to_string()));
        let list = choices(list.chain(own).chain([("off", t("net.dns.off"), String::new())]));
        if let Some(m) = renewed(ui.get_dns_list(), list.iter().collect()) {
            ui.set_dns_list(m);
        }
        let best = dns::PROVIDERS.iter().filter_map(|p| Some((time(p.id)??, p))).min_by_key(|x| x.0);
        ui.set_dns_best(best.map_or(String::new(), |(_, p)| f("net.dns.best", &[&dns_name(p, true)])).into());
    }

    fn changes(&self) -> i32 {
        let (s, d) = (&self.saved, &self.draft);
        let sites = d.sites.iter().filter(|x| !s.sites.contains(x)).count()
            + s.sites.iter().filter(|x| !d.sites.iter().any(|y| y.name == x.name)).count();
        let flags = [
            s.only_selected != d.only_selected,
            s.quic != d.quic,
            s.apps != d.apps,
            s.own != d.own,
            s.http != d.http,
            s.voice != d.voice,
            s.autofix != d.autofix,
            s.per_network != d.per_network,
            s.dns != d.dns,
            s.isp != d.isp,
            s.method != d.method,
        ];
        (sites + flags.iter().filter(|x| **x).count()) as i32
    }
}

#[cfg(feature = "shots")]
pub use shots::shots;

/// Bütün ekranları örnek verilerle dosyaya döker (servise dokunmadan).
#[cfg(feature = "shots")]
mod shots {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    type Step = (&'static str, (f32, f32), Box<dyn Fn(&mut Panel)>);

    pub fn shots(dir: &Path, dark: bool) -> Result<(), Box<dyn std::error::Error>> {
        let app = create()?;
        app.invoke_follow_theme(dark);
        app.show()?;
        let done: &'static str = i18n::msg("msg.done", &["@method.dengeli", "5", "5"]).leak();
        let status = move |trial: u8| {
            Status::new(format!("trial={trial}\nenabled=1\nrunning=1\nbusy=0\nisp=turktelekom\nmethod=dengeli\nconnections=1284\nmemory=4.2\ntext={done}\nresult=ok\ndns_ms=14\nstate:Discord=1\nstate:Roblox=1\nstate:Wattpad=1\nstate:Pastebin=1\nstate:Bitly=1\nstate:archive.today=1"))
        };
        let tab = |i: i32| {
            Box::new(move |s: &mut Panel| {
                s.draft = s.saved.clone();
                s.app.global::<Ui>().set_tab(i);
            }) as Box<dyn Fn(&mut Panel)>
        };
        let steps: Vec<Step> = vec![
            ("1-kurulum", FULL, Box::new(|s| {
                s.app.set_page("kurulum".into());
                s.app.global::<Ui>().set_isp("turktelekom".into());
                s.app.global::<Ui>().set_rival("GoodbyeDPI".into());
            })),
            ("2-sonuc", FULL, Box::new(move |s| s.status = Some(status(1)))),
            ("3-durum", FULL, Box::new(move |s| {
                s.app.set_page("ana".into());
                s.saved = Config { isp: "turktelekom".into(), ..Config::default() };
                s.draft = s.saved.clone();
                s.status = Some(status(0));
            })),
            ("4-uyari", FULL, Box::new(|s| {
                s.rival = Some("GoodbyeDPI".into());
                s.app.global::<Ui>().set_new_version("0.4.0".into());
            })),
            ("5-siteler", FULL, Box::new(|s| {
                s.rival = None;
                s.app.global::<Ui>().set_tab(1);
                s.draft.sites[2].on = false;
                s.draft.sites.insert(0, Site { name: "banka.com.tr".into(), domains: vec!["banka.com.tr".into()], on: false, method: String::new() });
            })),
            ("6-ag", FULL, tab(2)),
            ("7-test", FULL, tab(3)),
            ("8-ayarlar", FULL, tab(4)),
            ("9-mini", MINI, Box::new(|s| s.app.set_page("mini".into()))),
            ("10-mini-durdu", MINI, Box::new(|s| s.status = Some(Status::new("enabled=1\npause=12\nmethod=dengeli\nisp=turktelekom".into())))),
            ("11-durum-durdu", FULL, Box::new(|s| {
                s.app.set_page("ana".into());
                s.app.global::<Ui>().set_tab(0);
            })),
            ("12-ag-dns", (380.0, 1000.0), Box::new(move |s| {
                s.status = Some(status(0));
                s.app.global::<Ui>().set_local_dns(true);
                s.app.global::<Ui>().set_tab(2);
                s.dns_times = [("cloudflare", Some(14)), ("google", Some(22)), ("adguard", None), ("guvenli", Some(15))].map(|x| (x.0.to_string(), x.1)).to_vec();
            })),
            ("13-baglanti", FULL, Box::new(|s| {
                for i in 0..58u32 {
                    let net = if i == 20 || i == 41 || i == 42 { None } else { Some(13 + i * 7 % 5 + if i == 30 { 48 } else { 0 }) };
                    s.history.push(quality::Sample { modem: Some(1), internet: net, dns: Some(15) });
                }
                s.app.global::<Ui>().set_tab(5);
            })),
            ("14-durum", FULL, Box::new(|s| s.app.global::<Ui>().set_tab(0))),
            ("15-yardim", FULL, tab(6)),
            ("16-geri-bildirim", FULL, tab(7)),
            ("17-gb-hata", FULL, Box::new(|s| {
                let ui = s.app.global::<Ui>();
                ui.set_fb_text("Discord".into());
                ui.set_fb_email("x".into());
                send_feedback(s);
            })),
            ("19-durdur", FULL, tab(8)),
            ("20-durdu", FULL, Box::new(|s| s.status = Some(Status::new("enabled=1\npause=475\nmethod=dengeli\nisp=turktelekom".into())))),
            ("21-durum-durdu", FULL, Box::new(|s| s.app.global::<Ui>().set_tab(0))),
            ("22-hiz", FULL, Box::new(|s| {
                s.status = Some(Status::new("enabled=1\nrunning=1\nmethod=dengeli\nisp=turktelekom".into()));
                s.app.global::<Ui>().set_tab(9);
                s.speed_result = Some(Speed { ping: 14, jitter: 1, down: 94.3, up: 9.42 });
                s.show_speed_result();
            })),
            ("23-yontem", FULL, Box::new(|s| {
                let own = |id: &str, name: &str, strategy| Own { id: id.into(), name: name.into(), strategy };
                s.saved.own = vec![own("ozel1", "Evdeki", Strategy { split2: true, reverse: true, ttl: 4, ..NONE }), own("ozel2", "Hafif", Strategy { split_sni: true, ..NONE })];
                s.saved.sites[1].method = "ozel1".into();
                s.saved.apps = vec!["oyun.exe".into(), "vpn.exe".into()];
                s.draft = s.saved.clone();
                s.app.global::<Ui>().set_tab(3);
            })),
            ("24-yontem-acik", (380.0, 1500.0), Box::new(|s| s.app.global::<Ui>().set_methods_open(true))),
            ("25-kendi", (380.0, 1100.0), Box::new(|s| s.show_editor("ozel1", "Evdeki", &s.saved.own[0].strategy.clone()))),
            ("26-site", (380.0, 900.0), Box::new(|s| {
                s.app.global::<Ui>().set_site_index(1);
                s.app.global::<Ui>().set_tab(11);
            })),
            ("27-teshis", FULL, Box::new(|s| {
                s.app.global::<Ui>().set_tab(12);
                s.app.global::<Ui>().set_diag_host("ornek.com".into());
                s.show_diag("verdict=diag.stuck\ndns=diag.dns.wrong\nreach=diag.yes\nbare=diag.no\nprotected=diag.no\n".into());
            })),
            ("28-uygulama", FULL, tab(13)),
            ("29-siteler", FULL, tab(1)),
            ("30-ag", (380.0, 1000.0), Box::new(|s| {
                s.saved.dns_url = "https://dns.ornek.com/abc".into();
                s.draft = s.saved.clone();
                s.app.global::<Ui>().set_tab(2);
            })),
            ("18-ayarlar-uzun", (380.0, 1100.0), tab(4)),
        ];
        icons(&dir.join("simgeler.bmp"))?;
        let failed = Rc::new(RefCell::new(None));
        next(0, Rc::new(steps), dir.to_path_buf(), failed.clone());
        app.run()?;
        let e = failed.borrow().clone();
        e.map_or(Ok(()), |e: String| Err(e.into()))
    }

    /// Tepsi simgesinin bütün halleri, sekiz kat büyütülmüş.
    fn icons(file: &Path) -> std::io::Result<()> {
        use crate::logo::{pixels, Dot};
        const N: usize = 16;
        const Z: usize = 8;
        let mut p = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new((N * Z * 6) as u32, (N * Z) as u32);
        let w = N * Z * 6;
        for (k, (light, dot)) in [false, true].iter().flat_map(|l| [Dot::Good, Dot::None, Dot::Bad].map(|d| (*l, d))).enumerate() {
            let px = pixels(N, light, dot);
            let bg = if light { 238.0 } else { 28.0 };
            for y in 0..N * Z {
                for x in 0..N * Z {
                    let [b, g, r, a] = px[y / Z * N + x / Z].map(|v| v as f32);
                    let mix = |c: f32| (c * a / 255.0 + bg * (1.0 - a / 255.0)) as u8;
                    p.make_mut_slice()[y * w + k * N * Z + x] = slint::Rgba8Pixel { r: mix(r), g: mix(g), b: mix(b), a: 255 };
                }
            }
        }
        bmp(file, &p)
    }

    fn next(i: usize, steps: Rc<Vec<Step>>, dir: PathBuf, failed: Rc<RefCell<Option<String>>>) {
        let Some((name, size, step)) = steps.get(i) else { return quit() };
        with(|s| {
            s.app.window().set_size(LogicalSize::new(size.0, size.1));
            step(s);
            s.show();
        });
        let file = dir.join(format!("{name}.bmp"));
        slint::Timer::single_shot(Duration::from_millis(300), move || {
            let r = match with(|s| s.app.window().take_snapshot()) {
                Some(Ok(p)) => bmp(&file, &p).map_err(|e| e.to_string()),
                Some(Err(e)) => Err(e.to_string()),
                None => Err("pencere yok".into()),
            };
            if let Err(e) = r {
                *failed.borrow_mut() = Some(e);
            }
            next(i + 1, steps, dir, failed);
        });
    }

    fn bmp(file: &Path, p: &slint::SharedPixelBuffer<slint::Rgba8Pixel>) -> std::io::Result<()> {
        let mut b = b"BM".to_vec();
        let size = p.width() * p.height() * 4;
        for v in [54 + size, 0, 54, 40, p.width(), p.height().wrapping_neg(), 1 | 32 << 16, 0, size, 0, 0, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for x in p.as_slice() {
            b.extend_from_slice(&[x.b, x.g, x.r, 255]);
        }
        std::fs::write(file, b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_the_provider_searches_for_a_method() {
        let saved = Config { isp: "vodafone".into(), method: "bol5".into(), ..Config::default() };
        let mut draft = Config { isp: "turktelekom".into(), ..saved.clone() };
        assert_eq!(search_after(&saved, &draft, true).as_deref(), Some("TEST\nturktelekom"));
        assert_eq!(search_after(&saved, &draft, false), None, "koruma kapalıyken kendiliğinden açılmasın");
        draft.method = "md5".into();
        assert_eq!(search_after(&saved, &draft, true), None, "kullanıcı yöntemi kendi seçti");
        assert_eq!(search_after(&saved, &saved, true), None);
    }

    #[test]
    fn shared_settings_hold_nothing_personal() {
        let mut c = Config { dns: dns::OWN.into(), dns_url: "https://dns.ornek.com/kisisel-kimlik".into(), good: vec!["Discord".into()], ..Config::default() };
        c.remember("001122aabbcc");
        let text = shareable(&c).encode();
        assert!(!text.contains("kisisel") && !text.contains("001122") && !text.contains("net="), "{text}");
    }

    #[test]
    fn settings_file() {
        let p = std::env::temp_dir().join(format!("sinkid-test-{}.sinkid", std::process::id()));
        let c = Config { only_selected: true, dns: "google".into(), ..Config::default() };
        std::fs::write(&p, format!("{MARK}\n{}", c.encode())).unwrap();
        assert_eq!(read_settings(p.clone()).unwrap(), c);
        std::fs::write(&p, c.encode()).unwrap(); // işareti olmayan dosya
        assert_eq!(read_settings(p.clone()).unwrap_err(), "err.import");
        std::fs::write(&p, [0xFF, 0xFE, 0x00]).unwrap();
        assert_eq!(read_settings(p.clone()).unwrap_err(), "err.import");
        std::fs::write(&p, vec![b'a'; 600 * 1024]).unwrap();
        assert_eq!(read_settings(p.clone()).unwrap_err(), "err.import");
        std::fs::remove_file(&p).unwrap();
        assert!(read_settings(p).unwrap_err().starts_with("err.file"));
    }
}