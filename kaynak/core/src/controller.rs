//! Servisin içi: ayarlar + motor + arayüzden gelen komutlar. Kurulumdan önceki
//! geçici test de aynı kodu, diske yazmadan kullanır.

use crate::config::{normalize_domain, value, Config};
use crate::engine::{Engine, Method};
use crate::i18n::msg;
use crate::methods::{self, Strategy};
use crate::probe::{self, Target};
use crate::{diag, dns, network, setup, sys, windns};
use std::collections::HashMap;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Controller {
    engine: Engine,
    config: Mutex<Config>,
    /// Kurulumdan önceki geçici çalışma: hiçbir şey kaydedilmez.
    trial: bool,
    busy: AtomicBool,
    cancel: AtomicBool,
    report: Mutex<Report>,
    /// Bağlı olunan ağ.
    net: Mutex<Option<String>>,
    /// Geçici durdurmanın biteceği an. Ayara yazılmaz: bilgisayar yeniden açılınca koruma açıktır.
    paused: Mutex<Option<Instant>>,
    /// DNS karşılaştırması ya da teşhis sürüyor mu? Aynı anda bir tane yapılır.
    comparing: Mutex<()>,
    /// Son olayın sırası ve metni; tepsi simgesi bildirim olarak gösterir.
    event: Mutex<(u32, String)>,
    /// Geçici işlemde kurulum bitti; işlem kapanabilir.
    pub installed: AtomicBool,
}

#[derive(Default)]
struct Report {
    text: String,
    /// "ok" | "fail" | ""
    result: &'static str,
    sites: HashMap<String, bool>,
    dns_ms: Option<u128>,
    /// Son aramada denenen yöntemler: kimlik, açılan, denenen.
    trials: Vec<(String, usize, usize)>,
}

/// Mesajlarda yöntemin adı: hazırlarınki çevrilir, kullanıcınınki olduğu gibi yazılır.
fn label(c: &Config, id: &str) -> String {
    c.own.iter().find(|o| o.id == id).map_or_else(|| format!("@method.{id}"), |o| o.name.trim_start_matches('@').to_string())
}

/// Genel yöntemin (`chosen`) açamadığı her site için, onu açtığı görülen en fazla üç yöntemi yeniden dener.
/// Sonuç: site ve yöntem sıraları. `verify` None dönerse kullanıcı durdurmuştur.
fn exceptions(ok: &[bool], works: &[Vec<usize>], chosen: usize, mut verify: impl FnMut(usize, usize) -> Option<bool>) -> Option<Vec<(usize, usize)>> {
    let mut out = vec![];
    for j in (0..ok.len()).filter(|j| !ok[*j]) {
        for k in works[j].iter().copied().filter(|k| *k != chosen).take(3) {
            if verify(j, k)? {
                out.push((j, k));
                break;
            }
        }
    }
    Some(out)
}

impl Controller {
    pub fn new(trial: bool) -> Result<Arc<Controller>, String> {
        let config = if trial { Config { enabled: false, own: Config::load_own(), ..Config::default() } } else { Config::load() };
        Ok(Arc::new(Controller {
            engine: Engine::new()?,
            config: Mutex::new(config),
            trial,
            busy: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            report: Mutex::default(),
            net: Mutex::new(None),
            paused: Mutex::new(None),
            comparing: Mutex::new(()),
            event: Mutex::new((std::process::id(), String::new())),
            installed: AtomicBool::new(false),
        }))
    }

    /// Motoru açar, kanalı dinlemeye başlar ve hemen döner.
    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::spawn(move || crate::pipe::serve(move |m, admin| me.execute(m, admin)));
        let me = self.clone();
        std::thread::spawn(move || {
            me.apply(&me.config());
            sys::trim_memory();
            if !me.trial {
                me.watch();
            }
        });
    }

    pub fn stop(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.engine.stop();
    }

    fn config(&self) -> Config {
        self.config.lock().unwrap().clone()
    }

    fn say(&self, text: impl Into<String>, result: &'static str) {
        let mut r = self.report.lock().unwrap();
        r.text = text.into();
        r.result = result;
    }

    /// Ayarı motora uygular; geçici durdurma sürüyorsa motor kapalı kalır.
    fn apply(&self, c: &Config) {
        let enabled = c.enabled && self.pause_left().is_none();
        let was_running = self.engine.running();
        self.engine.apply(&Config { enabled, ..c.clone() }, Method::FromConfig);
        if !was_running && self.engine.running() {
            std::thread::spawn(windns::flush);
        }
    }

    fn pause_left(&self) -> Option<Duration> {
        self.paused.lock().unwrap().and_then(|t| t.checked_duration_since(Instant::now())).filter(|d| !d.is_zero())
    }

    /// Dakika 0 ise hemen devam eder.
    fn pause(&self, minutes: u64) -> String {
        let c = self.config.lock().unwrap();
        *self.paused.lock().unwrap() = (minutes > 0).then(|| Instant::now() + Duration::from_secs(minutes * 60));
        if minutes > 0 {
            self.cancel.store(true, Ordering::SeqCst);
        }
        self.apply(&c);
        "ok".into()
    }

    fn notify(&self, text: String) {
        let mut e = self.event.lock().unwrap();
        *e = (e.0.wrapping_add(1), text);
    }

    pub fn execute(self: &Arc<Self>, request: &str, admin: &dyn Fn() -> bool) -> String {
        let (cmd, body) = request.split_once('\n').unwrap_or((request, ""));
        match cmd {
            "STATUS" => self.status(),
            "CONFIG" => self.config().encode(),
            "SAVE" => self.save(Config::decode(body)),
            "TOGGLE" => {
                *self.paused.lock().unwrap() = None;
                self.save(Config { enabled: body == "1", ..self.config() })
            }
            "PAUSE" => match body.parse() {
                Ok(m) if m <= 24 * 60 && self.config().enabled => self.pause(m),
                _ => format!("hata={}", msg("err.command", &[])),
            },
            "DNSTEST" => match self.comparing.try_lock() {
                Ok(_one) => self.engine.doh().compare().iter().map(|(id, ms)| format!("{id}={}\n", ms.map_or(String::new(), |v| v.to_string()))).collect(),
                Err(_) => format!("hata={}", msg("err.command", &[])),
            },
            // Kendi başına zararsız ama bütün bilgisayarın DNS'ini değiştirir: Windows'taki gibi yönetici ister.
            "SETDNS" => self.set_dns(body, admin),
            "DIAG" => match (normalize_domain(body), self.comparing.try_lock()) {
                (Some(host), Ok(_one)) => diag::run(&self.engine, &host, &self.config().dns),
                (None, _) => format!("hata={}", msg("sites.invalid", &[])),
                _ => format!("hata={}", msg("err.busy", &[])),
            },
            "TRY" => {
                let c = self.config();
                match c.strategy(body) {
                    Some(s) if c.has_method(body) => {
                        let id = body.to_string();
                        self.background(move |c| c.try_one(&id, s))
                    }
                    _ => format!("hata={}", msg("err.command", &[])),
                }
            }
            "CHECK" => self.background(|c| {
                c.check();
            }),
            "TEST" => match methods::isp(body) {
                Some(isp) => {
                    *self.paused.lock().unwrap() = None;
                    self.background(move |c| {
                        c.tune(isp);
                    })
                }
                None => format!("hata={}", msg("err.command", &[])),
            },
            "STOP" => {
                self.cancel.store(true, Ordering::SeqCst);
                self.save(Config { enabled: false, ..self.config() })
            }
            "INSTALL" if self.trial => {
                self.stop();
                let c = Config { enabled: true, ..self.config() };
                match setup::install(&c, false) {
                    Ok(()) => {
                        self.installed.store(true, Ordering::SeqCst);
                        "ok".into()
                    }
                    Err(e) => format!("hata={}", e.replace(['\r', '\n'], " ")),
                }
            }
            _ => format!("hata={}", msg("err.command", &[])),
        }
    }

    fn save(&self, mut c: Config) -> String {
        let mut lock = self.config.lock().unwrap();
        // Bu ikisini yalnızca servis yazar; arayüzdeki kopya eskimiş olabilir.
        c.good = lock.good.clone();
        c.networks = lock.networks.clone();
        c.auto = lock.auto.clone();
        // Adres silinebilir ama yalnızca SETDNS ile değişir.
        if !(c.dns_url.is_empty() && c.dns != dns::OWN) {
            c.dns_url = lock.dns_url.clone();
        }
        if c.dns == dns::OWN && c.dns_url.is_empty() {
            c.dns = lock.dns.clone();
        }
        if c.method != lock.method || c.isp != lock.isp {
            c.auto.clear(); // genel yöntem elle değişti; aramanın bulduğu istisnalar ona göreydi
            self.remember_network(&mut c);
        }
        for gone in lock.own.iter().filter(|o| !c.own.iter().any(|n| n.id == o.id)).map(|o| o.id.clone()).collect::<Vec<_>>() {
            c.remove_own(&gone);
        }
        if !c.enabled {
            // Sürmekte olan arama korumayı geri açmasın.
            self.cancel.store(true, Ordering::SeqCst);
        }
        // Arama sürerken yöntem değişmez; arama bitince güncel ayar uygulanır.
        if !self.busy.load(Ordering::SeqCst) || !c.enabled {
            self.apply(&c);
        }
        *lock = c.clone();
        drop(lock);
        if self.trial {
            return "ok".into();
        }
        c.save().map_or_else(|e| format!("hata={e}"), |_| "ok".into())
    }

    fn set_dns(&self, url: &str, admin: &dyn Fn() -> bool) -> String {
        if dns::split_url(url).is_none() {
            return format!("hata={}", msg("err.dns-url", &[]));
        }
        if !admin() {
            return format!("hata={}", msg("err.need-admin", &[]));
        }
        if self.engine.doh().test_url(url).is_none() {
            return format!("hata={}", msg("err.dns-url-silent", &[]));
        }
        {
            let mut c = self.config.lock().unwrap();
            (c.dns, c.dns_url) = (dns::OWN.into(), url.into());
        }
        let c = self.config();
        self.save(c)
    }

    /// Tek bir yöntemi, seçili yönteme dokunmadan dener.
    fn try_one(&self, id: &str, s: Strategy) {
        let c = self.config();
        let name = label(&c, id);
        self.say(msg("msg.resolving", &[]), "");
        let targets = self.targets(&c);
        if targets.is_empty() {
            return self.say(msg("msg.no-address", &[]), "fail");
        }
        self.say(msg("msg.trying", &["1", "1", &name]), "");
        if !self.try_method(&c, Some(s)) {
            return self.say(msg("msg.need-on", &[]), "fail");
        }
        let n = probe::all(&targets).iter().filter(|x| **x).count();
        self.say(msg("msg.tried", &[&name, &targets.len().to_string(), &n.to_string()]), if n > 0 { "ok" } else { "fail" });
    }

    fn remember_network(&self, c: &mut Config) {
        if let (true, Some(k)) = (c.per_network, self.net.lock().unwrap().as_ref()) {
            c.remember(k);
        }
    }

    fn background(self: &Arc<Self>, work: impl FnOnce(&Controller) + Send + 'static) -> String {
        if self.busy.swap(true, Ordering::SeqCst) {
            return "ok".into();
        }
        self.cancel.store(false, Ordering::SeqCst);
        let me = self.clone();
        std::thread::spawn(move || {
            work(&me);
            me.busy.store(false, Ordering::SeqCst);
            // Arama sırasında değişmiş olabilecek ayarı yerine koy.
            let c = me.config.lock().unwrap();
            me.apply(&c);
            drop(c);
            sys::trim_memory();
        });
        "ok".into()
    }

    fn status(&self) -> String {
        let c = self.config();
        let r = self.report.lock().unwrap();
        let mut s = format!(
            "trial={}\npause={}\nenabled={}\nrunning={}\nbusy={}\nerror={}\nisp={}\nmethod={}\nconnections={}\nqueries={}\nmemory={:.1}\ntext={}\nresult={}\ndns_ms={}\n",
            self.trial as u8,
            self.pause_left().map_or(0, |d| d.as_secs().div_ceil(60)),
            c.enabled as u8,
            self.engine.running() as u8,
            self.busy.load(Ordering::SeqCst) as u8,
            self.engine.error(),
            c.isp,
            c.method,
            self.engine.connections(),
            self.engine.queries(),
            sys::memory_mb(),
            r.text,
            r.result,
            r.dns_ms.map_or(String::new(), |v| v.to_string()),
        );
        let trials: Vec<String> = r.trials.iter().map(|t| format!("{}:{}/{}", t.0, t.1, t.2)).collect();
        let e = self.event.lock().unwrap();
        s.push_str(&format!("trials={}\nevent={}\nevent_text={}\nnetworks={}\n", trials.join(" "), e.0, e.1, c.networks.len()));
        for x in &c.sites {
            if let Some(ok) = r.sites.get(&x.name) {
                s.push_str(&format!("state:{}={}\n", x.name, *ok as u8));
            }
        }
        s
    }

    /// Listedeki açık sitelerin gerçek adresleri.
    fn targets(&self, c: &Config) -> Vec<Target> {
        let found: Vec<Option<Target>> = std::thread::scope(|s| {
            let jobs: Vec<_> = c
                .sites
                .iter()
                .filter(|x| x.on)
                .take(12)
                .map(|x| {
                    s.spawn(move || {
                        let host = x.domains[0].clone();
                        let ip = self.engine.doh().resolve(&host, &c.dns)?;
                        Some(Target { name: x.name.clone(), host, ip })
                    })
                })
                .collect();
            jobs.into_iter().map(|j| j.join().ok().flatten()).collect()
        });
        found.into_iter().flatten().collect()
    }

    fn remember(&self, targets: &[Target], ok: &[bool]) {
        let mut r = self.report.lock().unwrap();
        r.sites = targets.iter().map(|t| t.name.clone()).zip(ok.iter().copied()).collect();
    }

    /// Şu anki ayarla siteleri dener. Dönen değer: denenen siteler ve açılanlar.
    fn check(&self) -> (usize, Vec<String>) {
        let c = self.config();
        let t = Instant::now();
        let first = self.engine.doh().resolve("example.com", &c.dns);
        self.report.lock().unwrap().dns_ms = first.map(|_| t.elapsed().as_millis());
        let targets = self.targets(&c);
        let ok = probe::all(&targets);
        self.remember(&targets, &ok);
        let good = targets.iter().zip(&ok).filter(|x| *x.1).map(|x| x.0.name.clone()).collect();
        (targets.len(), good)
    }

    /// Sağlayıcının yöntemlerini sırayla gerçek sitelerde dener ve çalışanı seçer.
    fn tune(&self, isp: &'static methods::Isp) -> bool {
        let was_off = !self.config().enabled;
        self.tune_inner(isp);
        let ok = self.report.lock().unwrap().result == "ok";
        if !ok && was_off {
            self.config.lock().unwrap().enabled = false; // sonuç yoksa eski haline dön
        }
        ok
    }

    /// Motoru arama için ayarlar. Kullanıcı bu arada korumayı kapattıysa dokunmaz.
    fn try_method(&self, c: &Config, s: Option<methods::Strategy>) -> bool {
        // Kilit altında: kapatma isteğiyle yarışmasın.
        let now = self.config.lock().unwrap();
        if self.cancel.load(Ordering::SeqCst) || !now.enabled || self.pause_left().is_some() {
            return false;
        }
        self.engine.apply(c, Method::Try(s));
        true
    }

    fn tune_inner(&self, isp: &'static methods::Isp) {
        {
            let mut c = self.config.lock().unwrap();
            c.enabled = true;
            if self.trial {
                c.isp = isp.id.into(); // sonuç çıkmasa da kullanıcının seçimiyle kurulsun
            }
        }
        let c = self.config();
        {
            let mut r = self.report.lock().unwrap();
            r.sites.clear();
            r.trials.clear();
        }
        self.say(msg("msg.resolving", &[]), "");
        let targets = self.targets(&c);
        if targets.is_empty() {
            return self.say(msg("msg.no-address", &[]), "fail");
        }

        self.say(msg("msg.plain", &[]), "");
        if !self.try_method(&c, None) {
            return self.say(msg("msg.cancelled", &[]), "");
        }
        if !self.engine.running() {
            return self.say(self.engine.error(), "fail");
        }
        let plain = probe::all(&targets);
        self.remember(&targets, &plain);
        let blocked: Vec<Target> = targets.iter().zip(&plain).filter(|x| !x.1).map(|x| x.0.clone()).collect();
        if blocked.is_empty() {
            return self.nothing_blocked(&c, isp, &targets);
        }

        // Hazır yöntemler, ardından kullanıcının yaptıkları.
        let mut order: Vec<(String, Option<Strategy>)> = isp.order().iter().map(|m| (m.id.to_string(), m.strategy)).collect();
        order.extend(c.own.iter().map(|o| (o.id.clone(), Some(o.strategy))));
        let mut best: Option<(usize, Vec<bool>, usize)> = None;
        // Her engelli site için onu en az bir kez açan yöntemler
        let mut works: Vec<Vec<usize>> = vec![vec![]; blocked.len()];
        for (i, (id, strategy)) in order.iter().enumerate() {
            self.say(msg("msg.trying", &[&(i + 1).to_string(), &order.len().to_string(), &label(&c, id)]), "");
            if !self.try_method(&c, *strategy) {
                return self.say(msg("msg.cancelled", &[]), "");
            }
            let ok = probe::all(&blocked);
            let n = ok.iter().filter(|x| **x).count();
            for (w, _) in works.iter_mut().zip(&ok).filter(|x| *x.1) {
                w.push(i);
            }
            self.report.lock().unwrap().trials.push((id.clone(), n, blocked.len()));
            if n > best.as_ref().map_or(0, |b| b.2) {
                // Şans eseri açılmış olmasın: aynı yöntem ikinci kez de çalışmalı.
                let again = probe::all(&blocked);
                let both: Vec<bool> = ok.iter().zip(&again).map(|x| *x.0 && *x.1).collect();
                let n = both.iter().filter(|x| **x).count();
                if n > best.as_ref().map_or(0, |b| b.2) {
                    best = Some((i, both, n));
                }
                if n == blocked.len() {
                    break;
                }
            }
        }
        if self.cancel.load(Ordering::SeqCst) {
            return self.say(msg("msg.cancelled", &[]), "");
        }
        let Some((chosen, mut ok, mut n)) = best else {
            return self.say(
                msg("msg.none", &[&blocked.len().to_string()]),
                "fail",
            );
        };
        // Genel yöntemin açamadığı siteler için, onları açan yöntemi ayrıca doğrula.
        let verify = |j: usize, k: usize| {
            self.say(msg("msg.trying-site", &[&blocked[j].name, &label(&c, &order[k].0)]), "");
            let one = std::slice::from_ref(&blocked[j]);
            self.try_method(&c, order[k].1).then(|| probe::all(one)[0] && probe::all(one)[0])
        };
        let Some(extra) = exceptions(&ok, &works, chosen, verify) else {
            return self.say(msg("msg.cancelled", &[]), "");
        };
        let mut auto = vec![];
        for (j, k) in extra {
            auto.push((blocked[j].name.clone(), order[k].0.clone()));
            ok[j] = true;
            n += 1;
        }
        let id = &order[chosen].0;
        let special = auto.len();
        let all: Vec<bool> = targets.iter().zip(&plain).map(|(t, p)| *p || blocked.iter().zip(&ok).any(|(b, o)| b.name == t.name && *o)).collect();
        self.remember(&targets, &all);
        self.choose(isp, id, targets.iter().zip(&all).filter(|x| *x.1).map(|x| x.0.name.clone()).collect(), auto);
        let (name, blocked, n) = (label(&c, id), blocked.len().to_string(), n.to_string());
        self.say(if special == 0 { msg("msg.done", &[&name, &blocked, &n]) } else { msg("msg.done-split", &[&name, &blocked, &n, &special.to_string()]) }, "ok");
    }

    /// Şifreli DNS tek başına yetiyor. Sistemin DNS'i yanlış adres veriyorsa onu, vermiyorsa sağlayıcının ilk yöntemini seç.
    fn nothing_blocked(&self, c: &Config, isp: &'static methods::Isp, targets: &[Target]) {
        if !self.try_method(&Config { dns: "off".into(), ..c.clone() }, None) {
            return self.say(msg("msg.cancelled", &[]), "");
        }
        let system: Vec<Target> = targets
            .iter()
            .map(|t| {
                let ip = (t.host.as_str(), 443).to_socket_addrs().ok().and_then(|mut a| a.find_map(|x| if let std::net::IpAddr::V4(v) = x.ip() { Some(v) } else { None }));
                Target { ip: ip.unwrap_or(Ipv4Addr::LOCALHOST), ..t.clone() }
            })
            .collect();
        let names = targets.iter().map(|t| t.name.clone()).collect();
        if probe::all(&system).iter().all(|x| *x) {
            self.choose(isp, isp.default_method(), names, vec![]);
            self.say(msg("msg.open-anyway", &[]), "fail");
        } else {
            self.choose(isp, "dns", names, vec![]);
            self.say(msg("msg.dns-only", &[]), "ok");
        }
    }

    fn choose(&self, isp: &methods::Isp, method: &str, good: Vec<String>, auto: Vec<(String, String)>) {
        let mut c = self.config.lock().unwrap();
        c.isp = isp.id.into();
        c.method = method.into();
        c.good = good;
        c.auto = auto;
        self.remember_network(&mut c);
        self.persist(&c);
    }

    /// Geçici çalışmada diske yazmaz.
    fn persist(&self, c: &Config) {
        if !self.trial {
            let _ = c.save();
        }
    }

    /// Ağ değişimini ve kapanan siteleri izler.
    fn watch(self: &Arc<Self>) {
        const PERIOD: Duration = Duration::from_secs(20 * 60);
        let mut last_tune: Option<Instant> = None;
        let mut next_check = Instant::now() + Duration::from_secs(60);
        let mut failed = false;
        let mut next_start = Instant::now() + Duration::from_secs(30);
        loop {
            let expired = {
                let mut p = self.paused.lock().unwrap();
                let over = p.is_some_and(|t| t <= Instant::now());
                if over {
                    *p = None;
                }
                over
            };
            if expired {
                self.apply(&self.config.lock().unwrap());
                self.notify(msg("event.resumed", &[]));
            }
            let c = self.config();
            let now_failed = c.enabled && self.pause_left().is_none() && !self.engine.running();
            if now_failed && !failed {
                self.notify(msg("event.stopped", &[]));
            }
            failed = now_failed;
            // Sürücü geç hazır olmuş ya da motor durmuş olabilir: yarım dakikada bir yeniden dene.
            if now_failed && Instant::now() >= next_start && !self.busy.load(Ordering::SeqCst) {
                next_start = Instant::now() + Duration::from_secs(30);
                self.apply(&self.config.lock().unwrap());
            }

            if let Some(key) = network::current() {
                let old = self.net.lock().unwrap().replace(key.clone());
                if old.as_ref() != Some(&key) {
                    self.engine.doh().reset(); // eski ağın bağlantıları artık geçersiz
                    if c.per_network && !self.exclusively(|| self.enter_network(&key, old.is_none())) {
                        *self.net.lock().unwrap() = old; // şu an yapılamadı, sonraki turda dene
                    }
                }
            }
            if Instant::now() >= next_check {
                next_check = Instant::now() + PERIOD;
                if last_tune.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                    self.exclusively(|| {
                        if self.repair() {
                            last_tune = Some(Instant::now());
                        }
                    });
                }
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }

    /// Koruma kapalıysa ya da başka bir test sürüyorsa hiçbir şey yapmaz ve false döner.
    fn exclusively(&self, work: impl FnOnce()) -> bool {
        if !self.engine.running() || self.busy.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.cancel.store(false, Ordering::SeqCst);
        work();
        self.busy.store(false, Ordering::SeqCst);
        self.apply(&self.config.lock().unwrap());
        sys::trim_memory();
        true
    }

    fn enter_network(&self, key: &str, startup: bool) {
        let known = {
            let mut c = self.config.lock().unwrap();
            let known = c.networks.iter().find(|n| n.key == key).cloned();
            if let Some(n) = &known {
                let changed = c.method != n.method;
                (c.isp, c.method, c.good, c.auto) = (n.isp.clone(), n.method.clone(), n.good.clone(), n.auto.clone());
                c.remember(key);
                self.apply(&c);
                self.persist(&c);
                if changed {
                    self.notify(msg("event.network", &[&label(&c, &n.method)]));
                }
            } else if startup && c.networks.is_empty() {
                c.remember(key); // kurulumun yapıldığı ağ
                self.persist(&c);
                return;
            }
            known.is_some()
        };
        if known {
            return;
        }
        // İlk kez görülen ağ: şimdiki yöntem burada da çalışıyorsa aynen kalsın.
        std::thread::sleep(Duration::from_secs(3));
        let (tried, good) = self.check();
        if tried == 0 {
            // Bağlantı henüz oturmadı; bir sonraki turda yeniden bak.
            *self.net.lock().unwrap() = None;
            return;
        }
        if good.is_empty() && self.config().autofix {
            if let Some(isp) = methods::isp("diger") {
                let ok = self.tune(isp);
                self.report_tune(ok, "event.network");
            }
        } else {
            let mut c = self.config.lock().unwrap();
            c.good = good;
            c.remember(key);
            self.persist(&c);
        }
    }

    fn report_tune(&self, ok: bool, success: &str) {
        let c = self.config();
        let m = label(&c, &c.method);
        self.notify(if ok { msg(success, &[&m]) } else { msg("event.failed", &[]) });
    }

    /// Daha önce açılan sitelerin hepsi kapandıysa yöntemi yeniden arar. Dönen değer: arama yapıldı mı?
    fn repair(&self) -> bool {
        let c = self.config();
        if !c.enabled || !c.autofix {
            return false;
        }
        // Listeden silinen ya da kapatılan siteler ölçüt olamaz.
        let expected: Vec<&String> = c.good.iter().filter(|g| c.sites.iter().any(|s| s.on && s.name == **g)).collect();
        if expected.is_empty() {
            let (_, good) = self.check();
            let mut now = self.config.lock().unwrap();
            now.good = good;
            self.remember_network(&mut now);
            self.persist(&now);
            return false;
        }
        let broken = || {
            let (tried, good) = self.check();
            tried > 0 && !expected.iter().any(|g| good.contains(g))
        };
        if !broken() {
            return false;
        }
        std::thread::sleep(Duration::from_secs(30)); // kısa kesinti olabilir
        if !broken() {
            return false;
        }
        let Some(isp) = methods::isp(&c.isp) else { return false };
        let ok = self.tune(isp);
        if self.cancel.load(Ordering::SeqCst) {
            return true; // kullanıcı durdurdu, bildirim gereksiz
        }
        self.report_tune(ok, "event.fixed");
        true
    }
}

/// Kurulumdan önceki yönetici işlemi. Arayüz kapanınca her şeyi eski haline getirir.
pub fn run_trial(parent: u32) -> Result<(), String> {
    setup::pin_exe()?;
    let dir = setup::unpack()?;
    crate::divert::load(&dir)?;
    let paused = setup::pause_rivals();
    let result = Controller::new(true).map(|c| {
        c.start();
        let me = c.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            sys::wait_exit(parent);
            let _ = tx.send(());
        });
        while rx.recv_timeout(Duration::from_millis(200)) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            if me.installed.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(300)); // son yanıt karşıya ulaşsın
                return true;
            }
        }
        c.stop();
        false
    });
    if result != Ok(true) {
        setup::stop_our_driver();
        setup::resume_rivals(&paused);
        if !setup::installed() {
            let _ = setup::remove_files();
        }
    }
    result.map(|_| ())
}

/// Arayüzün durum metninden okuduğu özet.
pub struct Status {
    raw: String,
}

impl Status {
    pub fn new(raw: String) -> Status {
        Status { raw }
    }

    pub fn get(&self, k: &str) -> &str {
        value(&self.raw, k)
    }

    pub fn flag(&self, k: &str) -> bool {
        self.get(k) == "1"
    }

    pub fn site(&self, name: &str) -> Option<bool> {
        match self.get(&format!("state:{name}")) {
            "" => None,
            v => Some(v == "1"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_the_main_method_misses_get_their_own() {
        // 0. site genelle açık; 1.'yi 2 ve 4 açmıştı ama 2 ikinci kez tutmadı; 2.'yi hiçbiri açmadı; 3.'yü yalnızca genel, o da bir kez
        let ok = [true, false, false, false];
        let works = [vec![0, 1], vec![2, 4], vec![], vec![1]];
        let mut asked = vec![];
        let r = exceptions(&ok, &works, 1, |j, k| {
            asked.push((j, k));
            Some(k == 4)
        });
        assert_eq!((r, asked), (Some(vec![(1, 4)]), vec![(1, 2), (1, 4)]));
        assert_eq!(exceptions(&ok, &works, 1, |_, _| None), None);
    }

    fn no() -> bool {
        false
    }

    #[test]
    fn only_an_administrator_changes_the_dns_address() {
        let c = quiet();
        assert!(c.execute("SETDNS\nhttps://dns.google", &no).contains("err.need-admin"));
        assert!(c.execute("SETDNS\nhttp://dns.google", &|| true).contains("err.dns-url"));
        assert!(c.config().dns_url.is_empty());
        // Ayar kaydederken de sızmaz
        let mut evil = c.config();
        (evil.dns, evil.dns_url) = ("ozel".into(), "https://kotu.example/x".into());
        c.execute(&format!("SAVE\n{}", evil.encode()), &no);
        assert_eq!((c.config().dns.as_str(), c.config().dns_url.as_str()), ("cloudflare", ""));
        assert_eq!(c.execute("SETDNS\nhttps://dns.google", &|| true), "ok");
        assert_eq!((c.config().dns.as_str(), c.config().dns_url.as_str()), ("ozel", "https://dns.google"));
        c.execute(&format!("SAVE\n{}", evil.encode()), &no);
        assert_eq!(c.config().dns_url, "https://dns.google", "kayıtlı adres değiştirilemez");
        (evil.dns, evil.dns_url) = ("google".into(), String::new());
        c.execute(&format!("SAVE\n{}", evil.encode()), &no);
        assert_eq!((c.config().dns.as_str(), c.config().dns_url.as_str()), ("google", ""));
    }

    #[test]
    fn own_methods_are_kept_and_cleaned_up() {
        let c = quiet();
        let mut n = Config { enabled: false, ..c.config() };
        n.own = vec![methods::Own { id: "ozel1".into(), name: "Deneme".into(), strategy: Strategy { split2: true, ..methods::NONE } }];
        n.method = "ozel1".into();
        n.sites[0].method = "ozel1".into();
        assert_eq!(c.execute(&format!("SAVE\n{}", n.encode()), &no), "ok");
        assert!(c.config().method == "ozel1" && c.config().sites[0].method == "ozel1");
        assert_eq!(label(&c.config(), "ozel1"), "Deneme");
        n.own.clear();
        c.execute(&format!("SAVE\n{}", n.encode()), &no);
        assert!(c.config().method != "ozel1" && c.config().sites[0].method.is_empty());
        assert!(c.execute("TRY\nozel1", &no).starts_with("hata=") && c.execute("DIAG\n<x>", &no).starts_with("hata="));
    }

    fn quiet() -> Arc<Controller> {
        Controller::new(true).unwrap() // koruma kapalı, diske yazmaz
    }

    #[test]
    fn known_network_restores_its_method() {
        let c = quiet();
        {
            let mut g = c.config.lock().unwrap();
            (g.isp, g.method) = ("superonline".into(), "md5".into());
            g.remember("aaaaaaaaaaaa");
            (g.isp, g.method) = ("turktelekom".into(), "dengeli".into());
            g.remember("bbbbbbbbbbbb");
        }
        c.enter_network("aaaaaaaaaaaa", false);
        assert_eq!((c.config().isp.as_str(), c.config().method.as_str()), ("superonline", "md5"));
        assert_eq!(c.event.lock().unwrap().1, msg("event.network", &["@method.md5"]));
        let id = c.event.lock().unwrap().0;
        c.enter_network("aaaaaaaaaaaa", false); // aynı yöntem: bildirim yok
        assert_eq!(c.event.lock().unwrap().0, id);
    }

    #[test]
    fn first_network_is_remembered_quietly() {
        let c = quiet();
        c.enter_network("aaaaaaaaaaaa", true);
        assert_eq!(c.config().networks.len(), 1);
        assert_eq!(c.event.lock().unwrap().1, "");
    }

    #[test]
    fn turning_off_stops_a_running_search() {
        let c = quiet();
        c.config.lock().unwrap().enabled = true;
        assert!(!c.cancel.load(Ordering::SeqCst));
        c.execute("TOGGLE\n0", &no);
        assert!(!c.try_method(&Config::default(), None));
        assert!(!c.engine.running());
    }

    #[test]
    fn saving_keeps_service_owned_fields() {
        let c = quiet();
        {
            let mut g = c.config.lock().unwrap();
            g.good = vec!["Discord".into()];
            g.remember("aaaaaaaaaaaa");
        }
        let text = Config { enabled: false, networks: vec![], good: vec![], http: false, ..Config::default() }.encode();
        assert_eq!(c.execute(&format!("SAVE\n{text}"), &no), "ok");
        let now = c.config();
        assert!(!now.http && now.good == ["Discord"] && now.networks.len() == 1);
    }

    #[test]
    fn pause_keeps_the_setting_and_ends() {
        let c = quiet();
        assert!(c.execute("PAUSE\n15", &no).starts_with("hata=")); // zaten kapalı
        c.config.lock().unwrap().enabled = true;
        assert_eq!(c.execute("PAUSE\n15", &no), "ok");
        let s = Status::new(c.execute("STATUS", &no));
        assert_eq!((s.get("pause"), s.get("enabled"), s.get("running")), ("15", "1", "0"));
        assert!(!c.try_method(&Config::default(), None));
        for bad in ["", "-1", "x", "99999"] {
            assert!(c.execute(&format!("PAUSE\n{bad}"), &no).starts_with("hata="), "{bad}");
        }
        *c.paused.lock().unwrap() = Some(Instant::now());
        assert!(c.pause_left().is_none());
        c.execute("PAUSE\n15", &no);
        c.execute("TOGGLE\n0", &no); // elle kapatmak duraklatmayı bitirir
        assert!(c.paused.lock().unwrap().is_none() && !c.config().enabled);
    }

    #[test]
    fn unknown_commands_are_refused() {
        let c = quiet();
        for m in ["", "X", "TEST\nyok", "status"] {
            assert!(c.execute(m, &no).starts_with("hata="), "{m}");
        }
        assert!(c.execute("STATUS", &no).contains("trial=1"));
    }
}