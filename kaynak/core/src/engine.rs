//! Paket motoru. Filtre çekirdekte çalıştığı için indirme, oyun ve video trafiği buraya gelmez;
//! yalnızca bağlantı açılışları ve DNS sorguları görülür. Açılmış TLS bağlantılarının verisi (0x17) de elenir.

use crate::apps;
use crate::config::{self, Config, Quic as QuicMode};
use crate::desync::{self, Input};
use crate::divert::{self, Addr, Handle};
use crate::dns::{self, Doh};
use crate::i18n::msg;
use crate::methods::Strategy;
use crate::quic::{Hello, Name};
use crate::sys;
use crate::packet::{find_http_host, find_sni, is_hello, put16, quic_refusal, ttl_offset, Host, Pkt};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const MAIN_FILTER: &str = "!loopback and !impostor and (\
(outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0 and ((tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03) or (tcp.Psh and (tcp.Payload[0] != 0x17 or tcp.Payload[1] != 0x03)))) or \
(outbound and tcp.DstPort == 80 and (tcp.Payload32[0] == 0x47455420 or tcp.Payload32[0] == 0x504F5354 or tcp.Payload32[0] == 0x48454144)) or \
(inbound and (tcp.SrcPort == 443 or tcp.SrcPort == 80) and tcp.Syn and tcp.Ack) or \
(outbound and udp.DstPort == 53) or \
(outbound and ((udp.DstPort >= 50000 and udp.DstPort <= 50100) or (udp.DstPort >= 19294 and udp.DstPort <= 19344)) and \
((udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046) or (udp.PayloadLength >= 20 and udp.Payload32[1] == 0x2112A442))))";

/// QUIC başlangıç paketleri geçirilmez ve hemen reddedilir; tarayıcı beklemeden TCP'ye döner.
pub const QUIC_FILTER: &str = "!loopback and outbound and udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0";

const MAX_HELLO: usize = 16_389;

struct Rules {
    strategy: Option<Strategy>,
    /// Siteye özel yöntemler: alan adı ve yöntem.
    own: HashMap<String, Option<Strategy>>,
    only_selected: bool,
    quic: QuicMode,
    /// Dokunulmayan programlar.
    apps: HashSet<String>,
    http: bool,
    voice: bool,
    dns: String,
    on: HashSet<String>,
    off: HashSet<String>,
}

impl Rules {
    fn applies(&self, host: &str) -> bool {
        config::matches(&self.on, host) || (!self.only_selected && !config::matches(&self.off, host))
    }

    fn strategy_for(&self, host: &str) -> Option<&Strategy> {
        let mut h = host;
        while !self.own.is_empty() {
            if let Some(s) = self.own.get(h) {
                return s.as_ref();
            }
            let Some((_, rest)) = h.split_once('.') else { break };
            h = rest;
        }
        self.strategy.as_ref()
    }

    /// Bu siteye QUIC ile bağlanılması engellensin mi? None: site adı okunamadı.
    fn blocks_quic(&self, host: Option<&str>) -> bool {
        match (self.quic, host) {
            (QuicMode::Off, _) => false,
            (QuicMode::Listed, h) => h.is_some_and(|h| config::matches(&self.on, h)),
            (QuicMode::All, Some(h)) => self.applies(h),
            (QuicMode::All, None) => !self.only_selected,
        }
    }

    /// Site adına bakmaya gerek yok mu: hepsi engelleniyor.
    fn blocks_all_quic(&self) -> bool {
        self.quic == QuicMode::All && !self.only_selected && self.off.is_empty() && self.apps.is_empty()
    }

    fn exempt(&self, b: &[u8], p: &Pkt) -> bool {
        !self.apps.is_empty() && apps::owner(p.tcp, p.v6, p.src_port(b)).is_some_and(|n| self.apps.contains(&n))
    }
}

struct Shared {
    rules: RwLock<Arc<Rules>>,
    doh: Doh,
    connections: AtomicU32,
    queries: AtomicU32,
    error: Mutex<String>,
    /// Teşhis sırasında hiç dokunulmayan tek site.
    bare: Mutex<Option<String>>,
}

impl Shared {
    fn is_bare(&self, host: &str) -> bool {
        self.bare.lock().unwrap().as_deref() == Some(host)
    }
}

struct Active {
    main: Arc<Handle>,
    quic: Option<Quic>,
    thread: JoinHandle<()>,
}

/// QUIC açılışlarını reddeden ikinci, küçük döngü.
struct Quic {
    h: Arc<Handle>,
    thread: Option<JoinHandle<()>>,
}

impl Quic {
    fn start(h: Handle, shared: Arc<Shared>) -> Option<Quic> {
        let h = Arc::new(h);
        let own = h.clone();
        let thread = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || reject_quic(&own, &shared)).ok()?;
        Some(Quic { h, thread: Some(thread) })
    }
}

impl Drop for Quic {
    fn drop(&mut self) {
        self.h.shutdown();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Bir QUIC bağlantısının açılışı: site adı toplanır, karar bir kez verilir.
struct Opening {
    hello: Hello,
    packets: u8,
    block: Option<bool>,
    since: Instant,
}

#[derive(Default)]
struct Openings(HashMap<u64, Opening>);

impl Openings {
    /// Bu paket reddedilsin mi? Ad henüz tamam değilse paket geçer; devamı gelince karar verilir.
    fn block(&mut self, b: &[u8], p: &Pkt, rules: &Rules) -> bool {
        if rules.blocks_all_quic() {
            return true;
        }
        let flow = key((p.dst(b), p.src_port(b)));
        if self.0.len() >= 512 {
            self.0.retain(|_, o| o.since.elapsed() < Duration::from_secs(10));
            if self.0.len() >= 512 {
                self.0.clear();
            }
        }
        let new = || Opening { hello: Hello::default(), packets: 0, block: None, since: Instant::now() };
        let o = self.0.entry(flow).or_insert_with(new);
        if o.since.elapsed() > Duration::from_secs(10) {
            *o = new(); // aynı bağlantı noktası sonradan başka siteye kullanılmış olabilir
        }
        if let Some(v) = o.block {
            return v;
        }
        if o.packets == 0 && rules.exempt(b, p) {
            o.block = Some(false);
            return false;
        }
        o.packets += 1;
        let host = match o.hello.add(p.payload(b)) {
            Name::More if o.packets < 4 => return false,
            Name::More => None,
            Name::Done(h) => h,
        };
        let v = rules.blocks_quic(host.as_deref());
        o.hello = Hello::default(); // karar verildi, toplanan parçalar bellekte kalmasın
        o.block = Some(v);
        v
    }
}

fn reject_quic(h: &Handle, shared: &Shared) {
    let mut openings = Openings::default();
    let mut buf = vec![0u8; 65_600];
    loop {
        match h.recv(&mut buf) {
            Ok((n, mut addr)) => {
                let rules = shared.rules.read().unwrap().clone();
                let p = Pkt::parse(&buf[..n]);
                if p.is_some_and(|p| !openings.block(&buf[..n], &p, &rules)) {
                    h.send(&buf[..n], &addr);
                    continue;
                }
                if let Some(mut r) = p.and_then(|p| quic_refusal(&buf[..n], &p)) {
                    addr.set_inbound();
                    divert::checksums(&mut r, &mut addr);
                    h.send(&r, &addr);
                }
            }
            Err(122) => {}
            Err(_) => return,
        }
    }
}

pub struct Engine {
    shared: Arc<Shared>,
    active: Mutex<Option<Active>>,
}

/// Yöntem araması sırasında ayardaki yöntemin yerine geçen değer.
pub enum Method {
    FromConfig,
    Try(Option<Strategy>),
}

impl Engine {
    pub fn new() -> Result<Engine, String> {
        let doh = Doh::new().map_err(|e| e.to_string())?;
        let rules = Rules { strategy: None, own: HashMap::new(), quic: QuicMode::All, apps: HashSet::new(), only_selected: false, http: false, voice: false, dns: "off".into(), on: HashSet::new(), off: HashSet::new() };
        let shared = Shared {
            rules: RwLock::new(Arc::new(rules)),
            doh,
            connections: AtomicU32::new(0),
            queries: AtomicU32::new(0),
            error: Mutex::default(),
            bare: Mutex::default(),
        };
        Ok(Engine { shared: Arc::new(shared), active: Mutex::new(None) })
    }

    pub fn doh(&self) -> &Doh {
        &self.shared.doh
    }

    /// `host` için hiçbir şey yapmadan `work` çalıştırır; diğer siteler korunmaya devam eder.
    pub fn untouched<T>(&self, host: &str, work: impl FnOnce() -> T) -> T {
        *self.shared.bare.lock().unwrap() = Some(host.into());
        let r = work();
        *self.shared.bare.lock().unwrap() = None;
        r
    }

    pub fn connections(&self) -> u32 {
        self.shared.connections.load(Ordering::Relaxed)
    }

    pub fn queries(&self) -> u32 {
        self.shared.queries.load(Ordering::Relaxed)
    }

    pub fn error(&self) -> String {
        self.shared.error.lock().unwrap().clone()
    }

    pub fn running(&self) -> bool {
        self.active.lock().unwrap().as_ref().is_some_and(|a| !a.thread.is_finished())
    }

    /// Ayarı uygular. Yöntem ve site değişiklikleri motoru durdurmadan geçerli olur.
    pub fn apply(&self, c: &Config, m: Method) {
        let pick = |on: bool| c.sites.iter().filter(|s| s.on == on).flat_map(|s| s.domains.clone()).collect();
        let trying = matches!(m, Method::Try(_));
        self.shared.doh.set_custom(&c.dns_url);
        let special = |s: &config::Site| c.site_method(s).map(|m| (s.domains.clone(), c.strategy(m)));
        let own = if trying { HashMap::new() } else { c.sites.iter().filter(|s| s.on).filter_map(special).flat_map(|(d, m)| d.into_iter().map(move |d| (d, m))).collect() };
        *self.shared.rules.write().unwrap() = Arc::new(Rules {
            strategy: match m {
                Method::FromConfig => c.strategy(&c.method),
                Method::Try(s) => s,
            },
            own,
            quic: c.quic,
            apps: c.apps.iter().cloned().collect(),
            only_selected: c.only_selected && !trying,
            http: c.http,
            voice: c.voice,
            dns: c.dns.clone(),
            on: pick(true),
            off: if trying { HashSet::new() } else { pick(false) },
        });

        let mut active = self.active.lock().unwrap();
        if active.as_ref().is_some_and(|a| a.thread.is_finished()) {
            *active = None; // motor beklenmedik şekilde durmuştu
        }
        if !c.enabled {
            Self::halt(&mut active);
            return;
        }
        if active.is_none() {
            *active = self.start();
        }
        if let Some(a) = active.as_mut() {
            if a.quic.as_ref().is_some_and(|q| q.thread.as_ref().is_none_or(|t| t.is_finished())) {
                a.quic = None;
            }
            match (c.quic != QuicMode::Off, &a.quic) {
                (true, None) => a.quic = self.open(QUIC_FILTER, 1).and_then(|h| Quic::start(h, self.shared.clone())),
                (false, Some(_)) => a.quic = None,
                _ => {}
            }
        }
    }

    pub fn stop(&self) {
        Self::halt(&mut self.active.lock().unwrap());
    }

    fn halt(active: &mut Option<Active>) {
        if let Some(a) = active.take() {
            a.main.shutdown();
            let _ = a.thread.join();
        }
    }

    fn start(&self) -> Option<Active> {
        self.shared.error.lock().unwrap().clear();
        let main = Arc::new(self.open(MAIN_FILTER, 0)?);
        self.shared.doh.reset();
        let (jobs, rx) = sync_channel::<Job>(200);
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..dns::PARALLEL {
            let (rx, main, shared) = (rx.clone(), main.clone(), self.shared.clone());
            std::thread::Builder::new().stack_size(128 * 1024).spawn(move || dns_worker(&rx, &main, &shared)).ok()?;
        }
        let mut worker = Loop { h: main.clone(), shared: self.shared.clone(), jobs, pending: HashMap::new(), hops: HashMap::new() };
        let thread = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || worker.run()).ok()?;
        Some(Active { main, quic: None, thread })
    }

    fn open(&self, filter: &str, priority: i16) -> Option<Handle> {
        let mut code = 0;
        for _ in 0..5 {
            match Handle::open(filter, priority) {
                Ok(h) => return Some(h),
                Err(e) => code = e,
            }
            // Başka bir program sürücüyü yeni kapatıyorsa kısa süre beklemek yeter.
            if matches!(code, 5 | 87 | 577 | 1275) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        *self.shared.error.lock().unwrap() = match code {
            2 => msg("err.sys-missing", &[]),
            5 => msg("err.admin", &[]),
            577 => msg("err.signature", &[]),
            654 => msg("err.version", &[]),
            1275 => msg("err.blocked", &[]),
            _ => msg("err.open", &[&std::io::Error::from_raw_os_error(code as i32).to_string()]),
        };
        None
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Job {
    packet: Vec<u8>,
    pkt: Pkt,
    addr: Addr,
    provider: String,
}

fn dns_worker(rx: &Mutex<Receiver<Job>>, h: &Handle, shared: &Shared) {
    loop {
        let job = rx.lock().unwrap().recv();
        let Ok(Job { mut packet, pkt, mut addr, provider }) = job else { return };
        // Çözülemezse ya da ad yalnızca yerel/kurumsal sunucuda olabilirse asıl sorguyu bırak.
        if let Some(r) = shared.doh.query(pkt.payload(&packet), &provider) {
            if !(dns::is_nxdomain(&r) && dns::is_private_server(&pkt, &packet)) {
                packet = dns::build_reply(&packet, &pkt, &r);
                addr.set_inbound();
                shared.queries.fetch_add(1, Ordering::Relaxed);
            }
        }
        divert::checksums(&mut packet, &mut addr);
        h.send(&packet, &addr);
    }
}

/// İlk paketi gelmiş, devamı beklenen ClientHello.
struct Pending {
    packet: Vec<u8>,
    pkt: Pkt,
    addr: Addr,
    data: Vec<u8>,
    need: usize,
    start: u32,
    since: Instant,
}

struct Loop {
    h: Arc<Handle>,
    shared: Arc<Shared>,
    jobs: SyncSender<Job>,
    pending: HashMap<u64, Pending>,
    hops: HashMap<u64, u8>,
}

fn key(parts: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

impl Loop {
    fn run(&mut self) {
        // İşlemci doluyken (örneğin oyunda) paketler sıra beklemesin.
        sys::raise_priority();
        let mut buf = vec![0u8; 65_600];
        loop {
            match self.h.recv(&mut buf) {
                Ok((n, addr)) => {
                    if !self.handle(&buf[..n], addr) {
                        self.h.send(&buf[..n], &addr);
                    }
                }
                Err(122) => {}      // tampondan büyük paket
                Err(232) => return, // shutdown çağrıldı
                Err(e) => {
                    let text = msg("err.stopped", &[&std::io::Error::from_raw_os_error(e as i32).to_string()]);
                    *self.shared.error.lock().unwrap() = text;
                    return;
                }
            }
        }
    }

    /// true: paket burada ele alındı, aslı gönderilmeyecek.
    fn handle(&mut self, b: &[u8], addr: Addr) -> bool {
        let Some(p) = Pkt::parse(b) else { return false };
        if !p.tcp {
            if p.dst_port(b) != 53 {
                self.voice(b, p, addr);
                return false;
            }
            return addr.outbound() && self.dns(b, p, addr);
        }
        if !addr.outbound() {
            if self.hops.len() > 2048 {
                self.hops.clear();
            }
            self.hops.insert(key(p.src(b)), desync::estimate_hops(b[ttl_offset(p.v6)]));
            return false;
        }
        if p.dst_port(b) == 80 { self.http(b, p, addr) } else { self.tls(b, p, addr) }
    }

    /// Ses bağlantısının açılış paketinden önce iki sahte paket gönderir; aslı olduğu gibi gider.
    fn voice(&self, b: &[u8], p: Pkt, addr: Addr) {
        let rules = self.shared.rules.read().unwrap().clone();
        if rules.voice && rules.applies("discord.media") && !rules.exempt(b, &p) {
            let mut a = addr;
            let mut fake = desync::voice_fake(b, p);
            divert::checksums(&mut fake, &mut a);
            self.h.send(&fake, &a);
            self.h.send(&fake, &a);
        }
    }

    fn dns(&self, b: &[u8], pkt: Pkt, addr: Addr) -> bool {
        let provider = self.shared.rules.read().unwrap().dns.clone();
        if provider == "off" || dns::query_name(pkt.payload(b)).is_none_or(|n| dns::is_local(&n) || self.shared.is_bare(&n)) {
            return false;
        }
        self.jobs.try_send(Job { packet: b[..pkt.total].to_vec(), pkt, addr, provider }).is_ok()
    }

    fn tls(&mut self, b: &[u8], p: Pkt, addr: Addr) -> bool {
        if b[p.l4 + 13] & 0x02 != 0 {
            return false; // TCP Fast Open: SYN taşıyan paket bölünemez
        }
        let data = p.payload(b);
        let seq = p.seq(b);
        let flow = key((p.dst(b), p.src_port(b)));
        if let Some(mut q) = self.pending.remove(&flow) {
            let next = q.start.wrapping_add(q.data.len() as u32);
            if seq == next && q.data.len() + data.len() <= MAX_HELLO + 1500 {
                q.data.extend_from_slice(data);
                if q.data.len() < q.need {
                    self.pending.insert(flow, q);
                } else {
                    self.release(q);
                }
                return true;
            }
            // Yeniden gönderim ya da arada görmediğimiz parça: elimizdekiyle devam et.
            let again = seq == q.start;
            self.release(q);
            return again;
        }
        if !is_hello(data) {
            return false;
        }
        let need = 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
        if data.len() >= need || need > MAX_HELLO {
            self.hello(b, p, data, data.len().min(1360), data.len() >= need, addr);
            return true;
        }
        // Tarayıcıların büyük ClientHello'su iki pakete bölünür; site adı ikincide olabilir.
        self.pending.retain(|_, q| q.since.elapsed() < Duration::from_secs(3));
        if self.pending.len() >= 256 {
            return false;
        }
        self.pending.insert(
            flow,
            Pending { packet: b[..p.total].to_vec(), pkt: p, addr, data: data.to_vec(), need, start: seq, since: Instant::now() },
        );
        true
    }

    fn release(&mut self, q: Pending) {
        let seg = q.pkt.len().min(1460);
        self.hello(&q.packet, q.pkt, &q.data, seg, q.data.len() >= q.need, q.addr);
    }

    fn hello(&mut self, b: &[u8], p: Pkt, data: &[u8], max_seg: usize, complete: bool, addr: Addr) {
        let rules = self.shared.rules.read().unwrap().clone();
        let host = find_sni(data);
        let apply = match &host {
            Some(h) => rules.applies(&h.name) && !self.shared.is_bare(&h.name),
            None => !complete && !rules.only_selected,
        };
        let s = match &host {
            _ if !apply || rules.exempt(b, &p) => None,
            Some(h) => rules.strategy_for(&h.name),
            None => rules.strategy.as_ref(),
        };
        self.emit(b, p, data, max_seg, host.as_ref(), s, false, addr);
    }

    fn http(&mut self, b: &[u8], p: Pkt, addr: Addr) -> bool {
        let rules = self.shared.rules.read().unwrap().clone();
        let data = p.payload(b);
        let (true, Some(host)) = (rules.http, find_http_host(data)) else { return false };
        let Some(s) = rules.strategy_for(&host.name).filter(|_| rules.applies(&host.name) && !self.shared.is_bare(&host.name) && !rules.exempt(b, &p)) else {
            return false;
        };
        self.emit(b, p, data, data.len().min(1360), Some(&host), Some(s), true, addr);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(&self, b: &[u8], pkt: Pkt, data: &[u8], max_seg: usize, host: Option<&Host>, s: Option<&Strategy>, http: bool, addr: Addr) {
        let hops = self.hops.get(&key(pkt.dst(b))).copied().unwrap_or(0);
        if s.is_some() {
            self.shared.connections.fetch_add(1, Ordering::Relaxed);
        }
        for mut o in desync::build(&Input { packet: b, pkt, data, max_seg, host, hops, http }, s) {
            let mut a = addr;
            divert::checksums(&mut o.data, &mut a);
            if o.bad_sum {
                let at = pkt.l4 + 16;
                let v = u16::from_be_bytes([o.data[at], o.data[at + 1]]) ^ 0x5A5A;
                put16(&mut o.data, at, v);
            }
            a.seal_checksums();
            self.h.send(&o.data, &a);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::methods;
    use std::path::Path;

    #[test]
    fn filters_and_checksums() {
        divert::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/windivert")).unwrap();
        divert::check_filter(MAIN_FILTER).unwrap();
        divert::check_filter(QUIC_FILTER).unwrap();
        assert_eq!(size_of::<Addr>(), 80);
        for v6 in [false, true] {
            let mut b = desync::tests::tcp_packet(v6, b"veri", 1);
            let before = b.clone();
            divert::checksums(&mut b, &mut Addr::zero());
            assert_ne!(b, before);
        }
    }

    #[test]
    fn rules() {
        let set = |s: &str| HashSet::from([s.to_string()]);
        let mut r = Rules {
            strategy: Some(methods::NONE),
            own: HashMap::from([("roblox.com".to_string(), None)]),
            quic: QuicMode::All,
            apps: HashSet::new(),
            only_selected: false,
            http: true,
            voice: true,
            dns: String::new(),
            on: set("discord.com"),
            off: set("banka.com"),
        };
        assert!(r.strategy_for("www.roblox.com").is_none() && r.strategy_for("discord.com").is_some());
        assert!(r.blocks_quic(Some("youtube.com")) && r.blocks_quic(None) && !r.blocks_quic(Some("banka.com")) && !r.blocks_all_quic());
        r.quic = QuicMode::Listed;
        assert!(r.blocks_quic(Some("cdn.discord.com")) && !r.blocks_quic(Some("youtube.com")) && !r.blocks_quic(None));
        assert!(r.applies("discord.com") && r.applies("herhangi.net") && !r.applies("www.banka.com"));
        r.only_selected = true;
        assert!(r.applies("cdn.discord.com") && !r.applies("herhangi.net") && !r.applies("banka.com"));
    }
}
