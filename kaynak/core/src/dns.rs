//! DNS sorgularını HTTPS üzerinden çözer (DNS over HTTPS).

use crate::packet::{be16, put16, set_total, ttl_offset, Pkt};
use native_tls::{TlsConnector, TlsStream};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    servers: &'static [Ipv4Addr],
    /// Zararlı siteleri engeller. Başka bir sağlayıcının yedeği olarak kullanılmaz.
    pub filtered: bool,
}

pub const PROVIDERS: &[Provider] = &[
    Provider { id: "cloudflare", name: "Cloudflare", servers: &[Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)], filtered: false },
    Provider { id: "google", name: "Google", servers: &[Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)], filtered: false },
    Provider { id: "adguard", name: "AdGuard", servers: &[Ipv4Addr::new(94, 140, 14, 140)], filtered: false },
    Provider { id: "guvenli", name: "Cloudflare Security", servers: &[Ipv4Addr::new(1, 1, 1, 2), Ipv4Addr::new(1, 0, 0, 2)], filtered: true },
];

pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// Kullanıcının kendi sunucusunun ayardaki kimliği.
pub const OWN: &str = "ozel";

/// Tek bir sunucu: bağlanılacak adres, sertifikada aranacak ad ve sorgu yolu.
#[derive(Clone, PartialEq, Debug)]
struct Server {
    ip: Ipv4Addr,
    host: String,
    path: String,
}

impl Server {
    fn known(ip: Ipv4Addr) -> Server {
        Server { ip, host: ip.to_string(), path: "/dns-query".into() }
    }
}

impl Provider {
    fn list(&self) -> impl Iterator<Item = Server> + '_ {
        self.servers.iter().map(|ip| Server::known(*ip))
    }
}

/// "https://ana.bilgisayar/yol" → ("ana.bilgisayar", "/yol"). Başka biçimde None.
pub fn split_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
    let ok = |s: &str, extra: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || extra.as_bytes().contains(&b));
    (url.len() <= 200 && host.contains('.') && !host.starts_with('.') && !host.ends_with('.') && ok(host, ".-") && ok(path, "/._-")).then_some((host, path))
}

/// Kullanıcının sunucusu ve adından bulunan adresleri.
#[derive(Default)]
struct Custom {
    url: String,
    servers: Vec<Server>,
    found: Option<Instant>,
}

type Conn = TlsStream<TcpStream>;

pub struct Doh {
    tls: TlsConnector,
    idle: Mutex<Vec<(Server, Instant, Conn)>>,
    state: Mutex<State>,
    custom: Mutex<Custom>,
}

#[derive(Default)]
struct State {
    /// Seçili sağlayıcı ve onun yerine çalışan sunucu.
    good: Option<(String, Server, Instant)>,
    /// Hiçbirine ulaşılamadıysa kısa süre deneme.
    down_until: Option<Instant>,
}

/// Aynı anda çözülebilen sorgu sayısı. Bir sayfa açılırken onlarca ad birden sorulur.
pub const PARALLEL: usize = 16;
const IDLE: Duration = Duration::from_secs(100);
/// Yedek sunucuya geçildiyse bir süre sonra seçilene geri dönülür.
const STICKY: Duration = Duration::from_secs(300);
/// Kullanıcının sunucusunun adresi bu kadar sonra yeniden aranır.
const RESOLVE_AGAIN: Duration = Duration::from_secs(3600);

enum Answer {
    Reply(Vec<u8>),
    /// Sunucuya ulaşıldı ama bu sorguyu kabul etmedi.
    Refused,
    Unreachable,
}

impl Doh {
    pub fn new() -> Result<Doh, native_tls::Error> {
        Ok(Doh { tls: TlsConnector::new()?, idle: Mutex::default(), state: Mutex::default(), custom: Mutex::default() })
    }

    pub fn reset(&self) {
        *self.state.lock().unwrap() = State::default();
        self.idle.lock().unwrap().clear();
        self.custom.lock().unwrap().found = None;
    }

    pub fn set_custom(&self, url: &str) {
        let mut c = self.custom.lock().unwrap();
        if c.url != url {
            *c = Custom { url: url.into(), ..Custom::default() };
            self.state.lock().unwrap().good = None;
        }
    }

    /// Adresin sunucuları. Ad, hazır sağlayıcıların birinden sorulur.
    fn find_servers(&self, url: &str) -> Vec<Server> {
        let Some((host, path)) = split_url(url) else { return vec![] };
        let path = if path == "/" { "/dns-query" } else { path };
        let ips = match host.parse() {
            Ok(ip) => vec![ip],
            Err(_) => self.query(&build_query(host), PROVIDERS[0].id).map(|r| all_a(&r)).unwrap_or_default(),
        };
        ips.into_iter().take(2).map(|ip| Server { ip, host: host.into(), path: path.into() }).collect()
    }

    fn servers(&self, id: &str) -> Vec<Server> {
        if id != OWN {
            return provider(id).map(|p| p.list().collect()).unwrap_or_default();
        }
        let url = {
            let c = self.custom.lock().unwrap();
            if c.found.is_some_and(|t| t.elapsed() < if c.servers.is_empty() { Duration::from_secs(10) } else { RESOLVE_AGAIN }) {
                return c.servers.clone();
            }
            c.url.clone()
        };
        let list = self.find_servers(&url); // kilit açıkken: başka sorguları bekletmesin
        let mut c = self.custom.lock().unwrap();
        if c.url == url {
            if !list.is_empty() {
                c.servers = list;
            }
            c.found = Some(Instant::now());
        }
        c.servers.clone()
    }

    /// Kullanıcının yazdığı sunucu gerçekten yanıt veriyor mu? Yanıt süresi (ms).
    pub fn test_url(&self, url: &str) -> Option<u32> {
        let q = build_query("example.com");
        self.find_servers(url).iter().find_map(|s| {
            let good = |a| matches!(a, Answer::Reply(r) if first_a(&r).is_some());
            if !good(self.ask(s, &q)) {
                return None;
            }
            let t = Instant::now();
            good(self.ask(s, &q)).then(|| t.elapsed().as_millis() as u32)
        })
    }

    /// Yanıtı döndürür; hiçbir sunucuya ulaşılamazsa None.
    pub fn query(&self, q: &[u8], id: &str) -> Option<Vec<u8>> {
        let mut order: Vec<Server> = vec![];
        {
            let s = self.state.lock().unwrap();
            if s.down_until.is_some_and(|t| Instant::now() < t) {
                return None;
            }
            order.extend(s.good.iter().filter(|g| g.0 == id && g.2.elapsed() < STICKY).map(|g| g.1.clone()));
        }
        order.extend(self.servers(id));
        order.extend(PROVIDERS.iter().filter(|p| !p.filtered).flat_map(|p| p.list())); // seçilen engelliyse diğerleri
        let mut tried = vec![];
        let mut reached = false;
        for server in order {
            if tried.contains(&server) {
                continue;
            }
            tried.push(server.clone());
            match self.ask(&server, q) {
                Answer::Reply(mut r) => {
                    r[..2].copy_from_slice(&q[..2]);
                    let mut s = self.state.lock().unwrap();
                    if s.good.as_ref().is_none_or(|g| g.0 != id || g.1 != server || g.2.elapsed() >= STICKY) {
                        s.good = Some((id.to_string(), server, Instant::now()));
                    }
                    return Some(r);
                }
                Answer::Refused => reached = true,
                Answer::Unreachable => {}
            }
        }
        if reached {
            return None; // sorun bu sorguda; şifreli DNS'i herkes için kapatma
        }
        *self.state.lock().unwrap() = State { good: None, down_until: Some(Instant::now() + Duration::from_secs(10)) };
        None
    }

    fn ask(&self, server: &Server, q: &[u8]) -> Answer {
        // Açık bağlantı varsa onu kullan; sunucu kapatmışsa bir kez yenisini aç.
        loop {
            let old = {
                let mut idle = self.idle.lock().unwrap();
                idle.retain(|c| c.1.elapsed() < IDLE);
                idle.iter().position(|c| c.0 == *server).map(|i| idle.swap_remove(i).2)
            };
            if let Some(c) = &old {
                // Uyku ya da ağ kesintisinden kalmış ölü bağlantıda uzun bekleme.
                let _ = c.get_ref().set_read_timeout(Some(Duration::from_secs(1)));
            }
            let reused = old.is_some();
            let conn = old.or_else(|| self.connect(server));
            let result = conn.and_then(|mut c| exchange(&mut c, server, q).map(|r| (c, r)));
            match result {
                Some((_, (None, _))) => return Answer::Refused,
                Some((c, (Some(body), keep))) => {
                    let mut idle = self.idle.lock().unwrap();
                    if keep && idle.len() < PARALLEL {
                        idle.push((server.clone(), Instant::now(), c));
                    }
                    return Answer::Reply(body);
                }
                None if reused => {
                    // Ağ değiştiyse eski bağlantıların hepsi ölüdür; her birini ayrı bekleme.
                    self.idle.lock().unwrap().retain(|c| c.0 != *server);
                    continue;
                }
                None => return Answer::Unreachable,
            }
        }
    }

    fn connect(&self, server: &Server) -> Option<Conn> {
        let t = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(server.ip), 443), Duration::from_millis(1500)).ok()?;
        t.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        t.set_write_timeout(Some(Duration::from_secs(2))).ok()?;
        t.set_nodelay(true).ok()?;
        self.tls.connect(&server.host, t).ok()
    }

    /// Sağlayıcının bu hattaki yanıt süresi (ms): sık kullanılan adların ortancası.
    fn latency(&self, p: &Provider) -> Option<u32> {
        const NAMES: [&str; 7] = ["www.google.com", "www.youtube.com", "discord.com", "www.wikipedia.org", "github.com", "www.instagram.com", "x.com"];
        for server in p.list() {
            // İlk sorgu bağlantıyı açar, ölçüme girmez.
            if !matches!(self.ask(&server, &build_query("example.com")), Answer::Reply(_)) {
                continue;
            }
            let mut v = vec![];
            for n in NAMES {
                let t = Instant::now();
                if matches!(self.ask(&server, &build_query(n)), Answer::Reply(_)) {
                    v.push(t.elapsed().as_millis() as u32);
                }
            }
            v.sort_unstable();
            if v.len() * 2 > NAMES.len() {
                return Some(v[v.len() / 2]);
            }
        }
        None
    }

    /// Bütün sağlayıcıları aynı anda ölçer: kimlik ve süre.
    pub fn compare(&self) -> Vec<(&'static str, Option<u32>)> {
        std::thread::scope(|s| {
            let jobs: Vec<_> = PROVIDERS.iter().map(|p| (p.id, s.spawn(move || self.latency(p)))).collect();
            jobs.into_iter().map(|(id, j)| (id, j.join().ok().flatten())).collect()
        })
    }

    /// Tek bir A kaydını çözer.
    pub fn resolve(&self, host: &str, id: &str) -> Option<Ipv4Addr> {
        let id = if id == "off" { "cloudflare" } else { id };
        first_a(&self.query(&build_query(host), id)?)
    }
}

/// Yanıt gövdesi (sunucu sorguyu reddettiyse None) ve bağlantının yeniden kullanılıp kullanılamayacağı.
/// Dıştaki None: bağlantı koptu ya da zaman aşımı.
fn exchange(c: &mut Conn, server: &Server, q: &[u8]) -> Option<(Option<Vec<u8>>, bool)> {
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        server.path,
        server.host,
        q.len()
    )
    .into_bytes();
    req.extend_from_slice(q);
    c.write_all(&req).ok()?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let mut head: Option<(usize, usize, bool)> = None;
    loop {
        if let Some((at, len, keep)) = head {
            if buf.len() >= at + len {
                return Some((Some(buf[at..at + len].to_vec()), keep));
            }
        } else if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&buf[..p]).to_lowercase();
            let mut lines = text.lines();
            // 4xx bu sorguyla ilgilidir; 5xx sunucunun sorunudur, başka sunucu denenir.
            match lines.next()?.split(' ').nth(1)? {
                "200" => {}
                s if s.starts_with('4') => return Some((None, false)),
                _ => return None,
            }
            let field = |name: &str| text.lines().filter_map(|l| l.split_once(':')).find(|h| h.0 == name).map(|h| h.1.trim());
            let len: usize = field("content-length")?.parse().ok()?;
            if !(12..=65535).contains(&len) {
                return None;
            }
            head = Some((p + 4, len, field("connection") != Some("close")));
            continue;
        }
        if buf.len() > 80_000 {
            return None;
        }
        match c.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
}

/// Sorgudaki adı okur. Standart, tek soruluk bir sorgu değilse None.
pub fn query_name(q: &[u8]) -> Option<String> {
    if q.len() < 17 || q[2] & 0xF8 != 0 || be16(q, 4)? != 1 {
        return None;
    }
    let mut name = String::new();
    let mut p = 12;
    loop {
        let n = *q.get(p)? as usize;
        if n == 0 {
            return Some(name);
        }
        if n > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(q.get(p + 1..p + 1 + n)?).to_lowercase());
        p += n + 1;
    }
}

/// Yerel ağ adları dışarıya sorulmaz.
pub fn is_local(name: &str) -> bool {
    const LOCAL: [&str; 8] = ["local", "lan", "home", "internal", "intranet", "corp", "arpa", "localhost"];
    match name.rsplit_once('.') {
        Some((_, last)) => LOCAL.contains(&last),
        None => true,
    }
}

pub fn is_nxdomain(r: &[u8]) -> bool {
    r.get(3).is_some_and(|b| b & 15 == 3)
}

pub fn is_private_server(p: &Pkt, b: &[u8]) -> bool {
    match p.dst(b) {
        [10, ..] | [192, 168, ..] => true,
        [172, x, _, _] => x & 0xF0 == 16,
        [100, x, _, _] => x & 0xC0 == 64,
        [a, b, ..] if p.v6 => a & 0xFE == 0xFC || (*a == 0xFE && b & 0xC0 == 0x80),
        _ => false,
    }
}

pub fn build_query(host: &str) -> Vec<u8> {
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for part in host.split('.') {
        q.push(part.len() as u8);
        q.extend_from_slice(part.as_bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    q
}

fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let n = *b.get(p)?;
        if n & 0xC0 == 0xC0 {
            return Some(p + 2);
        }
        if n == 0 {
            return Some(p + 1);
        }
        p += n as usize + 1;
    }
}

pub fn first_a(r: &[u8]) -> Option<Ipv4Addr> {
    all_a(r).first().copied()
}

pub fn all_a(r: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = vec![];
    let mut read = || {
        let mut p = skip_name(r, 12)? + 4;
        for _ in 0..be16(r, 6)? {
            p = skip_name(r, p)?;
            let (kind, n) = (be16(r, p)?, be16(r, p + 8)? as usize);
            p += 10;
            let data = r.get(p..p + n)?;
            if let (1, &[a, b, c, d]) = (kind, data) {
                out.push(Ipv4Addr::new(a, b, c, d));
            }
            p += n;
        }
        Some(())
    };
    read();
    out
}

/// Şifresiz sorgu, doğrudan sorulan sunucuya. Yalnızca teşhis için: sağlayıcının ne yanıt verdiğini gösterir.
pub fn plain(server: Ipv4Addr, host: &str) -> Option<Vec<u8>> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    s.connect((server, 53)).ok()?;
    s.send(&build_query(host)).ok()?;
    let mut b = [0; 1500];
    let n = s.recv(&mut b).ok()?;
    (n > 12).then(|| b[..n].to_vec())
}

/// Sorgu paketinden, sanki sorulan sunucudan gelmiş gibi bir yanıt paketi kurar.
pub fn build_reply(query: &[u8], p: &Pkt, answer: &[u8]) -> Vec<u8> {
    let mut answer = answer.to_vec();
    if answer.len() > 1400 {
        // Tek pakete sığmıyor: "kesildi" işaretiyle yalnızca soruyu geri ver.
        let end = skip_name(&answer, 12).map_or(12, |e| e + 4).min(answer.len());
        answer.truncate(end);
        answer[2] |= 2;
        answer[6..12].fill(0);
    }
    let mut b = query[..p.data].to_vec();
    let (a, n) = if p.v6 { (8, 16) } else { (12, 4) };
    b[a..a + n].copy_from_slice(p.dst(query));
    b[a + n..a + 2 * n].copy_from_slice(p.src(query));
    put16(&mut b, p.l4, p.dst_port(query));
    put16(&mut b, p.l4 + 2, p.src_port(query));
    put16(&mut b, p.l4 + 4, (8 + answer.len()) as u16);
    b.extend(answer);
    let total = b.len();
    set_total(&mut b, p.v6, total);
    b[ttl_offset(p.v6)] = 64;
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(split_url("https://a.workers.dev"), Some(("a.workers.dev", "/")));
        assert_eq!(split_url("https://a.b/c/d"), Some(("a.b", "/c/d")));
        for bad in ["http://a.b/", "https://", "https://a b/", "https://a.b/x\r\ny", "https://yerel/x", "https://a.b:8/x", "https://.b", "https://a.b/\" --x"] {
            assert_eq!(split_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn names() {
        assert_eq!(query_name(&build_query("Example.com")).as_deref(), Some("example.com"));
        assert!(is_local("modem") && is_local("nas.local") && is_local("1.0.168.192.in-addr.arpa") && !is_local("example.com"));
    }

    #[test]
    fn reply_swaps_ends() {
        let q = build_query("example.com");
        let mut b = vec![0u8; 28];
        b[0] = 0x45;
        b[9] = 17;
        b[12..20].copy_from_slice(&[10, 0, 0, 5, 10, 0, 0, 1]);
        put16(&mut b, 20, 5555);
        put16(&mut b, 22, 53);
        b.extend(&q);
        let n = b.len();
        set_total(&mut b, false, n);
        let p = Pkt::parse(&b).unwrap();
        assert!(is_private_server(&p, &b));
        for (len, want) in [(100, 100), (3000, q.len())] {
            let mut answer = q.clone();
            answer.resize(len, 0);
            let r = build_reply(&b, &p, &answer);
            let rp = Pkt::parse(&r).unwrap();
            assert_eq!((rp.src_port(&r), rp.dst_port(&r), rp.len()), (53, 5555, want));
            assert_eq!((rp.src(&r), rp.dst(&r)), (&[10, 0, 0, 1][..], &[10, 0, 0, 5][..]));
        }
    }

    /// Uzak sunucudan gelen yanıt servisi çökertememeli.
    #[test]
    fn hostile_answers() {
        let q = build_query("example.com");
        let mut b = vec![0u8; 28];
        b[0] = 0x45;
        b[9] = 17;
        b.extend(&q);
        let n = b.len();
        set_total(&mut b, false, n);
        let p = Pkt::parse(&b).unwrap();
        let mut s = 99u64;
        let mut next = || {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (s >> 33) as usize
        };
        for i in 0..60_000 {
            let len = 12 + next() % if i % 50 == 0 { 4000 } else { 90 };
            let a: Vec<u8> = (0..len).map(|_| if next() % 3 == 0 { 0xC0 } else { next() as u8 }).collect();
            first_a(&a);
            is_nxdomain(&a);
            assert!(Pkt::parse(&build_reply(&b, &p, &a)).is_some());
        }
    }

    #[test]
    fn live_providers_answer_and_reuse_connection() {
        let d = Doh::new().unwrap();
        for p in PROVIDERS {
            for server in p.list() {
                assert!(matches!(d.ask(&server, &build_query("example.com")), Answer::Reply(r) if first_a(&r).is_some()), "{server:?}");
            }
        }
        assert_eq!(d.idle.lock().unwrap().len(), PROVIDERS.iter().map(|p| p.servers.len()).sum::<usize>());
        // Kullanıcının kendi adresi: adla da çalışır, başka bir siteyi sunucu sanmaz.
        assert!(d.test_url("https://cloudflare-dns.com/dns-query").is_some_and(|ms| ms < 2000));
        assert!(d.test_url("https://example.com/dns-query").is_none() && d.test_url("https://boyle-bir-ad-yok.invalid").is_none());
        d.set_custom("https://dns.google");
        assert!(d.resolve("discord.com", OWN).is_some());
        assert_eq!(d.state.lock().unwrap().good.as_ref().map(|g| g.1.host.clone()).as_deref(), Some("dns.google"));
        // Güvenli sağlayıcı bilinen test adresini engeller, diğerleri engellemez.
        assert_eq!(d.resolve("malware.testcategory.com", "guvenli"), Some(Ipv4Addr::UNSPECIFIED));
        assert_ne!(d.resolve("malware.testcategory.com", "cloudflare"), Some(Ipv4Addr::UNSPECIFIED));
        assert!(d.compare().iter().all(|r| r.1.is_some_and(|ms| ms < 2000)));
        // Bozuk sorgu reddedilir ama sonraki sorgular şifreli DNS kullanmaya devam eder.
        assert!(d.query(&[0; 5], "cloudflare").is_none());
        assert!(d.state.lock().unwrap().down_until.is_none());
        assert!(d.resolve("discord.com", "cloudflare").is_some());
        assert!(!d.idle.lock().unwrap().is_empty());
    }
}
