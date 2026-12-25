//! Yeni sürüm: GitHub'daki son sürümü bulur, kullanıcı isterse indirir ve imzasını doğrular.
//! İmza anahtarının gizli yarısı yalnızca geliştiricidedir; GitHub hesabı ele geçse bile sahte sürüm kurulamaz.

use crate::crypto;
use native_tls::TlsConnector;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// "sahip/depo". Derlerken `build.ps1 -Repo sahip/depo` ile verilir; verilmezse özellik gizlidir.
pub const REPO: Option<&str> = option_env!("SINKID_REPO");
/// Dosyanın GitHub'daki adı (GitHub boşlukları noktaya çevirir).
const ASSET: &str = "Sinkid.DPI.exe";
const PUBLIC_KEY: &str = include_str!("../guncelleme-anahtari.txt");
const MAX_SIZE: usize = 64 * 1024 * 1024;

pub fn page() -> Option<String> {
    REPO.map(|r| format!("https://github.com/{r}/releases/latest"))
}

/// Bu sürümden yenisi varsa numarası.
pub fn check() -> Option<String> {
    let v = latest(REPO?)?;
    (parse(&v)? > parse(env!("CARGO_PKG_VERSION"))?).then_some(v)
}

pub fn parse(v: &str) -> Option<[u32; 3]> {
    let mut out = [0; 3];
    let mut n = 0;
    for p in v.split('.') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *out.get_mut(n)? = p.parse().ok()?;
        n += 1;
    }
    (n >= 2).then_some(out)
}

/// Bu sürümden yeni ve bizim imzaladığımız program. Eski bir sürüm yenisi diye sunulamaz: numara imzaya dahildir.
pub fn download(version: &str) -> Option<Vec<u8>> {
    if parse(version)? <= parse(env!("CARGO_PKG_VERSION"))? {
        return None;
    }
    let base = format!("https://github.com/{}/releases/download/v{version}/{ASSET}", REPO?);
    let signature = get(&format!("{base}.imza"), 1024)?;
    let data = get(&base, MAX_SIZE)?;
    genuine(PUBLIC_KEY, version, &data, std::str::from_utf8(&signature).ok()?).then_some(data)
}

fn genuine(key: &str, version: &str, data: &[u8], signature: &str) -> bool {
    let mut text = format!("sinkid-dpi-guncelleme\n{version}\n").into_bytes();
    text.extend(crypto::sha256(data));
    match (crypto::from_hex(key), crypto::from_hex(signature)) {
        (Some(k), Some(s)) => crypto::verify(&k, &crypto::sha256(&text), &s),
        _ => false,
    }
}

/// GitHub "latest" adresini son sürümün etiketine yönlendirir.
fn latest(repo: &str) -> Option<String> {
    let (head, _) = request("HEAD", "github.com", &format!("/{repo}/releases/latest"), 0)?;
    tag(&head)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().filter_map(|l| l.split_once(':')).find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.trim())
}

fn tag(head: &str) -> Option<String> {
    let v = header(head, "location")?.rsplit_once("/releases/tag/")?.1.trim_start_matches('v');
    parse(v).map(|_| v.to_string())
}

/// GitHub dosyaları kendi depolama adreslerine yönlendirir; başka bir yere gidilmez.
fn trusted(host: &str) -> bool {
    host == "github.com" || host.strip_suffix(".githubusercontent.com").is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn get(url: &str, max: usize) -> Option<Vec<u8>> {
    let mut url = url.to_string();
    for _ in 0..4 {
        let (host, path) = url.strip_prefix("https://")?.split_once('/')?;
        if !trusted(host) || path.bytes().any(|b| b <= b' ' || b >= 127) {
            return None;
        }
        let (head, body) = request("GET", host, &format!("/{path}"), max)?;
        match head.split(' ').nth(1)? {
            "200" => return Some(body),
            "301" | "302" | "303" | "307" | "308" => url = header(&head, "location")?.to_string(),
            _ => return None,
        }
    }
    None
}

/// Tek istek, tek bağlantı. Gövde eksik gelirse None.
fn request(method: &str, host: &str, path: &str, max: usize) -> Option<(String, Vec<u8>)> {
    let limit = Duration::from_secs(10);
    let tcp = (host, 443).to_socket_addrs().ok()?.find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)).ok())?;
    tcp.set_read_timeout(Some(limit)).ok()?;
    tcp.set_write_timeout(Some(limit)).ok()?;
    let mut s = TlsConnector::new().ok()?.connect(host, tcp).ok()?;
    write!(s, "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sinkid-dpi\r\nAccept: */*\r\nConnection: close\r\n\r\n").ok()?;
    let start = Instant::now();
    let mut b = vec![];
    let mut chunk = vec![0; 64 * 1024];
    let at = loop {
        if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        match s.read(&mut chunk) {
            Ok(n) if n > 0 && b.len() < 64 * 1024 => b.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    };
    let head = String::from_utf8_lossy(&b[..at]).into_owned();
    if method == "HEAD" || !head.split(' ').nth(1)?.starts_with('2') {
        return Some((head, vec![]));
    }
    let len: usize = header(&head, "content-length")?.parse().ok().filter(|n| *n <= max)?;
    let mut body = b.split_off(at + 4);
    while body.len() < len {
        if start.elapsed() > Duration::from_secs(600) {
            return None;
        }
        match s.read(&mut chunk) {
            Ok(n) if n > 0 => body.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
    body.truncate(len);
    Some((head, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(parse("0.10.0") > parse("0.9.3") && parse("1.0") > parse("0.9.9"));
        for bad in ["1.x", "", "1", "1.2.3.4", "+1.2", "1.2 --x", "1..2"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(tag("HTTP/1.1 302 Found\r\nlocation: https://github.com/a/b/releases/tag/v1.2.3\r\n").as_deref(), Some("1.2.3"));
        assert_eq!(tag("Location: https://github.com/a/b/releases\r\n"), None);
        assert_eq!(tag("Location: https://github.com/a/b/releases/tag/<x>\r\n"), None);
    }

    #[test]
    fn follows_only_github() {
        for ok in ["github.com", "release-assets.githubusercontent.com", "raw.githubusercontent.com"] {
            assert!(trusted(ok), "{ok}");
        }
        for bad in ["evil.com", "github.com.evil.com", "evilgithubusercontent.com", ".githubusercontent.com", "a@evil.githubusercontent.com", "github.com:444"] {
            assert!(!trusted(bad), "{bad}");
        }
        assert_eq!(get("http://github.com/x", 10), None);
    }

    /// Dosyalar imza betiğiyle üretildi: betik ile program aynı biçimi kullanıyor mu?
    #[test]
    fn signature_binds_file_and_version() {
        let key = include_str!("../test/anahtar.txt");
        let good = include_str!("../test/ornek.imza");
        let data = include_bytes!("../test/ornek.bin");
        assert!(genuine(key, "1.2.3", data, good));
        assert!(!genuine(key, "1.2.4", data, good), "başka sürüm numarası");
        assert!(!genuine(key, "1.2.3", b"baska dosya", good));
        assert!(!genuine(PUBLIC_KEY, "1.2.3", data, good), "başka anahtar");
        for bad in ["", "00", &"0".repeat(128), &good.trim().replace('a', "b")] {
            assert!(!genuine(key, "1.2.3", data, bad));
        }
        assert!(crypto::from_hex::<64>(PUBLIC_KEY).is_some());
        assert!(download("0.0.1").is_none() && download("../x").is_none());
    }

    /// Yayındaki son sürüm iniyor ve imzası tutuyor mu? Yayından sonra elle:
    /// SINKID_REPO tanımlıyken `cargo test -- --ignored live_release`
    #[test]
    #[ignore]
    fn live_release() {
        let repo = REPO.expect("SINKID_REPO");
        let v = latest(repo).unwrap();
        let base = format!("https://github.com/{repo}/releases/download/v{v}/{ASSET}");
        let sign = String::from_utf8(get(&format!("{base}.imza"), 1024).unwrap()).unwrap();
        let mut data = get(&base, MAX_SIZE).unwrap();
        assert!(genuine(PUBLIC_KEY, &v, &data, &sign));
        assert!(!genuine(PUBLIC_KEY, "99.0.0", &data, &sign));
        data[1000] ^= 1;
        assert!(!genuine(PUBLIC_KEY, &v, &data, &sign));
    }

    #[test]
    fn live() {
        assert!(latest("slint-ui/slint").is_some());
        // github.com'dan raw.githubusercontent.com'a yönlendirme
        let v = get("https://github.com/slint-ui/slint/raw/v1.0.0/LICENSE.md", 100_000).unwrap();
        assert!(v.len() > 100);
        assert_eq!(get("https://github.com/slint-ui/slint/raw/v1.0.0/LICENSE.md", 10), None, "boyut sınırı");
    }
}
