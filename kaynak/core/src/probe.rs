//! Bir sitenin gerçekten açılıp açılmadığını dener.

use native_tls::TlsConnector;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

#[derive(Clone)]
pub struct Target {
    pub name: String,
    pub host: String,
    pub ip: Ipv4Addr,
}

const LIMIT: Duration = Duration::from_secs(4);

/// Geçerli sertifikayla el sıkışıp HTTP yanıtı alabiliyor muyuz? Uyarı sayfası bu denetimden geçemez.
pub fn open(t: &Target) -> Option<()> {
    let tcp = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(t.ip), 443), LIMIT).ok()?;
    tcp.set_read_timeout(Some(LIMIT)).ok()?;
    tcp.set_write_timeout(Some(LIMIT)).ok()?;
    let mut s = TlsConnector::new().ok()?.connect(&t.host, tcp).ok()?;
    write!(s, "HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", t.host).ok()?;
    let mut b = [0; 5];
    s.read_exact(&mut b).ok()?;
    (&b == b"HTTP/").then_some(())
}

/// Hepsini aynı anda dener.
pub fn all(targets: &[Target]) -> Vec<bool> {
    std::thread::scope(|s| {
        let jobs: Vec<_> = targets.iter().map(|t| s.spawn(move || open(t).is_some())).collect();
        jobs.into_iter().map(|j| j.join().unwrap_or(false)).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live() {
        let d = crate::dns::Doh::new().unwrap();
        let ip = d.resolve("example.com", "cloudflare").unwrap();
        let t = |host: &str, ip| Target { name: String::new(), host: host.into(), ip };
        // İkincisi yanlış sertifika: engel sayfası da böyle görünür.
        assert_eq!(all(&[t("example.com", ip), t("example.com", Ipv4Addr::new(8, 8, 8, 8))]), [true, false]);
    }
}
