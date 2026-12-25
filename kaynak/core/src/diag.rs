//! Bir sitenin neden açılmadığını bulur: DNS, IP adresi, DPI ya da sitenin kendisi.

use crate::dns;
use crate::engine::Engine;
use crate::network;
use crate::probe::{self, Target};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Dns {
    Right,
    /// Sağlayıcının verdiği adres siteyi açmıyor.
    Wrong,
    Silent,
}

/// Sonuç: `diag.<kimlik>` çeviri anahtarı.
fn verdict(dns: Dns, reachable: bool, bare: bool, protected: bool, running: bool) -> &'static str {
    match (bare || protected, reachable) {
        (true, _) if bare && dns != Dns::Wrong => "diag.open",
        (true, _) if bare => "diag.dns",
        (true, _) => "diag.dpi",
        (false, false) => "diag.ip",
        _ if !running => "diag.off",
        _ => "diag.stuck",
    }
}

pub fn run(engine: &Engine, host: &str, dns_id: &str) -> String {
    let doh = engine.doh();
    let id = if dns_id == "off" { "cloudflare" } else { dns_id };
    // Bazı siteler yalnızca "www" ile yayındadır.
    let mut found = None;
    let mut answered = false;
    for h in [host.to_string(), format!("www.{host}")] {
        if let Some(r) = doh.query(&dns::build_query(&h), id) {
            answered = true;
            if let Some(ip) = dns::first_a(&r) {
                found = Some((h, ip));
                break;
            }
        }
    }
    let Some((host, ip)) = found else {
        return format!("verdict={}\n", if answered { "diag.no-site" } else { "diag.no-net" });
    };
    if ip.is_unspecified() || ip.is_loopback() {
        return "verdict=diag.filtered\n".into(); // zararlı site engelleyen DNS böyle yanıt verir
    }
    let target = |ip| Target { name: String::new(), host: host.clone(), ip };
    let opens = |ip| probe::open(&target(ip)).is_some();

    let reachable = [443, 80].iter().any(|p| TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), *p), Duration::from_secs(4)).is_ok());
    let running = engine.running();
    let (plain, bare) = engine.untouched(&host, || {
        let ask = |s: Ipv4Addr| dns::plain(s, &host);
        (network::gateway().and_then(ask).or_else(|| ask(Ipv4Addr::new(8, 8, 8, 8))), reachable && opens(ip))
    });
    let protected = if running { reachable && opens(ip) } else { bare };
    let dns = match plain.map(|r| dns::all_a(&r)) {
        None => Dns::Silent,
        Some(v) if v.contains(&ip) => Dns::Right,
        // Büyük siteler her sorana başka adres verir: farklı adres de siteyi açıyorsa doğrudur.
        Some(v) => match v.first() {
            Some(other) if !other.is_loopback() && !other.is_unspecified() && !other.is_private() && (opens(*other) || !(bare || protected)) => Dns::Right,
            _ => Dns::Wrong,
        },
    };
    let v = verdict(dns, reachable, bare, protected, running);
    let b = |v: bool| if v { "diag.yes" } else { "diag.no" };
    let d = match dns {
        Dns::Right => "diag.dns.right",
        Dns::Wrong => "diag.dns.wrong",
        Dns::Silent => "diag.dns.silent",
    };
    format!("verdict={v}\ndns={d}\nreach={}\nbare={}\nprotected={}\n", b(reachable), b(bare), if running { b(protected) } else { "diag.not-tried" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        use Dns::*;
        assert_eq!(verdict(Right, true, true, true, true), "diag.open");
        assert_eq!(verdict(Silent, true, true, true, true), "diag.open");
        assert_eq!(verdict(Wrong, true, true, true, true), "diag.dns");
        assert_eq!(verdict(Wrong, true, false, true, true), "diag.dpi");
        assert_eq!(verdict(Wrong, true, false, false, true), "diag.stuck");
        assert_eq!(verdict(Right, false, false, false, true), "diag.ip");
        assert_eq!(verdict(Right, true, false, false, false), "diag.off");
    }

    #[test]
    fn live() {
        let e = Engine::new().unwrap();
        assert!(run(&e, "example.com", "cloudflare").contains("verdict=diag.open\n"));
        assert_eq!(run(&e, "boyle-bir-ad-yok.invalid", "cloudflare"), "verdict=diag.no-site\n");
        assert_eq!(run(&e, "malware.testcategory.com", "guvenli"), "verdict=diag.filtered\n");
    }
}
