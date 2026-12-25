//! Bağlantı ekranı: modeme ve internete ping, kayıp ve DNS süresi. Yalnızca ekran açıkken ölçülür.

use crate::{dns, network};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY};

const INTERNET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const LIMIT: u32 = 900;
/// Ekranda tutulan ölçüm sayısı; saniyede bir ölçülür.
pub const KEEP: usize = 58;
/// Yorum yapmak için gereken en az ölçüm.
const ENOUGH: usize = 10;

/// Gidiş dönüş süresi (ms). Yanıt gelmezse None. Yönetici yetkisi istemez.
fn ping(ip: Ipv4Addr) -> Option<u32> {
    let data = [0x53u8; 32];
    // Yanıt + veri + hata alanı; 8 bayta hizalı.
    let mut reply = [0u64; (size_of::<ICMP_ECHO_REPLY>() + 32 + 16) / 8 + 1];
    // SAFETY: tampon boyutları doğru veriliyor; yapı yalnızca yanıt geldiyse okunur.
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let to = u32::from_ne_bytes(ip.octets());
        let n = IcmpSendEcho(h, to, data.as_ptr() as _, 32, std::ptr::null(), reply.as_mut_ptr() as _, size_of_val(&reply) as u32, LIMIT);
        IcmpCloseHandle(h);
        let r = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
        (n > 0 && r.Status == 0).then_some(r.RoundTripTime)
    }
}

/// Programların gördüğü DNS süresi: modeme sorulur, koruma açıksa Sinkid yanıtlar.
fn dns_time(server: Ipv4Addr) -> Option<u32> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(Duration::from_millis(LIMIT as u64))).ok()?;
    s.connect((server, 53)).ok()?;
    let t = Instant::now();
    s.send(&dns::build_query("www.google.com")).ok()?;
    let n = s.recv(&mut [0; 1500]).ok()?;
    (n > 12).then(|| t.elapsed().as_millis() as u32)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Sample {
    pub modem: Option<u32>,
    pub internet: Option<u32>,
    pub dns: Option<u32>,
}

pub fn measure() -> Sample {
    // VPN gibi bağlantılarda modem görünmez; internet yine ölçülür.
    let modem = network::gateway();
    std::thread::scope(|s| {
        let a = s.spawn(move || modem.and_then(ping));
        let b = s.spawn(|| ping(INTERNET));
        let c = s.spawn(move || modem.and_then(dns_time));
        Sample { modem: a.join().ok().flatten(), internet: b.join().ok().flatten(), dns: c.join().ok().flatten() }
    })
}

#[derive(Default)]
pub struct History(VecDeque<Sample>);

/// Bir hattın özeti.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Line {
    pub median: Option<u32>,
    pub max: u32,
    /// Yüzde kayıp.
    pub loss: u32,
}

impl History {
    pub fn push(&mut self, s: Sample) {
        if self.0.len() == KEEP {
            self.0.pop_front();
        }
        self.0.push_back(s);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn internet(&self) -> impl Iterator<Item = Option<u32>> + '_ {
        self.0.iter().map(|s| s.internet)
    }

    pub fn line(&self, pick: impl Fn(&Sample) -> Option<u32>) -> Line {
        let mut ok: Vec<u32> = self.0.iter().filter_map(&pick).collect();
        ok.sort_unstable();
        let lost = self.0.len() - ok.len();
        Line {
            median: ok.get(ok.len() / 2).copied(),
            max: ok.last().copied().unwrap_or(0),
            loss: (lost * 100).checked_div(self.0.len()).unwrap_or(0) as u32,
        }
    }

    /// Ölçümlerin ne anlattığı: çeviri anahtarı.
    pub fn verdict(&self) -> &'static str {
        if self.0.len() < ENOUGH {
            return "conn.measuring";
        }
        let modem = self.line(|s| s.modem);
        let net = self.line(|s| s.internet);
        // Bazı modemler ping'e hiç yanıt vermez; o zaman yalnızca internete bakılır.
        let modem_speaks = modem.median.is_some();
        match (modem.median, net.median) {
            (_, None) => "conn.none",
            (Some(m), _) if modem_speaks && (modem.loss >= 4 || m >= 25) => "conn.local",
            (_, Some(_)) if net.loss >= 4 => "conn.provider",
            (_, Some(n)) if net.max > n.saturating_mul(3) + 60 => "conn.unsteady",
            _ => "conn.good",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn history(n: usize, f: impl Fn(usize) -> (Option<u32>, Option<u32>)) -> History {
        let mut h = History::default();
        for i in 0..n {
            let (modem, internet) = f(i);
            h.push(Sample { modem, internet, dns: None });
        }
        h
    }

    #[test]
    fn verdicts() {
        assert_eq!(history(5, |_| (Some(1), Some(14))).verdict(), "conn.measuring");
        assert_eq!(history(30, |_| (Some(1), Some(14))).verdict(), "conn.good");
        assert_eq!(history(30, |_| (None, Some(14))).verdict(), "conn.good"); // modem ping'e yanıt vermiyor
        assert_eq!(history(30, |i| (Some(1), (i % 10 != 0).then_some(14))).verdict(), "conn.provider");
        assert_eq!(history(30, |i| ((i % 10 != 0).then_some(1), (i % 10 != 0).then_some(14))).verdict(), "conn.local");
        assert_eq!(history(30, |_| (Some(60), Some(75))).verdict(), "conn.local");
        assert_eq!(history(30, |i| (Some(1), Some(if i == 7 { 300 } else { 14 }))).verdict(), "conn.unsteady");
        assert_eq!(history(30, |_| (Some(1), None)).verdict(), "conn.none");
        assert_eq!(history(0, |_| (None, None)).line(|s| s.dns), Line { median: None, max: 0, loss: 0 });
    }

    #[test]
    fn keeps_the_latest() {
        let h = history(200, |i| (Some(i as u32), None));
        assert_eq!((h.len(), h.line(|s| s.modem).max), (KEEP, 199));
        assert_eq!(h.line(|s| s.internet).loss, 100);
    }

    #[test]
    fn live() {
        assert!(ping(Ipv4Addr::LOCALHOST).is_some());
        assert!(ping(Ipv4Addr::new(192, 0, 2, 1)).is_none()); // belgeler için ayrılmış, yanıt vermez
        if network::gateway().is_some() {
            assert!(measure().internet.is_some());
        }
    }
}
