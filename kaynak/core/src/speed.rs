//! İnternet hızı: Cloudflare'in açık ölçüm sunucusuyla indirme, yükleme ve gecikme. Yalnızca istenince çalışır.

use native_tls::{TlsConnector, TlsStream};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HOST: &str = "speed.cloudflare.com";
/// Aynı anda açık bağlantı; tek bağlantı hızlı hatları dolduramaz.
const LANES: usize = 6;
/// Bağlantıların hızlanması için ölçüme katılmayan süre.
const WARM: Duration = Duration::from_millis(1800);
const RUN: Duration = Duration::from_secs(8);
const DOWN_SIZE: usize = 25_000_000;
const UP_SIZE: usize = 10_000_000;

/// Ekranın canlı okuduğu ilerleme.
#[derive(Default)]
pub struct Progress {
    bytes: AtomicU64,
    /// 0: gecikme, 1: indirme, 2: yükleme
    pub phase: AtomicU8,
    pub stop: AtomicBool,
}

impl Progress {
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Speed {
    pub ping: u32,
    pub jitter: u32,
    /// Mbit/sn
    pub down: f32,
    pub up: f32,
}

/// None: sunucuya ulaşılamadı ya da test durduruldu.
pub fn run(p: &Arc<Progress>) -> Option<Speed> {
    let addr = address()?;
    let (ping, jitter) = latency(addr)?;
    p.phase.store(1, Ordering::Relaxed);
    let down = phase(addr, p, download)?;
    p.phase.store(2, Ordering::Relaxed);
    let up = phase(addr, p, upload)?;
    Some(Speed { ping, jitter, down, up })
}

fn address() -> Option<SocketAddr> {
    let all: Vec<SocketAddr> = (HOST, 443).to_socket_addrs().ok()?.collect();
    all.iter().find(|a| a.is_ipv4()).or(all.first()).copied()
}

/// Bağlantı kurma süresinin ortancası ve oynaması (ms).
fn latency(addr: SocketAddr) -> Option<(u32, u32)> {
    let mut v = vec![];
    for _ in 0..10 {
        let t = Instant::now();
        if TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
            v.push(t.elapsed().as_secs_f32() * 1000.0);
        } else if v.is_empty() {
            return None;
        }
    }
    let jitter = v.windows(2).map(|w| (w[0] - w[1]).abs()).sum::<f32>() / (v.len().max(2) - 1) as f32;
    v.sort_by(f32::total_cmp);
    Some((v[v.len() / 2].round().max(1.0) as u32, jitter.round() as u32))
}

fn connect(addr: SocketAddr) -> Option<TlsStream<TcpStream>> {
    let t = TcpStream::connect_timeout(&addr, Duration::from_secs(4)).ok()?;
    t.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    t.set_write_timeout(Some(Duration::from_secs(4))).ok()?;
    TlsConnector::new().ok()?.connect(HOST, t).ok()
}

type Work = fn(&mut TlsStream<TcpStream>, &Progress, Instant) -> Option<()>;

fn phase(addr: SocketAddr, p: &Arc<Progress>, work: Work) -> Option<f32> {
    p.bytes.store(0, Ordering::Relaxed);
    let end = Instant::now() + WARM + RUN;
    let lanes: Vec<_> = (0..LANES)
        .map(|_| {
            let p = p.clone();
            std::thread::spawn(move || {
                let mut fails = 0;
                while Instant::now() < end && !p.stop.load(Ordering::Relaxed) && fails < 3 {
                    let done = connect(addr).and_then(|mut c| {
                        while Instant::now() < end {
                            work(&mut c, &p, end)?;
                        }
                        Some(())
                    });
                    fails += done.is_none() as u32;
                }
            })
        })
        .collect();
    std::thread::sleep(WARM);
    let (t, from) = (Instant::now(), p.bytes());
    while Instant::now() < end && !p.stop.load(Ordering::Relaxed) && lanes.iter().any(|l| !l.is_finished()) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let (time, got) = (t.elapsed().as_secs_f32(), p.bytes() - from);
    for l in lanes {
        let _ = l.join();
    }
    (!p.stop.load(Ordering::Relaxed) && got > 0 && time > 1.0).then(|| got as f32 * 8.0 / time / 1e6)
}

/// Yanıt başlığını okur; başarılıysa gövdenin boyu ve şimdiden gelen kısmı.
fn head(c: &mut TlsStream<TcpStream>) -> Option<(usize, usize)> {
    let mut b = vec![];
    let mut chunk = [0; 4096];
    loop {
        if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&b[..i]).to_lowercase();
            if text.split(' ').nth(1)? != "200" {
                return None;
            }
            let len = text.lines().filter_map(|l| l.split_once(':')).find(|h| h.0 == "content-length").map_or(Some(0), |h| h.1.trim().parse().ok())?;
            return Some((len, b.len() - i - 4));
        }
        match c.read(&mut chunk) {
            Ok(n) if n > 0 && b.len() < 32_768 => b.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
}

fn over(p: &Progress, end: Instant) -> bool {
    p.stop.load(Ordering::Relaxed) || Instant::now() >= end
}

fn download(c: &mut TlsStream<TcpStream>, p: &Progress, end: Instant) -> Option<()> {
    write!(c, "GET /__down?bytes={DOWN_SIZE} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: sinkid-dpi\r\n\r\n").ok()?;
    let (len, mut got) = head(c)?;
    let mut b = vec![0; 128 * 1024];
    while got < len {
        if over(p, end) {
            return Some(());
        }
        let n = c.read(&mut b).ok().filter(|n| *n > 0)?;
        got += n;
        p.bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
    Some(())
}

fn upload(c: &mut TlsStream<TcpStream>, p: &Progress, end: Instant) -> Option<()> {
    write!(c, "POST /__up HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: sinkid-dpi\r\nContent-Type: application/octet-stream\r\nContent-Length: {UP_SIZE}\r\n\r\n").ok()?;
    let b = [0x5A; 16 * 1024];
    let mut left = UP_SIZE;
    while left > 0 {
        if over(p, end) {
            return Some(());
        }
        let n = left.min(b.len());
        c.write_all(&b[..n]).ok()?;
        left -= n;
        p.bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
    head(c).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gerçek ölçüm hattı doldurur; yalnızca elle: `cargo test -- --ignored live_speed --nocapture`
    #[test]
    #[ignore]
    fn live_speed() {
        let s = run(&Arc::default()).unwrap();
        println!("{s:?}");
        assert!(s.ping < 500 && s.down > 0.5 && s.up > 0.1);
    }

    #[test]
    fn stops_quickly() {
        let p = Arc::new(Progress::default());
        p.stop.store(true, Ordering::Relaxed);
        let t = Instant::now();
        assert_eq!(run(&p), None);
        assert!(t.elapsed() < Duration::from_secs(12));
    }
}
