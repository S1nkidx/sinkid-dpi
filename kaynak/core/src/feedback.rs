//! Kullanıcının yazdığı geri bildirimi geliştiriciye iletir. Yalnızca Gönder'e basılınca çalışır.
//!
//! Discord webhook adresi programda YOKTUR: adresi bilen herkes kanala mesaj yağdırabilir ya da webhook'u
//! silebilirdi. Mesaj önce `tools/geri-bildirim` içindeki aracıya gider, adresi yalnızca o bilir.

use crate::dns::split_url;
use native_tls::TlsConnector;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Aracının adresi. Derlerken `build.ps1 -Feedback https://...` ile verilir.
const URL: Option<&str> = option_env!("SINKID_FEEDBACK");

pub const MAX_MESSAGE: usize = 1500;
const MAX_REPORT: usize = 1000;
const KINDS: [&str; 3] = ["bug", "idea", "question"];

pub struct Feedback {
    pub kind: usize,
    pub message: String,
    pub email: String,
    /// Boş: rapor eklenmedi.
    pub report: String,
    pub lang: &'static str,
}

impl Feedback {
    /// Gönderilemeyecekse nedeninin çeviri anahtarı.
    pub fn problem(&self) -> Option<&'static str> {
        let n = self.message.trim().chars().count();
        match () {
            _ if n < 3 => Some("fb.empty"),
            _ if n > MAX_MESSAGE => Some("fb.long"),
            _ if !self.email.trim().is_empty() && !valid_email(self.email.trim()) => Some("fb.bad-email"),
            _ => None,
        }
    }

    fn json(&self) -> String {
        let report: String = self.report.chars().take(MAX_REPORT).collect();
        format!(
            r#"{{"kind":"{}","message":{},"email":{},"report":{},"version":"{}","lang":"{}"}}"#,
            KINDS[self.kind.min(2)],
            quote(self.message.trim()),
            quote(self.email.trim()),
            quote(report.trim()),
            env!("CARGO_PKG_VERSION"),
            self.lang
        )
    }

    /// Hata, çeviri anahtarı olarak döner.
    pub fn send(&self) -> Result<(), &'static str> {
        let (host, path) = split_url(URL.ok_or("fb.unset")?).ok_or("fb.unset")?;
        let limit = Duration::from_secs(10);
        let tcp = (host, 443)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)).ok()))
            .ok_or("fb.failed")?;
        let _ = tcp.set_read_timeout(Some(limit));
        let _ = tcp.set_write_timeout(Some(limit));
        let mut s = TlsConnector::new().ok().and_then(|t| t.connect(host, tcp).ok()).ok_or("fb.failed")?;
        match post(&mut s, host, path, &self.json()) {
            Some(200..=299) => Ok(()),
            Some(429) => Err("fb.wait"),
            _ => Err("fb.failed"),
        }
    }
}

/// İsteği yollar, yanıtın durum kodunu döndürür.
fn post(s: &mut (impl Read + Write), host: &str, path: &str, body: &str) -> Option<u16> {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sinkid-dpi\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).ok()?;
    s.flush().ok()?;
    let mut head = vec![];
    let mut b = [0; 512];
    while head.len() < 4096 && !head.contains(&b'\n') {
        match s.read(&mut b) {
            Ok(n) if n > 0 => head.extend_from_slice(&b[..n]),
            _ => break,
        }
    }
    let line = String::from_utf8_lossy(&head);
    line.strip_prefix("HTTP/1.")?.split(' ').nth(1)?.trim().parse().ok()
}

fn valid_email(s: &str) -> bool {
    let Some((name, domain)) = s.split_once('@') else { return false };
    let plain = |s: &str| s.chars().all(|c| !c.is_whitespace() && !c.is_control() && !"@<>()[],;:\\\"".contains(c));
    s.len() <= 120 && !name.is_empty() && plain(name) && plain(domain) && domain.contains('.') && domain.split('.').all(|p| !p.is_empty())
}

/// JSON dizesi.
fn quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => o.extend(['\\', c]),
            '\n' => o.push_str("\\n"),
            c if c.is_control() => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o + "\""
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(message: &str, email: &str) -> Feedback {
        Feedback { kind: 0, message: message.into(), email: email.into(), report: String::new(), lang: "tr" }
    }

    #[test]
    fn checks_before_sending() {
        assert_eq!(sample("Merhaba", "").problem(), None);
        assert_eq!(sample("Merhaba", " ali@ornek.com.tr ").problem(), None);
        assert_eq!(sample("  \n ", "").problem(), Some("fb.empty"));
        assert_eq!(sample(&"ş".repeat(MAX_MESSAGE + 1), "").problem(), Some("fb.long"));
        for bad in ["ali", "@x.com", "a@b", "a@b..c", "a b@c.com", "a@b@c.com", "a@b.com\r\nX: y"] {
            assert_eq!(sample("Merhaba", bad).problem(), Some("fb.bad-email"), "{bad}");
        }
    }

    #[test]
    fn json_is_escaped() {
        let j = sample("a\"b\\c\n\u{1}ş", "").json();
        assert!(j.contains(r#""message":"a\"b\\c\n\u0001ş""#), "{j}");
        assert!(!j.contains('\n'));
    }

    /// Kanala gerçekten mesaj gönderir; yalnızca elle: SINKID_FEEDBACK tanımlıyken `cargo test -- --ignored live_send`
    #[test]
    #[ignore]
    fn live_send() {
        let mut m = sample("Deneme mesajı: geri bildirim çalışıyor. ğüşiöç", "");
        m.report = "Sinkid DPI deneme raporu".into();
        assert_eq!(m.send(), Ok(()));
    }

    /// Gerçek bir bağlantı üzerinden, yerel sahte sunucuyla.
    #[test]
    fn posts_and_reads_status() {
        for (reply, want) in [("HTTP/1.1 204 No Content\r\n\r\n", Some(204)), ("HTTP/1.1 429 X\r\n\r\n", Some(429)), ("bozuk\r\n", None), ("", None)] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let mut c = l.accept().unwrap().0;
                let mut got = vec![];
                let mut b = [0; 1024];
                while !got.ends_with(b"\"tr\"}") {
                    let n = c.read(&mut b).unwrap();
                    assert!(n > 0);
                    got.extend_from_slice(&b[..n]);
                }
                c.write_all(reply.as_bytes()).unwrap();
                String::from_utf8(got).unwrap()
            });
            let body = sample("Çalışmıyor", "").json();
            assert_eq!(post(&mut TcpStream::connect(addr).unwrap(), "x.dev", "/p", &body), want);
            let got = server.join().unwrap();
            assert!(got.starts_with("POST /p HTTP/1.1\r\nHost: x.dev\r\n") && got.contains(&format!("Content-Length: {}\r\n", body.len())));
        }
    }
}
