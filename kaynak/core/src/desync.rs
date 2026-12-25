//! Ağdan bağımsız kısım: asıl veriden, DPI'ın okuyamayacağı ama sunucunun
//! normal şekilde birleştireceği paket dizisini üretir.

use crate::methods::Strategy;
use crate::packet::{be32, build_hello, put32, set_total, ttl_offset, Host, Pkt};
use std::sync::OnceLock;

pub struct Out {
    pub data: Vec<u8>,
    pub fake: bool,
    pub bad_sum: bool,
}

const FAKE_HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: www.w3.org\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n";

fn fake_hello() -> &'static [u8] {
    static H: OnceLock<Vec<u8>> = OnceLock::new();
    H.get_or_init(|| {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_nanos() as u64);
        build_hello("www.w3.org", t)
    })
}

pub struct Input<'a> {
    /// IP+TCP başlığı şablon olarak kullanılan paket.
    pub packet: &'a [u8],
    pub pkt: Pkt,
    pub data: &'a [u8],
    pub max_seg: usize,
    pub host: Option<&'a Host>,
    /// Sunucuya tahmini uzaklık, 0 = bilinmiyor.
    pub hops: u8,
    pub http: bool,
}

/// `s` None ise veri değiştirilmeden, sırayla gönderilir.
pub fn build(i: &Input, s: Option<&Strategy>) -> Vec<Out> {
    let mut cuts = vec![0];
    if let Some(s) = s {
        if s.split2 && i.data.len() > 2 {
            cuts.push(2);
        }
        if let (true, Some(h)) = (s.split_sni, i.host) {
            let mid = h.at + h.len / 2;
            if h.len > 1 && mid > *cuts.last().unwrap() && mid < i.data.len() {
                cuts.push(mid);
            }
        }
    }
    cuts.push(i.data.len());

    let mut real = vec![];
    for (k, w) in cuts.windows(2).enumerate() {
        let mut a = w[0];
        while a < w[1] {
            // Çakışan parça bir bayt geriden başlar; o bayt çöptür, gerçeği ilk parçayla gelir.
            let over = usize::from(k == 1 && a == w[0] && s.is_some_and(|s| s.overlap && s.reverse));
            let n = (w[1] - a).min(i.max_seg - over);
            let mut part = vec![0; over];
            part.extend_from_slice(&i.data[a..a + n]);
            let data = segment(i, &part, (a - over) as u32, a + n == i.data.len(), &[]);
            real.push(Out { data, fake: false, bad_sum: false });
            a += n;
        }
    }
    let Some(s) = s else { return real };

    let mut out = vec![];
    let body = if i.http { FAKE_HTTP } else { fake_hello() };
    let ttl = pick_ttl(s, i.hops);
    let md5: &[u8] = if s.md5 { &MD5_OPTION } else { &[] };
    for _ in 0..s.repeat {
        if ttl > 0 || s.md5 {
            let mut data = segment(i, body, 0, true, md5);
            if ttl > 0 {
                data[ttl_offset(i.pkt.v6)] = ttl;
            }
            out.push(Out { data, fake: true, bad_sum: false });
        }
        if s.bad_sum {
            out.push(Out { data: segment(i, body, 0, true, &[]), fake: true, bad_sum: true });
        }
        if s.bad_seq {
            let mut data = segment(i, body, 10000u32.wrapping_neg(), true, &[]);
            let ack = i.pkt.l4 + 8;
            let v = be32(&data, ack).unwrap_or(0).wrapping_sub(66000);
            put32(&mut data, ack, v);
            out.push(Out { data, fake: true, bad_sum: false });
        }
    }
    if s.reverse {
        real.reverse();
    }
    out.extend(real);
    out
}

/// İki NOP + TCP MD5 imza seçeneği (tür 19, 18 bayt).
const MD5_OPTION: [u8; 20] =
    [1, 1, 19, 18, 0x5A, 0x13, 0xC7, 0x31, 0x88, 0x0E, 0x42, 0xF9, 0x6D, 0x27, 0xB4, 0x90, 0x1C, 0xE3, 0x55, 0xA8];

fn segment(i: &Input, data: &[u8], seq: u32, last: bool, option: &[u8]) -> Vec<u8> {
    let l4 = i.pkt.l4;
    // TCP başlığı en çok 60 bayt olabilir.
    let option = if i.pkt.data - l4 + option.len() <= 60 { option } else { &[] };
    let mut b = Vec::with_capacity(i.pkt.data + option.len() + data.len());
    b.extend_from_slice(&i.packet[..i.pkt.data]);
    b.extend_from_slice(option);
    b.extend_from_slice(data);
    let total = b.len();
    set_total(&mut b, i.pkt.v6, total);
    b[l4 + 12] = (((i.pkt.data - l4 + option.len()) / 4) << 4) as u8 | (b[l4 + 12] & 15);
    let start = be32(&b, l4 + 4).unwrap_or(0).wrapping_add(seq);
    put32(&mut b, l4 + 4, start);
    if last {
        b[l4 + 13] |= 0x08; // PSH
    } else {
        b[l4 + 13] &= !0x08;
    }
    b
}

/// Discord ses bağlantısının önüne konan anlamsız paket. Ses sunucusu onu tanımaz ve atar.
pub fn voice_fake(packet: &[u8], pkt: Pkt) -> Vec<u8> {
    const LEN: usize = 64;
    let mut b = packet[..pkt.data].to_vec();
    b.resize(pkt.data + LEN, 0);
    let total = b.len();
    set_total(&mut b, pkt.v6, total);
    crate::packet::put16(&mut b, pkt.l4 + 4, 8 + LEN as u16);
    b
}

/// Sahte paket DPI'a ulaşmalı ama sunucuya asla varmamalı.
pub fn pick_ttl(s: &Strategy, hops: u8) -> u8 {
    let want = match (s.auto_ttl, hops) {
        (true, 0) => 5,
        (true, h) => h.saturating_sub(3).clamp(3, 8),
        (false, _) => s.ttl,
    };
    if hops > 0 { want.min(hops - 1) } else { want }
}

/// Sunucunun yanıtındaki TTL'den uzaklık tahmini.
pub fn estimate_hops(ttl: u8) -> u8 {
    let initial = if ttl > 128 { 255u16 } else if ttl > 64 { 128 } else { 64 };
    (initial - ttl as u16 + 1).min(255) as u8
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::methods::METHODS;
    use crate::packet::{find_sni, put16};

    pub fn tcp_packet(v6: bool, data: &[u8], seq: u32) -> Vec<u8> {
        let ip = if v6 { 40 } else { 20 };
        let mut b = vec![0u8; ip + 20];
        if v6 {
            b[0] = 0x60;
            b[6] = 6;
            b[7] = 128;
            b[23] = 1;
            b[24] = 0x20;
            b[39] = 2;
        } else {
            b[0] = 0x45;
            b[8] = 128;
            b[9] = 6;
            b[12..20].copy_from_slice(&[192, 168, 0, 2, 1, 2, 3, 4]);
        }
        put16(&mut b, ip, 50000);
        put16(&mut b, ip + 2, 443);
        put32(&mut b, ip + 4, seq);
        put32(&mut b, ip + 8, 777_777);
        b[ip + 12] = 0x50;
        b[ip + 13] = 0x18;
        b.extend_from_slice(data);
        let n = b.len();
        set_total(&mut b, v6, n);
        b
    }

    /// Linux sunucunun yapacağı gibi birleştirir: sıra dışı gelen bekletilir,
    /// sırası gelen parça bekleyenle çakışırsa önce kabul edilen (sıradaki) kazanır.
    fn server_sees(out: &[Out], start: u32, len: usize) -> Vec<u8> {
        let mut got: Vec<u8> = vec![];
        let mut waiting: Vec<(usize, Vec<u8>)> = vec![];
        for o in out.iter().filter(|o| !o.fake) {
            let p = Pkt::parse(&o.data).unwrap();
            waiting.push((p.seq(&o.data).wrapping_sub(start) as usize, p.payload(&o.data).to_vec()));
            while let Some(k) = waiting.iter().position(|(a, d)| *a <= got.len() && a + d.len() > got.len()) {
                let (a, d) = waiting.remove(k);
                got.extend_from_slice(&d[got.len() - a..]);
            }
        }
        assert!(got.len() <= len);
        got
    }

    #[test]
    fn server_gets_original_bytes_and_no_fakes() {
        let mut data = build_hello("www.engelli-site.com", 3);
        data.extend(std::iter::repeat_n(0xAB, 1800)); // iki pakete yayılan büyük istek
        let host = find_sni(&data).unwrap();
        let start = 0xFFFF_FF00; // sıra numarası taşması da sınansın
        for v6 in [false, true] {
            let packet = tcp_packet(v6, &data[..1400], start);
            let pkt = Pkt::parse(&packet).unwrap();
            for m in METHODS {
                let i = Input { packet: &packet, pkt, data: &data, max_seg: 1400, host: Some(&host), hops: 9, http: false };
                let out = build(&i, m.strategy.as_ref());
                assert!(server_sees(&out, start, data.len()) == data, "{} v6={v6}", m.id);
                for o in &out {
                    let p = Pkt::parse(&o.data).unwrap();
                    assert!(p.len() <= 1400, "{}", m.id);
                    let ttl = o.data[ttl_offset(v6)];
                    let md5 = p.data - p.l4 == 40 && o.data[p.l4 + 22] == 19;
                    let harmless = o.bad_sum || ttl < 9 || md5 || p.seq(&o.data) != start;
                    assert!(!o.fake || harmless, "{}: sahte paket sunucuya ulaşır", m.id);
                }
                if m.strategy.is_some_and(|s| s.split_sni) {
                    let name = b"www.engelli-site.com";
                    assert!(out.iter().filter(|o| !o.fake).all(|o| !o.data.windows(name.len()).any(|w| w == name)), "{}", m.id);
                }
            }
        }
    }

    #[test]
    fn voice() {
        let mut b = vec![0u8; 28];
        b[0] = 0x45;
        b[9] = 17;
        put16(&mut b, 22, 50_004);
        b.extend([1; 74]);
        let n = b.len();
        set_total(&mut b, false, n);
        let f = voice_fake(&b, Pkt::parse(&b).unwrap());
        let p = Pkt::parse(&f).unwrap();
        assert_eq!((p.len(), p.dst_port(&f), p.payload(&f).iter().any(|x| *x != 0)), (64, 50_004, false));
    }

    #[test]
    fn ttl_never_reaches_server() {
        for m in METHODS.iter().filter_map(|m| m.strategy.as_ref()) {
            for hops in 1..=40 {
                assert!(pick_ttl(m, hops) < hops);
            }
        }
        assert_eq!((estimate_hops(64), estimate_hops(56), estimate_hops(120), estimate_hops(247)), (1, 9, 9, 9));
    }
}
