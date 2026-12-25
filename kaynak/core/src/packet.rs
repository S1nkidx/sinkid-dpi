//! IPv4/IPv6, TCP/UDP, TLS ClientHello ve HTTP başlığı okuma. Panik yapmaz: eksik veri None döner.

pub fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

pub fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

pub fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_be_bytes());
}

pub fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}

/// Başlık konumları. `parse` başarılıysa bütün konumlar paketin içindedir.
#[derive(Clone, Copy, Debug)]
pub struct Pkt {
    pub v6: bool,
    pub tcp: bool,
    /// TCP/UDP başlığının konumu.
    pub l4: usize,
    /// Verinin konumu.
    pub data: usize,
    /// Paketin toplam boyu.
    pub total: usize,
}

impl Pkt {
    pub fn parse(b: &[u8]) -> Option<Pkt> {
        let (v6, proto, l4, total) = match b.first()? >> 4 {
            4 => {
                let ihl = (b[0] & 15) as usize * 4;
                if ihl < 20 || be16(b, 6)? & 0x3FFF != 0 {
                    return None; // parçalanmış IP paketi
                }
                (false, *b.get(9)?, ihl, be16(b, 2)? as usize)
            }
            // Ek başlıklı IPv6 paketlerine dokunulmaz.
            6 => (true, *b.get(6)?, 40, 40 + be16(b, 4)? as usize),
            _ => return None,
        };
        if total > b.len() {
            return None;
        }
        let head = match proto {
            6 => {
                let n = (b.get(l4 + 12)? >> 4) as usize * 4;
                if n < 20 {
                    return None;
                }
                n
            }
            17 => 8,
            _ => return None,
        };
        (l4 + head <= total).then_some(Pkt { v6, tcp: proto == 6, l4, data: l4 + head, total })
    }

    pub fn len(&self) -> usize {
        self.total - self.data
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn payload<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.data..self.total]
    }

    pub fn src_port(&self, b: &[u8]) -> u16 {
        u16::from_be_bytes([b[self.l4], b[self.l4 + 1]])
    }

    pub fn dst_port(&self, b: &[u8]) -> u16 {
        u16::from_be_bytes([b[self.l4 + 2], b[self.l4 + 3]])
    }

    pub fn seq(&self, b: &[u8]) -> u32 {
        be32(b, self.l4 + 4).unwrap_or(0)
    }

    pub fn src<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        if self.v6 { &b[8..24] } else { &b[12..16] }
    }

    pub fn dst<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        if self.v6 { &b[24..40] } else { &b[16..20] }
    }
}

pub fn set_total(b: &mut [u8], v6: bool, total: usize) {
    if v6 {
        put16(b, 4, (total - 40) as u16);
    } else {
        put16(b, 2, total as u16);
    }
}

pub fn ttl_offset(v6: bool) -> usize {
    if v6 { 7 } else { 8 }
}

/// QUIC açılış paketine, sunucudan gelmiş gibi "bu sürümü desteklemiyorum" yanıtı (RFC 9000, 17.2.1).
/// İstemci denemeyi hemen bırakıp TCP'ye döner. ICMP kullanılmaz: Windows onu uygulamalara iletmiyor.
pub fn quic_refusal(b: &[u8], p: &Pkt) -> Option<Vec<u8>> {
    let d = p.payload(b);
    if p.tcp || d.first()? & 0x80 == 0 || be32(d, 1)? == 0 {
        return None;
    }
    let n = *d.get(5)? as usize;
    let dcid = d.get(5..6 + n)?; // uzunluk baytıyla birlikte
    let m = *d.get(6 + n)? as usize;
    let scid = d.get(6 + n..7 + n + m)?;

    let mut r = b[..p.data].to_vec();
    let (a, len) = if p.v6 { (8, 16) } else { (12, 4) };
    r[a..a + len].copy_from_slice(p.dst(b));
    r[a + len..a + 2 * len].copy_from_slice(p.src(b));
    put16(&mut r, p.l4, p.dst_port(b));
    put16(&mut r, p.l4 + 2, p.src_port(b));
    r.extend_from_slice(&[0xC5, 0, 0, 0, 0]);
    r.extend_from_slice(scid);
    r.extend_from_slice(dcid);
    r.extend_from_slice(&[0x1A, 0x2A, 0x3A, 0x4A]); // hiçbir istemcinin kullanmadığı ayrılmış sürüm
    let total = r.len();
    set_total(&mut r, p.v6, total);
    put16(&mut r, p.l4 + 4, (total - p.l4) as u16);
    r[ttl_offset(p.v6)] = 64;
    Some(r)
}

/// Verinin içindeki site adı ve konumu.
#[derive(Clone, Debug, PartialEq)]
pub struct Host {
    pub name: String,
    pub at: usize,
    pub len: usize,
}

pub fn is_hello(d: &[u8]) -> bool {
    d.len() >= 6 && d[0] == 0x16 && d[1] == 3 && d[5] == 1
}

/// ClientHello içindeki SNI. Veri eksikse ya da SNI yoksa None.
pub fn find_sni(d: &[u8]) -> Option<Host> {
    if !is_hello(d) {
        return None;
    }
    let mut p = 5 + 4 + 2 + 32; // kayıt + el sıkışma + sürüm + random
    p += 1 + *d.get(p)? as usize; // session id
    p += 2 + be16(d, p)? as usize; // cipher suites
    p += 1 + *d.get(p)? as usize; // compression
    let end = (p + 2 + be16(d, p)? as usize).min(d.len());
    p += 2;
    while p + 4 <= end {
        let (kind, n) = (be16(d, p)?, be16(d, p + 2)? as usize);
        p += 4;
        if kind == 0 {
            let len = be16(d, p + 3)? as usize;
            let raw = d.get(p + 5..p + 5 + len)?;
            if d[p + 2] != 0 || len == 0 || p + 5 + len > end || !raw.is_ascii() {
                return None;
            }
            let name = String::from_utf8_lossy(raw).to_lowercase();
            return Some(Host { name, at: p + 5, len });
        }
        p += n;
    }
    None
}

pub fn find_http_host(d: &[u8]) -> Option<Host> {
    let mut at = 0;
    let head = &d[..d.len().min(4096)];
    loop {
        let end = at + head[at..].windows(2).position(|w| w == b"\r\n")?;
        let line = &head[at..end];
        if line.is_empty() {
            return None; // başlıklar bitti
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let start = at + 5 + line[5..].iter().take_while(|c| **c == b' ').count();
            let raw = &head[start..end];
            let len = raw.iter().position(|c| *c == b':' || *c == b' ').unwrap_or(raw.len());
            if len == 0 || !raw.is_ascii() {
                return None;
            }
            let name = String::from_utf8_lossy(&raw[..len]).to_lowercase();
            return Some(Host { name, at: start, len });
        }
        at = end + 2;
    }
}

/// DPI'a gösterilecek zararsız ClientHello.
pub fn build_hello(host: &str, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    let mut random = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            })
            .collect()
    };
    fn u16b(v: &mut Vec<u8>, n: usize) {
        v.extend_from_slice(&(n as u16).to_be_bytes());
    }
    fn ext(v: &mut Vec<u8>, kind: usize, data: &[u8]) {
        u16b(v, kind);
        u16b(v, data.len());
        v.extend_from_slice(data);
    }

    let mut e = vec![];
    let mut sni = vec![];
    u16b(&mut sni, host.len() + 3);
    sni.push(0);
    u16b(&mut sni, host.len());
    sni.extend_from_slice(host.as_bytes());
    ext(&mut e, 0, &sni);
    ext(&mut e, 0x17, &[]);
    ext(&mut e, 0xFF01, &[0]);
    ext(&mut e, 0x0A, &[0, 6, 0, 0x1D, 0, 0x17, 0, 0x18]);
    ext(&mut e, 0x0B, &[1, 0]);
    ext(&mut e, 0x10, b"\0\x0c\x02h2\x08http/1.1");
    ext(&mut e, 0x0D, &[0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1]);
    ext(&mut e, 0x2B, &[4, 3, 4, 3, 3]);
    ext(&mut e, 0x2D, &[1, 1]);
    let mut share = vec![0, 36, 0, 0x1D, 0, 32];
    share.extend(random(32));
    ext(&mut e, 0x33, &share);

    let mut body = vec![3, 3];
    body.extend(random(32));
    body.push(32);
    body.extend(random(32));
    const CIPHERS: [u8; 26] = [
        0x13, 1, 0x13, 2, 0x13, 3, 0xC0, 0x2B, 0xC0, 0x2F, 0xC0, 0x2C, 0xC0, 0x30, 0xCC, 0xA9, 0xCC, 0xA8, 0, 0x9C, 0, 0x9D, 0, 0x2F, 0,
        0x35,
    ];
    u16b(&mut body, CIPHERS.len());
    body.extend(CIPHERS);
    body.extend([1, 0]);
    let used = 4 + body.len() + 2 + e.len() + 4;
    if used < 512 {
        ext(&mut e, 0x15, &vec![0; 512 - used]);
    }
    u16b(&mut body, e.len());
    body.extend(e);

    let mut rec = vec![0x16, 3, 1];
    u16b(&mut rec, body.len() + 4);
    rec.extend([1, 0]);
    u16b(&mut rec, body.len());
    rec.extend(body);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni() {
        let h = build_hello("www.engelli-site.com", 7);
        assert_eq!(h.len(), 517);
        let f = find_sni(&h).unwrap();
        assert_eq!(f.name, "www.engelli-site.com");
        assert_eq!(&h[f.at..f.at + f.len], b"www.engelli-site.com");
        assert_eq!(find_sni(&h[..60]), None);
    }

    #[test]
    fn garbage_never_panics() {
        let base = build_hello("www.engelli-site.com", 7);
        let mut s = 12345u64;
        let mut next = |n: usize| {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (s >> 33) as usize % n
        };
        for _ in 0..200_000 {
            let mut c = base.clone();
            for _ in 0..4 {
                let i = next(c.len());
                c[i] = next(256) as u8;
            }
            c.truncate(next(base.len()) + 1);
            find_sni(&c);
            find_http_host(&c);
            crate::dns::query_name(&c);
            crate::dns::first_a(&c);
            if let Some(p) = Pkt::parse(&c) {
                p.payload(&c);
                p.src_port(&c);
            }
        }
    }

    #[test]
    fn quic_refusal_swaps_ends_and_ids() {
        for v6 in [false, true] {
            let ip = if v6 { 40 } else { 20 };
            let mut b = vec![0u8; ip + 8];
            b[0] = if v6 { 0x60 } else { 0x45 };
            b[if v6 { 6 } else { 9 }] = 17;
            b[if v6 { 8 } else { 12 }] = 9;
            b[if v6 { 24 } else { 16 }] = 5;
            put16(&mut b, ip, 6000);
            put16(&mut b, ip + 2, 443);
            b.extend_from_slice(&[0xC3, 0, 0, 0, 1, 3, 1, 2, 3, 2, 8, 9]);
            b.resize(ip + 8 + 1200, 0);
            let n = b.len();
            set_total(&mut b, v6, n);
            let r = quic_refusal(&b, &Pkt::parse(&b).unwrap()).unwrap();
            let p = Pkt::parse(&r).unwrap();
            assert_eq!((p.src_port(&r), p.dst_port(&r), p.src(&r)[0], p.dst(&r)[0]), (443, 6000, 5, 9));
            assert_eq!(p.payload(&r), [0xC5, 0, 0, 0, 0, 2, 8, 9, 3, 1, 2, 3, 0x1A, 0x2A, 0x3A, 0x4A]);
            assert!(quic_refusal(&r, &p).is_none()); // yanıta yanıt verilmez
            b[ip + 8 + 5] = 255; // bağlantı kimliği uzunluğu bozuk olsa da taşma olmaz
            b.truncate(ip + 8 + 100);
            set_total(&mut b, v6, ip + 8 + 100);
            assert!(quic_refusal(&b, &Pkt::parse(&b).unwrap()).is_none());
        }
    }

    #[test]
    fn http() {
        let r = b"GET /a HTTP/1.1\r\nX: y\r\nhost:  Site.com:80\r\n\r\nHost: b.com\r\n";
        let h = find_http_host(r).unwrap();
        assert_eq!((h.name.as_str(), &r[h.at..h.at + h.len]), ("site.com", &b"Site.com"[..]));
        assert_eq!(find_http_host(b"GET / HTTP/1.0\r\n\r\nHost: b.com\r\n"), None);
    }
}
