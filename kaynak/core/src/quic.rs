//! QUIC açılış paketinden site adını okur (RFC 9001). Açılış paketleri herkesin türetebildiği anahtarla
//! şifrelidir; bağlantının geri kalanı okunamaz ve okunmaya çalışılmaz.

use crate::crypto::{aes_block, gcm_open, hmac};
use crate::packet::{be32, find_sni};

const V1: u32 = 1;
const V2: u32 = 0x6B33_43CF;
const SALT1: [u8; 20] = [0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A];
const SALT2: [u8; 20] = [0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB, 0x81, 0x93, 0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB, 0xF9, 0xBD, 0x2E, 0xD9];
const MAX_HELLO: usize = 16_384;

fn expand<const N: usize>(secret: &[u8; 32], label: &str) -> [u8; N] {
    let mut info = vec![0, N as u8, 6 + label.len() as u8];
    info.extend(b"tls13 ");
    info.extend(label.as_bytes());
    info.extend([0, 1]);
    let full = hmac(secret, &info);
    std::array::from_fn(|i| full[i])
}

struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn client_keys(dcid: &[u8], v2: bool) -> Keys {
    let initial = hmac(if v2 { &SALT2 } else { &SALT1 }, dcid);
    let secret = expand::<32>(&initial, "client in");
    let p = if v2 { "quicv2" } else { "quic" };
    Keys { key: expand(&secret, &format!("{p} key")), iv: expand(&secret, &format!("{p} iv")), hp: expand(&secret, &format!("{p} hp")) }
}

fn varint(b: &[u8], p: &mut usize) -> Option<usize> {
    let first = *b.get(*p)?;
    let n = 1usize << (first >> 6);
    let mut v = (first & 0x3F) as u64;
    for x in b.get(*p + 1..*p + n)? {
        v = v << 8 | *x as u64;
    }
    *p += n;
    usize::try_from(v).ok()
}

/// Açılış paketinin çözülmüş içeriği. Başka tür paketlerde None.
fn decrypt(d: &[u8]) -> Option<Vec<u8>> {
    let version = be32(d, 1)?;
    let v2 = version == V2;
    let kind = d[0] >> 4 & 3;
    if d[0] & 0xC0 != 0xC0 || !(version == V1 && kind == 0 || v2 && kind == 1) {
        return None;
    }
    let n = *d.get(5)? as usize;
    let dcid = d.get(6..6 + n)?;
    let mut p = 7 + n + *d.get(6 + n)? as usize;
    let token = varint(d, &mut p)?;
    p = p.checked_add(token)?;
    let len = varint(d, &mut p)?;
    let end = p.checked_add(len).filter(|e| *e <= d.len())?;
    let k = client_keys(dcid, v2);
    let mask = aes_block(&k.hp, d.get(p + 4..p + 20)?.try_into().ok()?)?;
    let first = d[0] ^ (mask[0] & 0x0F);
    let pn = (first & 3) as usize + 1;
    let mut head = d[..p + pn].to_vec();
    head[0] = first;
    let mut nonce = k.iv;
    for i in 0..pn {
        head[p + i] ^= mask[1 + i];
        nonce[12 - pn + i] ^= head[p + i];
    }
    gcm_open(&k.key, &nonce, &head, d.get(p + pn..end)?)
}

/// Birkaç pakete, karışık sırayla dağıtılmış ClientHello'yu toplar.
#[derive(Default)]
pub struct Hello {
    data: Vec<u8>,
    have: Vec<(usize, usize)>,
}

pub enum Name {
    /// Devamı bekleniyor.
    More,
    /// İstek tamam; site adı okunamıyorsa None.
    Done(Option<String>),
}

impl Hello {
    pub fn add(&mut self, packet: &[u8]) -> Name {
        let Some(frames) = decrypt(packet) else { return Name::Done(None) };
        if self.collect(&frames).is_none() {
            return Name::Done(None);
        }
        // Baştan itibaren kesintisiz gelen kısım
        self.have.sort_unstable();
        let mut end = 0;
        for (a, b) in &self.have {
            if *a <= end {
                end = end.max(*b);
            }
        }
        if end < 4 {
            return Name::More;
        }
        let need = 4 + (be32(&self.data, 0).unwrap_or(0) & 0xFF_FFFF) as usize;
        if need > MAX_HELLO {
            return Name::Done(None);
        }
        if end < need {
            return Name::More;
        }
        let mut record = vec![0x16, 3, 1, (need >> 8) as u8, need as u8];
        record.extend(&self.data[..need]);
        Name::Done(find_sni(&record).map(|h| h.name))
    }

    fn collect(&mut self, f: &[u8]) -> Option<()> {
        let mut p = 0;
        while let Some(kind) = f.get(p) {
            p += 1;
            match kind {
                0 | 1 => {}
                2 | 3 => {
                    varint(f, &mut p)?;
                    varint(f, &mut p)?;
                    let ranges = varint(f, &mut p)?;
                    varint(f, &mut p)?;
                    for _ in 0..ranges {
                        varint(f, &mut p)?;
                        varint(f, &mut p)?;
                    }
                    for _ in 0..if *kind == 3 { 3 } else { 0 } {
                        varint(f, &mut p)?;
                    }
                }
                6 => {
                    let at = varint(f, &mut p)?;
                    let n = varint(f, &mut p)?;
                    let part = f.get(p..p.checked_add(n)?)?;
                    let end = at.checked_add(n).filter(|e| *e <= MAX_HELLO)?;
                    if self.data.len() < end {
                        self.data.resize(end, 0);
                    }
                    self.data[at..end].copy_from_slice(part);
                    self.have.push((at, end));
                    p += n;
                }
                _ => return None,
            }
        }
        (self.have.len() <= 512).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::from_hex;
    use crate::packet::build_hello;

    /// Sınama için paketi şifreler: çözmenin tersi. GCM'in sayaç kipini tek bloklarla kurar, etiketi Windows'a hesaplatır.
    fn seal(dcid: &[u8], frames: &[u8], v2: bool) -> Vec<u8> {
        let k = client_keys(dcid, v2);
        let mut body = frames.to_vec();
        body.resize(body.len().max(1162), 0);
        let mut d = vec![if v2 { 0xD0 } else { 0xC0 }];
        d.extend(if v2 { V2 } else { V1 }.to_be_bytes());
        d.push(dcid.len() as u8);
        d.extend(dcid);
        d.extend([0, 0]);
        d.extend((0x4000u16 | (1 + body.len() + 16) as u16).to_be_bytes());
        let p = d.len();
        d.push(0); // paket numarası 0, bir bayt
        let sealed = seal_gcm(&k.key, &k.iv, &d, &body);
        d.extend(sealed);
        let mask = aes_block(&k.hp, d[p + 4..p + 20].try_into().unwrap()).unwrap();
        d[0] ^= mask[0] & 0x0F;
        d[p] ^= mask[1];
        d
    }

    fn seal_gcm(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &[u8]) -> Vec<u8> {
        let mul = |a: u128, b: u128| {
            let (mut z, mut v) = (0u128, a);
            for i in 0..128 {
                if b >> (127 - i) & 1 == 1 {
                    z ^= v;
                }
                v = if v & 1 == 1 { v >> 1 ^ 0xE1 << 120 } else { v >> 1 };
            }
            z
        };
        let block = |c: u32| {
            let mut b = [0; 16];
            b[..12].copy_from_slice(nonce);
            b[12..].copy_from_slice(&c.to_be_bytes());
            aes_block(key, &b).unwrap()
        };
        let mut out: Vec<u8> = data.chunks(16).enumerate().flat_map(|(i, c)| c.iter().zip(block(i as u32 + 2)).map(|(a, b)| a ^ b).collect::<Vec<_>>()).collect();
        let h = u128::from_be_bytes(aes_block(key, &[0; 16]).unwrap());
        let mut y = 0;
        for part in [aad, &out[..]] {
            for c in part.chunks(16) {
                let mut b = [0; 16];
                b[..c.len()].copy_from_slice(c);
                y = mul(y ^ u128::from_be_bytes(b), h);
            }
        }
        y = mul(y ^ ((aad.len() as u128 * 8) << 64 | out.len() as u128 * 8), h);
        out.extend((y ^ u128::from_be_bytes(block(1))).to_be_bytes());
        out
    }

    fn frame(at: usize, data: &[u8]) -> Vec<u8> {
        let v = |n: usize| (0x4000u16 | n as u16).to_be_bytes();
        [&[6][..], &v(at), &v(data.len()), data].concat()
    }

    #[test]
    fn rfc9001_keys() {
        let k = client_keys(&from_hex::<8>("8394c8f03e515708").unwrap(), false);
        assert_eq!(Some(k.key), from_hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(Some(k.iv), from_hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(Some(k.hp), from_hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn reads_the_name_from_shuffled_pieces() {
        let hello = &build_hello("www.engelli-site.com", 9)[5..]; // kayıt başlığı olmadan
        for v2 in [false, true] {
            let whole = seal(&[1, 2, 3, 4, 5, 6, 7, 8], &frame(0, hello), v2);
            assert!(matches!(Hello::default().add(&whole), Name::Done(Some(n)) if n == "www.engelli-site.com"));
            // Chrome gibi: parçalar karışık ve iki pakete yayılmış
            let one = [frame(300, &hello[300..]), vec![1], frame(0, &hello[..90])].concat();
            let two = frame(90, &hello[90..300]);
            let mut h = Hello::default();
            assert!(matches!(h.add(&seal(&[9; 8], &one, v2)), Name::More));
            assert!(matches!(h.add(&seal(&[9; 8], &two, v2)), Name::Done(Some(n)) if n == "www.engelli-site.com"));
        }
    }

    #[test]
    fn garbage_never_panics() {
        let hello = build_hello("a.com", 1);
        let good = seal(&[7; 8], &frame(0, &hello[5..]), false);
        let mut s = 5u64;
        let mut next = |n: usize| {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (s >> 33) as usize % n
        };
        for _ in 0..20_000 {
            let mut c = good.clone();
            for _ in 0..2 {
                let i = next(40);
                c[i] = next(256) as u8;
            }
            c.truncate(next(good.len()) + 1);
            Hello::default().add(&c);
            // Şifresi çözülmüş ama bozuk içerik
            let f: Vec<u8> = (0..next(60)).map(|_| [6, 2, 0, 0xFF, next(256) as u8][next(5)]).collect();
            Hello::default().collect(&f);
        }
    }
}
