//! Windows'un kendi şifreleme kitaplığı (CNG): özet, QUIC açılış paketinin çözülmesi ve güncelleme imzası.

use windows_sys::Win32::Security::Cryptography::*;

fn hash(alg: BCRYPT_ALG_HANDLE, key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    // Anahtarsız özette işaretçi boş olmalı; boş dilimin adresi kabul edilmez.
    let secret = if key.is_empty() { std::ptr::null() } else { key.as_ptr() };
    // SAFETY: uzunluklar tamponlarla uyumlu; sözde tutamaçlar kapatılmaz.
    let r = unsafe { BCryptHash(alg, secret, key.len() as u32, data.as_ptr(), data.len() as u32, out.as_mut_ptr(), 32) };
    assert_eq!(r, 0, "CNG özeti alınamadı");
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    hash(BCRYPT_SHA256_ALG_HANDLE, &[], data)
}

pub fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    hash(BCRYPT_HMAC_SHA256_ALG_HANDLE, key, data)
}

struct Key(BCRYPT_KEY_HANDLE);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: tutamaç bize ait.
        unsafe { BCryptDestroyKey(self.0) };
    }
}

fn aes(alg: BCRYPT_ALG_HANDLE, key: &[u8; 16]) -> Option<Key> {
    let mut h = std::ptr::null_mut();
    // SAFETY: anahtar nesnesi için belleği Windows ayırır.
    (unsafe { BCryptGenerateSymmetricKey(alg, &mut h, std::ptr::null_mut(), 0, key.as_ptr(), 16, 0) } == 0).then_some(Key(h))
}

/// Tek blok (QUIC başlık koruması için).
pub fn aes_block(key: &[u8; 16], block: &[u8; 16]) -> Option<[u8; 16]> {
    let k = aes(BCRYPT_AES_ECB_ALG_HANDLE, key)?;
    let (mut out, mut n) = ([0; 16], 0);
    // SAFETY: giriş ve çıkış 16 bayt.
    let r = unsafe { BCryptEncrypt(k.0, block.as_ptr(), 16, std::ptr::null(), std::ptr::null_mut(), 0, out.as_mut_ptr(), 16, &mut n, 0) };
    (r == 0 && n == 16).then_some(out)
}

/// `data` = şifreli metin + 16 baytlık doğrulama etiketi. Etiket tutmazsa None.
pub fn gcm_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let k = aes(BCRYPT_AES_GCM_ALG_HANDLE, key)?;
    let (body, tag) = data.split_at_checked(data.len().checked_sub(16)?)?;
    let mut out = vec![0; body.len()];
    let mut n = 0;
    // SAFETY: yapı sıfırlanmış; bütün işaretçiler çağrı boyunca yaşar. Windows nonce ve etiketi yalnızca okur.
    let r = unsafe {
        let mut i: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = std::mem::zeroed();
        i.cbSize = size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32;
        i.dwInfoVersion = 1;
        (i.pbNonce, i.cbNonce) = (nonce.as_ptr() as *mut u8, 12);
        (i.pbAuthData, i.cbAuthData) = (aad.as_ptr() as *mut u8, aad.len() as u32);
        (i.pbTag, i.cbTag) = (tag.as_ptr() as *mut u8, 16);
        BCryptDecrypt(k.0, body.as_ptr(), body.len() as u32, &i as *const _ as _, std::ptr::null_mut(), 0, out.as_mut_ptr(), out.len() as u32, &mut n, 0)
    };
    (r == 0 && n as usize == out.len()).then_some(out)
}

/// ECDSA P-256 imzası doğru mu? `public` ve `signature` 64'er bayt (X‖Y ve r‖s).
pub fn verify(public: &[u8; 64], digest: &[u8; 32], signature: &[u8; 64]) -> bool {
    const MAGIC: u32 = 0x3153_4345; // "ECS1": P-256 açık anahtarı
    let mut blob = MAGIC.to_le_bytes().to_vec();
    blob.extend(32u32.to_le_bytes());
    blob.extend(public);
    let kind = crate::sys::wide("ECCPUBLICBLOB");
    let mut h = std::ptr::null_mut();
    // SAFETY: uzunluklar tamponlarla uyumlu.
    unsafe {
        if BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, std::ptr::null_mut(), kind.as_ptr(), &mut h, blob.as_ptr(), blob.len() as u32, 0) != 0 {
            return false;
        }
        let k = Key(h);
        BCryptVerifySignature(k.0, std::ptr::null(), digest.as_ptr(), 32, signature.as_ptr(), 64, 0) == 0
    }
}

pub fn from_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    let mut out = [0; N];
    if s.len() != 2 * N || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        assert_eq!(Some(sha256(b"abc")), from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        // RFC 4231, 2. örnek
        assert_eq!(Some(hmac(b"Jefe", b"what do ya want for nothing?")), from_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
        // FIPS 197, C.1
        let k = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        assert_eq!(aes_block(&k, &from_hex("00112233445566778899aabbccddeeff").unwrap()), from_hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
        // GCM, 2. örnek: sıfır anahtar ve sıfır blok
        let c: [u8; 32] = from_hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf").unwrap();
        assert_eq!(gcm_open(&[0; 16], &[0; 12], &[], &c), Some(vec![0; 16]));
        let mut bad = c;
        bad[3] ^= 1;
        assert_eq!(gcm_open(&[0; 16], &[0; 12], &[], &bad), None);
        assert_eq!(gcm_open(&[0; 16], &[0; 12], &[], &c[..9]), None);
        assert_eq!(from_hex::<2>("zz00"), None);
    }
}
