//! Windows'un DNS ayarı bu bilgisayardaki başka bir programa (127.0.0.1) bağlıysa bulur ve
//! otomatik ayara döndürür. Örneğin SplitWire'ın dnscrypt-proxy'si: silinirse internet kesilir.

use crate::i18n::msg;
use crate::sys::{self, wide};
use std::net::ToSocketAddrs;
use std::time::Duration;
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
    DNS_SETTING_PROFILE_NAMESERVER,
};
use windows_sys::Win32::System::Registry::{RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, RegCloseKey, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ};

/// Bir ağ bağdaştırıcısındaki, bu bilgisayarı gösteren DNS ayarı.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
    guid: String,
    v6: bool,
    /// Windows 11'in ağ profiline özel ayarı mı?
    profile: bool,
    value: String,
}

fn points_here(servers: &str) -> bool {
    let mut list = servers.split([',', ' ', ';']).filter(|s| !s.is_empty()).peekable();
    list.peek().is_some() && list.all(|s| s.starts_with("127.") || s == "::1")
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: anahtar bize ait.
        unsafe { RegCloseKey(self.0) };
    }
}

fn entries() -> Vec<Entry> {
    let mut out = vec![];
    for (service, v6) in [("Tcpip", false), ("Tcpip6", true)] {
        let root = format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces");
        let mut key = std::ptr::null_mut();
        // SAFETY: yol sıfırla biter, çıktı geçerli.
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&root).as_ptr(), 0, KEY_READ, &mut key) } != 0 {
            continue;
        }
        let key = Key(key);
        for i in 0.. {
            let mut name = [0u16; 256];
            let mut n = name.len() as u32;
            let null = std::ptr::null_mut();
            // SAFETY: tampon boyutu veriliyor.
            if unsafe { RegEnumKeyExW(key.0, i, name.as_mut_ptr(), &mut n, std::ptr::null_mut(), null, std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
                break;
            }
            let guid = String::from_utf16_lossy(&name[..n as usize]);
            for (field, profile) in [("NameServer", false), ("ProfileNameServer", true)] {
                let mut buf = [0u16; 512];
                let mut size = size_of_val(&buf) as u32;
                // SAFETY: tampon boyutu bayt cinsinden veriliyor.
                let r = unsafe {
                    RegGetValueW(key.0, name.as_ptr(), wide(field).as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr() as _, &mut size)
                };
                let value = String::from_utf16_lossy(&buf[..(size as usize / 2).saturating_sub(1).min(buf.len())]);
                if r == 0 && points_here(&value) {
                    out.push(Entry { guid: guid.clone(), v6, profile, value });
                }
            }
        }
    }
    out
}

/// Windows'un DNS'i bu bilgisayardaki bir programa mı bağlı?
pub fn is_local() -> bool {
    !entries().is_empty()
}

/// "{7440E4B6-....}" → GUID
fn parse_guid(s: &str) -> Option<GUID> {
    let hex: String = s.trim_matches(['{', '}']).split('-').collect();
    (hex.len() == 32 && hex.is_ascii()).then(|| u128::from_str_radix(&hex, 16).ok().map(GUID::from_u128)).flatten()
}

fn set(e: &Entry, value: &str) -> Result<(), String> {
    let guid = parse_guid(&e.guid).ok_or("GUID")?;
    let mut text = wide(value);
    let flag = if e.profile { DNS_SETTING_PROFILE_NAMESERVER } else { DNS_SETTING_NAMESERVER };
    let mut s = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: (flag | if e.v6 { DNS_SETTING_IPV6 } else { 0 }) as u64,
        ..Default::default()
    };
    if e.profile {
        s.ProfileNameServer = text.as_mut_ptr();
    } else {
        s.NameServer = text.as_mut_ptr();
    }
    // SAFETY: yapı ve metin çağrı boyunca yaşar.
    match unsafe { SetInterfaceDnsSettings(guid, &s) } {
        0 => Ok(()),
        c => Err(std::io::Error::from_raw_os_error(c as i32).to_string()),
    }
}

/// Windows'un aklındaki eski yanıtları siler; koruma kapalıyken sahte adresler birikmiş olabilir.
pub fn flush() {
    let _ = sys::system_tool("ipconfig.exe").arg("/flushdns").stdout(std::process::Stdio::null()).status();
}

fn works() -> bool {
    (0..6).any(|i| {
        if i > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        ("example.com", 443).to_socket_addrs().is_ok_and(|mut a| a.next().is_some())
    })
}

/// Otomatik ayara döndürür. Sonrasında adresler çözülemiyorsa eski ayarı geri koyar. Yönetici yetkisi ister.
pub fn reset() -> Result<(), String> {
    let old = entries();
    let mut result = Ok(());
    for e in &old {
        if let Err(x) = set(e, "") {
            result = Err(msg("err.file", &[&x]));
            break;
        }
    }
    flush();
    if result.is_ok() && !works() {
        result = Err(msg("err.windns", &[]));
    }
    if result.is_err() {
        for e in &old {
            let _ = set(e, &e.value);
        }
        flush();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_local_servers() {
        for s in ["127.0.0.1", "::1", "127.0.0.1,127.0.0.2", "127.0.0.53 ::1"] {
            assert!(points_here(s), "{s}");
        }
        for s in ["", "1.1.1.1", "127.0.0.1,8.8.8.8", "192.168.1.1", "::1234"] {
            assert!(!points_here(s), "{s}");
        }
    }

    #[test]
    fn guid() {
        let g = parse_guid("{7440e4b6-0102-0304-0506-0708090a0b0c}").unwrap();
        assert_eq!((g.data1, g.data2, g.data3, g.data4), (0x7440E4B6, 0x0102, 0x0304, [5, 6, 7, 8, 9, 10, 11, 12]));
        assert!(parse_guid("{x}").is_none());
        entries(); // okuma yönetici istemez, çökmez
    }
}
