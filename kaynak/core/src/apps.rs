//! Bir bağlantının hangi programa ait olduğunu Windows'a sorar. Yalnızca muaf uygulama varsa kullanılır.

use crate::sys;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable};

/// Bu yerel bağlantı noktasını kullanan işlemin küçük harfli dosya adı.
pub fn owner(tcp: bool, v6: bool, port: u16) -> Option<String> {
    let pid = find(&table(tcp, v6)?, tcp, v6, port)?;
    sys::process_path(pid)?.file_name().map(|n| n.to_string_lossy().to_lowercase())
}

fn table(tcp: bool, v6: bool) -> Option<Vec<u32>> {
    let family = if v6 { 23 } else { 2 };
    let mut buf = vec![0u32; 16 * 1024];
    for _ in 0..4 {
        let mut size = buf.len() as u32 * 4;
        // SAFETY: tampon boyutu bayt cinsinden doğru. 4: bağlantılar + işlem no, 1: UDP + işlem no.
        let r = unsafe {
            let p = buf.as_mut_ptr() as _;
            if tcp { GetExtendedTcpTable(p, &mut size, 0, family, 4, 0) } else { GetExtendedUdpTable(p, &mut size, 0, family, 1, 0) }
        };
        match r {
            0 => return Some(buf),
            122 => buf.resize(size as usize / 4 + 1024, 0),
            _ => return None,
        }
    }
    None
}

/// Tablo: satır sayısı, ardından sabit boylu satırlar. Bağlantı noktası ağ sırasındadır.
fn find(t: &[u32], tcp: bool, v6: bool, port: u16) -> Option<u32> {
    let (row, at, pid) = match (tcp, v6) {
        (true, false) => (6, 2, 5),
        (true, true) => (14, 5, 13),
        (false, false) => (3, 1, 2),
        (false, true) => (7, 5, 6),
    };
    let rows = t.get(1..)?.chunks_exact(row).take(t[0] as usize);
    rows.into_iter().find(|r| u16::from_be(r[at] as u16) == port).map(|r| r[pid])
}

/// Kullanıcının seçebilmesi için çalışan programlar; Windows'un kendi parçaları hariç.
pub fn running() -> Vec<String> {
    let windows = sys::system_dir().parent().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut v: Vec<String> = sys::processes()
        .into_iter()
        .filter(|(pid, name)| name != "sinkid dpi.exe" && sys::process_path(*pid).is_some_and(|p| !p.to_string_lossy().to_lowercase().starts_with(&windows)))
        .map(|p| p.1)
        .collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn finds_this_process() {
        let me = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_lowercase();
        for ip in ["127.0.0.1", "::1"] {
            let v6 = ip == "::1";
            let l = TcpListener::bind((ip, 0)).unwrap();
            let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            assert_eq!(owner(true, v6, c.local_addr().unwrap().port()).as_deref(), Some(me.as_str()), "{ip}");
            let u = UdpSocket::bind((ip, 0)).unwrap();
            assert_eq!(owner(false, v6, u.local_addr().unwrap().port()).as_deref(), Some(me.as_str()), "{ip}");
        }
        assert_eq!(owner(true, false, 1), None);
        assert!(running().contains(&me));
    }
}
