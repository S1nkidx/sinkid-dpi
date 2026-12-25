//! Bağlı olunan ağı tanır: varsayılan ağ geçidinin donanım adresi. Yalnızca bu bilgisayarda saklanır.

use std::net::Ipv4Addr;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, SendARP, MIB_IPFORWARDROW};

/// İnternete giden yolun ilk durağı (modem). 8.8.8.8'e giden yol sorulur; paket gönderilmez.
pub fn gateway() -> Option<Ipv4Addr> {
    // SAFETY: çıktı yapısı geçerli.
    unsafe {
        let mut row: MIB_IPFORWARDROW = std::mem::zeroed();
        (GetBestRoute(0x0808_0808, 0, &mut row) == 0 && row.dwForwardNextHop != 0).then(|| Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes()))
    }
}

/// Bağlantı yoksa ya da ağ geçidinin donanım adresi yoksa (örneğin VPN) None.
pub fn current() -> Option<String> {
    let hop = u32::from_ne_bytes(gateway()?.octets());
    let mut mac = [0u8; 8];
    let mut len = mac.len() as u32;
    // SAFETY: çıktı tamponlarının boyutları doğru veriliyor.
    unsafe {
        if SendARP(hop, 0, mac.as_mut_ptr() as _, &mut len) != 0 || len != 6 {
            return None;
        }
    }
    (mac[..6] != [0; 6]).then(|| mac[..6].iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn stable() {
        let a = super::current();
        assert_eq!(a, super::current());
        assert!(a.is_none_or(|k| k.len() == 12));
    }
}
