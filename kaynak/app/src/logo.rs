//! Tepsi simgesi: levye. Görev çubuğunun rengine göre açık ya da koyu çizilir, durum noktası eklenir.

use sinkid_core::setup::windows_is_light;
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconFromResourceEx, GetSystemMetrics, HICON, LR_DEFAULTCOLOR, SM_CXSMICON};

/// 128x128 saydamlık haritası.
static SHAPE: &[u8; 128 * 128] = include_bytes!("../../assets/levye.a8");

#[derive(Clone, Copy, PartialEq)]
pub enum Dot {
    /// Koruma kapalı: soluk simge, nokta yok.
    None,
    Good,
    Bad,
}

/// (x, y) pikselinin şeklin ne kadarıyla kaplandığı (0-1).
fn shape(x: usize, y: usize, n: usize) -> f32 {
    let range = |i: usize| i * 128 / n..((i + 1) * 128).div_ceil(n);
    let mut sum = 0u32;
    let mut count = 0;
    for v in range(y) {
        for u in range(x) {
            sum += SHAPE[v * 128 + u] as u32;
            count += 1;
        }
    }
    // Küçük boyda ince hatlar solar; biraz güçlendir.
    (sum as f32 / count as f32 / 255.0 * 1.35).min(1.0)
}

pub fn pixels(n: usize, light: bool, dot: Dot) -> Vec<[u8; 4]> {
    let ink = if light { 20.0 } else { 255.0 };
    let r = n as f32 * 0.2;
    let c = r + 0.5; // sol üst köşe: levyenin boş bıraktığı yer
    let mut out = vec![];
    for y in 0..n {
        for x in 0..n {
            let mut a = shape(x, y, n) * if dot == Dot::None { 0.5 } else { 1.0 };
            let mut rgb = [ink; 3];
            if dot != Dot::None {
                let d = ((x as f32 + 0.5 - c).powi(2) + (y as f32 + 0.5 - c).powi(2)).sqrt();
                a *= (d - r - 1.0).clamp(0.0, 1.0); // noktanın çevresinde boşluk
                let k = (r - d + 0.5).clamp(0.0, 1.0);
                if k > 0.0 {
                    rgb = if dot == Dot::Good { [70.0, 190.0, 110.0] } else { [230.0, 90.0, 75.0] };
                    a = k;
                }
            }
            out.push([rgb[2] as u8, rgb[1] as u8, rgb[0] as u8, (a * 255.0) as u8]);
        }
    }
    out
}

pub fn icon(dot: Dot) -> HICON {
    // SAFETY: bağımsız değişkensiz sorgu.
    let n = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 64) as usize;
    let mut v: Vec<u8> = vec![];
    for x in [40u32, n as u32, n as u32 * 2, 1 | 32 << 16, 0, 0, 0, 0, 0, 0] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    let p = pixels(n, windows_is_light(true), dot);
    for row in p.chunks(n).rev() {
        v.extend(row.iter().flatten());
    }
    v.resize(v.len() + n.div_ceil(32) * 4 * n, 0); // maske: saydamlık alfa kanalında
    // SAFETY: v, tek bir simge görüntüsünü eksiksiz içerir.
    unsafe { CreateIconFromResourceEx(v.as_ptr(), v.len() as u32, 1, 0x0003_0000, n as i32, n as i32, LR_DEFAULTCOLOR) }
}
