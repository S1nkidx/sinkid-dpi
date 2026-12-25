//! Çeviriler. Metinler `core/lang/<kod>.txt` dosyalarındadır ve programa gömülür.
//!
//! Servis dil bilmez: mesajları `msg` ile anahtar + değer olarak üretir, arayüz `render` ile kendi
//! diline çevirir. Böylece aynı servise bağlanan her kullanıcı kendi dilini görür.

use crate::setup;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

pub struct Lang {
    pub code: &'static str,
    /// Dilin kendi dilindeki adı.
    pub name: &'static str,
    /// Windows'un birincil dil numarası.
    windows: u16,
    text: &'static str,
}

macro_rules! lang {
    ($code:literal, $name:literal, $id:literal) => {
        Lang { code: $code, name: $name, windows: $id, text: include_str!(concat!("../lang/", $code, ".txt")) }
    };
}

pub const LANGS: &[Lang] = &[
    lang!("tr", "Türkçe", 0x1F),
    lang!("en", "English", 0x09),
    lang!("ru", "Русский", 0x19),
    lang!("de", "Deutsch", 0x07),
    lang!("es", "Español", 0x0A),
    lang!("fr", "Français", 0x0C),
];
const ENGLISH: usize = 1;

const SEP: char = '\u{1f}';
static CURRENT: AtomicUsize = AtomicUsize::new(ENGLISH);

type Table = HashMap<&'static str, String>;

fn parse(text: &'static str) -> Table {
    text.lines().filter_map(|l| l.split_once(" = ")).map(|(k, v)| (k.trim(), v.trim().replace("\\n", "\n"))).collect()
}

fn table(i: usize) -> &'static Table {
    static T: OnceLock<Vec<OnceLock<Table>>> = OnceLock::new();
    T.get_or_init(|| LANGS.iter().map(|_| OnceLock::new()).collect())[i].get_or_init(|| parse(LANGS[i].text))
}

pub fn current() -> usize {
    CURRENT.load(Ordering::Relaxed)
}

pub fn use_code(code: &str) -> bool {
    let i = LANGS.iter().position(|l| l.code == code);
    CURRENT.store(i.unwrap_or(current()), Ordering::Relaxed);
    i.is_some()
}

/// Kullanıcının seçimini, yoksa Windows'un dilini kullanır. Desteklenmeyen dillerde İngilizce.
pub fn load() {
    if setup::preference("Dil").is_some_and(|c| use_code(&c)) {
        return;
    }
    // SAFETY: bağımsız değişken almaz.
    let id = unsafe { GetUserDefaultUILanguage() } & 0x3FF;
    CURRENT.store(LANGS.iter().position(|l| l.windows == id).unwrap_or(ENGLISH), Ordering::Relaxed);
}

pub fn t(key: &str) -> String {
    table(current()).get(key).cloned().unwrap_or_else(|| key.to_string())
}

/// `{0}`, `{1}`… yerlerine değerleri koyar. `@` ile başlayan değer de bir çeviri anahtarıdır.
pub fn f(key: &str, args: &[&str]) -> String {
    let mut s = t(key);
    for (i, a) in args.iter().enumerate() {
        let v = a.strip_prefix('@').map_or_else(|| a.to_string(), t);
        s = s.replace(&format!("{{{i}}}"), &v);
    }
    s
}

/// Dilden bağımsız mesaj; tek satırdır.
pub fn msg(key: &str, args: &[&str]) -> String {
    let mut s = key.to_string();
    for a in args {
        s.push(SEP);
        s.extend(a.chars().map(|c| if c.is_control() { ' ' } else { c }));
    }
    s
}

/// `msg` çıktısını çevirir. Başka metinler (örneğin dosya hataları) olduğu gibi kalır.
pub fn render(m: &str) -> String {
    let mut p = m.split(SEP);
    let key = p.next().unwrap_or("");
    if table(current()).contains_key(key) { f(key, &p.collect::<Vec<_>>()) } else { m.replace(SEP, " ") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::methods::METHODS;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn holes(s: &str) -> BTreeSet<&str> {
        (0..4).map(|i| ["{0}", "{1}", "{2}", "{3}"][i]).filter(|h| s.contains(h)).collect()
    }

    #[test]
    fn languages_are_complete() {
        let base = table(0);
        for (i, l) in LANGS.iter().enumerate() {
            let t = table(i);
            let lines = l.text.lines().filter(|x| !x.trim().is_empty()).count();
            assert_eq!(lines, t.len(), "{}: bozuk ya da tekrarlanan satır", l.code);
            let (a, b): (BTreeSet<_>, BTreeSet<_>) = (base.keys().collect(), t.keys().collect());
            assert_eq!(a.symmetric_difference(&b).collect::<Vec<_>>(), Vec::<&&&str>::new(), "{}", l.code);
            for (k, v) in t {
                assert_eq!(holes(v), holes(&base[k]), "{} {k}", l.code);
                assert!(!v.is_empty(), "{} {k}", l.code);
            }
        }
        for m in METHODS {
            assert!(base.contains_key(format!("method.{}", m.id).as_str()) && base.contains_key(format!("method.{}.info", m.id).as_str()), "{}", m.id);
        }
    }

    /// Kaynakta geçen her anahtar dosyada, dosyadaki her anahtar kaynakta olmalı.
    #[test]
    fn keys_match_sources() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut source = String::new();
        for d in ["core/src", "app/src", "app/ui"] {
            for e in std::fs::read_dir(root.join(d)).unwrap() {
                let p = e.unwrap().path();
                if p.file_name().unwrap() != "i18n.rs" {
                    source += &std::fs::read_to_string(p).unwrap();
                }
            }
        }
        let base = table(0);
        // Teşhis açıklamaları sonuca göre adlandırılır.
        for k in base.keys().filter(|k| !k.starts_with("method.") && !k.starts_with("isp.") && !(k.starts_with("diag.") && k.ends_with(".info"))) {
            let used = ["\"", "\"@", "\"hata="].iter().any(|p| source.contains(&format!("{p}{k}\""))) || source.contains(&format!("verdict={k}\\n"));
            assert!(used, "kullanılmayan anahtar: {k}");
        }
        for call in ["Tr.s(\"", "Tr.a(\"", "i18n::t(\"", "i18n::f(\"", "msg(\"", "win(\""] {
            for part in source.split(call).skip(1) {
                let k = part.split('"').next().unwrap();
                assert!(base.contains_key(k) || k.ends_with('.'), "eksik anahtar: {k}");
            }
        }
    }

    #[test]
    fn messages() {
        CURRENT.store(ENGLISH, Ordering::Relaxed);
        assert_eq!(render(&msg("msg.trying", &["1", "13", "@method.dengeli"])), "Trying 1/13: Balanced");
        assert_eq!(render("C:\\x: Access denied"), "C:\\x: Access denied");
        assert!(!msg("err.open", &["a\r\nb"]).contains('\n'));
    }
}
