//! Ayarlar. Düz metin "anahtar=değer" biçiminde saklanır ve kanaldan aynı biçimde geçer.

use crate::methods::{Own, Strategy};
use crate::{dns, methods, setup, sys};
use std::collections::HashSet;
use std::path::PathBuf;

const MAX_SITES: usize = 500;
const MAX_DOMAINS: usize = 200;
const MAX_NETWORKS: usize = 30;
const MAX_APPS: usize = 100;
pub const MAX_OWN: usize = 50;

/// Hangi sitelerde QUIC kapatılır?
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Quic {
    /// Korunan bütün sitelerde.
    All,
    /// Yalnızca listede açık olan sitelerde.
    Listed,
    Off,
}

impl Quic {
    fn id(self) -> &'static str {
        match self {
            Quic::All => "1",
            Quic::Listed => "2",
            Quic::Off => "0",
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Site {
    pub name: String,
    pub domains: Vec<String>,
    /// Açık: koruma uygulanır. Kapalı: bu siteye hiç dokunulmaz.
    pub on: bool,
    /// Bu siteye özel yöntem; boşsa genel yöntem.
    pub method: String,
}

/// Bir ağda çalışan ayar.
#[derive(Clone, PartialEq, Debug)]
pub struct Net {
    pub key: String,
    pub isp: String,
    pub method: String,
    pub good: Vec<String>,
    pub auto: Vec<(String, String)>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Config {
    pub enabled: bool,
    /// true: yalnızca listedeki açık siteler. false: kapatılanlar dışında her site.
    pub only_selected: bool,
    pub quic: Quic,
    pub http: bool,
    pub autofix: bool,
    /// Discord sesli sohbet bağlantılarına yardım et.
    pub voice: bool,
    /// Her ağ için çalışan yöntemi ayrı hatırla.
    pub per_network: bool,
    pub dns: String,
    /// Kullanıcının kendi şifreli DNS adresi (dns = "ozel"). Yalnızca yönetici onayıyla değişir.
    pub dns_url: String,
    pub isp: String,
    pub method: String,
    pub sites: Vec<Site>,
    /// Kullanıcının yaptığı yöntemler; ayrı dosyada saklanır.
    pub own: Vec<Own>,
    /// Hiç dokunulmayan programların dosya adları (küçük harf).
    pub apps: Vec<String>,
    /// Aramada genel yöntemle açılmayan sitelere bulunan yöntem: site adı ve yöntem.
    pub auto: Vec<(String, String)>,
    /// Son testte açılan sitelerin adları; otomatik onarım bunlara bakar.
    pub good: Vec<String>,
    /// En son kullanılan en başta.
    pub networks: Vec<Net>,
}

impl Default for Config {
    fn default() -> Self {
        let site = |name: &str, domains: &str| Site { name: name.into(), domains: parse_domains(domains), on: true, method: String::new() };
        Config {
            enabled: true,
            only_selected: false,
            quic: Quic::All,
            http: true,
            autofix: true,
            voice: true,
            per_network: true,
            dns: "cloudflare".into(),
            dns_url: String::new(),
            own: vec![],
            apps: vec![],
            auto: vec![],
            isp: "diger".into(),
            method: "dengeli".into(),
            sites: vec![
                site("Discord", "discord.com discord.gg discordapp.com discordapp.net discord.media discordcdn.com discord.dev discord.new discord.gift discordstatus.com dis.gd"),
                site("Roblox", "roblox.com rbxcdn.com rbx.com"),
                site("Wattpad", "wattpad.com w.tt"),
                site("Pastebin", "pastebin.com"),
                site("Bitly", "bitly.com bit.ly"),
                site("archive.today", "archive.ph archive.today archive.is archive.li archive.vn archive.fo archive.md"),
            ],
            good: vec![],
            networks: vec![],
        }
    }
}

impl Config {
    pub fn encode(&self) -> String {
        let b = |v: bool| if v { "1" } else { "0" };
        let mut s = format!(
            "enabled={}\nonly_selected={}\nblock_quic={}\nhttp={}\nautofix={}\nvoice={}\nper_network={}\ndns={}\nisp={}\nmethod={}\ngood={}\nauto={}\ndns_url={}\napps={}\nsites={}\n",
            b(self.enabled),
            b(self.only_selected),
            self.quic.id(),
            b(self.http),
            b(self.autofix),
            b(self.voice),
            b(self.per_network),
            self.dns,
            self.isp,
            self.method,
            self.good.join("|"),
            pairs(&self.auto),
            self.dns_url,
            self.apps.join("|"),
            self.sites.len()
        );
        for x in &self.sites {
            s.push_str(&format!("site={}|{}|{}|{}\n", b(x.on), x.name, x.domains.join(" "), x.method));
        }
        for n in &self.networks {
            s.push_str(&format!("net={}|{}|{}|{}|{}\n", n.key, n.isp, n.method, n.good.join("\t"), pairs(&n.auto)));
        }
        s + &self.encode_own()
    }

    pub fn encode_own(&self) -> String {
        self.own.iter().map(|o| format!("own={}|{}|{}\n", o.id, o.name, o.strategy.encode())).collect()
    }

    pub fn has_method(&self, id: &str) -> bool {
        methods::find(id).is_some() || self.own.iter().any(|o| o.id == id)
    }

    /// Yöntemin yaptığı; "yalnızca DNS" ya da bilinmeyen yöntemde None.
    pub fn strategy(&self, id: &str) -> Option<Strategy> {
        self.own.iter().find(|o| o.id == id).map(|o| o.strategy).or_else(|| methods::find(id)?.strategy)
    }

    /// Siteye özel yöntem: önce kullanıcının seçtiği, sonra aramada bulunan.
    pub fn site_method<'a>(&'a self, s: &'a Site) -> Option<&'a str> {
        if !s.method.is_empty() {
            return Some(&s.method);
        }
        self.auto.iter().find(|a| a.0 == s.name).map(|a| a.1.as_str())
    }

    /// Kullanılmayan bir kimlik; silinenlerinki yeniden verilmez ki eski kayıtlar başka yönteme bağlanmasın.
    pub fn next_own_id(&self) -> String {
        let used = |id: &str| self.own.iter().any(|o| o.id == id) || self.networks.iter().any(|n| n.method == id || n.auto.iter().any(|a| a.1 == id));
        (1..).map(|i| format!("ozel{i}")).find(|id| !used(id)).unwrap_or_default()
    }

    /// Dosyadan gelen ayardaki yöntemleri, eldekileri silmeden ekler; ona başvuran seçimleri de düzeltir.
    pub fn merge_own(&mut self, existing: &[Own]) {
        let imported = std::mem::replace(&mut self.own, existing.to_vec());
        let mut renamed = vec![];
        for o in imported {
            let same = self.own.iter().find(|x| x.name == o.name && x.strategy == o.strategy).map(|x| x.id.clone());
            let id = same.unwrap_or_else(|| {
                let id = self.next_own_id();
                if self.own.len() < MAX_OWN {
                    self.own.push(Own { id: id.clone(), ..o.clone() });
                }
                id
            });
            renamed.push((o.id, id));
        }
        let fix = |m: &mut String| {
            if let Some(r) = renamed.iter().find(|r| r.0 == *m) {
                *m = r.1.clone();
            }
        };
        fix(&mut self.method);
        self.sites.iter_mut().for_each(|s| fix(&mut s.method));
        self.drop_unknown_methods();
    }

    /// Yöntemi siler; onu kullanan her şey sağlayıcının ilk yöntemine ya da genel yönteme döner.
    pub fn remove_own(&mut self, id: &str) {
        self.own.retain(|o| o.id != id);
        self.drop_unknown_methods();
    }

    fn drop_unknown_methods(&mut self) {
        let known: HashSet<String> = methods::METHODS.iter().map(|m| m.id.to_string()).chain(self.own.iter().map(|o| o.id.clone())).collect();
        if !known.contains(&self.method) {
            self.method = methods::isp(&self.isp).map_or("dengeli", |i| i.default_method()).into();
        }
        for s in &mut self.sites {
            if !known.contains(&s.method) {
                s.method.clear();
            }
        }
        self.auto.retain(|a| known.contains(&a.1));
        self.networks.retain(|n| known.contains(&n.method));
        for n in &mut self.networks {
            n.auto.retain(|a| known.contains(&a.1));
        }
    }

    /// Kullanılan yöntemi bu ağın kaydına yazar.
    pub fn remember(&mut self, key: &str) {
        self.networks.retain(|n| n.key != key);
        self.networks.insert(0, Net { key: key.into(), isp: self.isp.clone(), method: self.method.clone(), good: self.good.clone(), auto: self.auto.clone() });
        self.networks.truncate(MAX_NETWORKS);
    }

    /// Tanınmayan ya da geçersiz değerler varsayılanda kalır.
    pub fn decode(text: &str) -> Config {
        let mut c = Config::default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k {
                "enabled" => c.enabled = v == "1",
                "only_selected" => c.only_selected = v == "1",
                "block_quic" => {
                    c.quic = match v {
                        "0" => Quic::Off,
                        "2" => Quic::Listed,
                        _ => Quic::All,
                    }
                }
                "own" if c.own.len() < MAX_OWN => {
                    let p: Vec<&str> = v.split('|').collect();
                    if let [id, name, s] = p[..] {
                        let name = clean_name(name);
                        let number = id.strip_prefix("ozel").is_some_and(|n| (1..=6).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()));
                        if let (true, false, Some(strategy)) = (number && !c.own.iter().any(|o| o.id == id), name.is_empty(), Strategy::decode(s)) {
                            c.own.push(Own { id: id.into(), name, strategy });
                        }
                    }
                }
                "auto" => c.auto = parse_pairs(v),
                "dns_url" if dns::split_url(v).is_some() => c.dns_url = v.into(),
                "apps" => c.apps = v.split('|').filter_map(clean_app).take(MAX_APPS).collect(),
                "http" => c.http = v == "1",
                "autofix" => c.autofix = v == "1",
                "voice" => c.voice = v == "1",
                "per_network" => c.per_network = v == "1",
                "net" if c.networks.len() < MAX_NETWORKS => {
                    let p: Vec<&str> = v.split('|').collect();
                    // Beşinci alan sonradan eklendi; eski dosyada yoktur.
                    if let [key, isp, method, good, ref rest @ ..] = p[..] {
                        let hex = key.len() == 12 && key.bytes().all(|b| b.is_ascii_hexdigit());
                        if hex && methods::isp(isp).is_some() {
                            let good = good.split('\t').filter(|x| !x.is_empty()).map(clean_name).collect();
                            c.networks.push(Net { key: key.into(), isp: isp.into(), method: clean_name(method), good, auto: parse_pairs(rest.first().unwrap_or(&"")) });
                        }
                    }
                }
                "dns" if v == "off" || v == dns::OWN || dns::provider(v).is_some() => c.dns = v.into(),
                "isp" if methods::isp(v).is_some() => c.isp = v.into(),
                "method" => c.method = clean_name(v),
                "good" => c.good = v.split('|').filter(|x| !x.is_empty()).take(MAX_SITES).map(clean_name).collect(),
                "sites" => c.sites.clear(),
                "site" if c.sites.len() < MAX_SITES => {
                    let mut p = v.splitn(4, '|');
                    let (Some(on), Some(name), Some(domains)) = (p.next(), p.next(), p.next()) else { continue };
                    let method = clean_name(p.next().unwrap_or(""));
                    let (name, mut domains) = (clean_name(name), parse_domains(domains));
                    // Testte ilk adres denenir. Eski listede başta duran archive.today engelli değildir, engelli olan archive.ph'dir.
                    if domains.first().is_some_and(|d| d == "archive.today") {
                        if let Some(i) = domains.iter().position(|d| d == "archive.ph") {
                            domains.swap(0, i);
                        }
                    }
                    if !name.is_empty() && !domains.is_empty() {
                        c.sites.push(Site { name, domains, on: on == "1", method });
                    }
                }
                _ => {}
            }
        }
        if !text.lines().any(|l| l.starts_with("method=")) {
            c.method = Config::default().method;
        }
        c.drop_unknown_methods();
        if c.dns == dns::OWN && c.dns_url.is_empty() {
            c.dns = Config::default().dns;
        }
        c
    }

    pub fn dir() -> PathBuf {
        sys::program_data().join("Sinkid DPI")
    }

    fn path() -> PathBuf {
        Self::dir().join("ayarlar.txt")
    }

    /// Kullanıcının yöntemleri program klasöründe durur; program kaldırılsa da silinmez.
    fn own_path() -> PathBuf {
        setup::dir().join("yontemlerim.txt")
    }

    /// Dosya o an başka bir programca (örneğin virüs tarayıcı) tutuluyorsa bekler: boş sanılırsa üzerine yazılırdı.
    fn read_own() -> String {
        for _ in 0..20 {
            match std::fs::read(Self::own_path()) {
                Ok(b) => return String::from_utf8_lossy(&b).into_owned(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(250)),
            }
        }
        String::new()
    }

    /// Yalnızca kayıtlı özel yöntemler.
    pub fn load_own() -> Vec<Own> {
        Self::decode(&Self::read_own()).own
    }

    pub fn load() -> Config {
        let own = Self::read_own();
        std::fs::read_to_string(Self::path()).map_or_else(
            |_| Config { own: Self::load_own(), ..Config::default() },
            |t| Self::decode(&format!("{t}\n{own}")),
        )
    }

    pub fn save(&self) -> std::io::Result<()> {
        let own = self.encode_own();
        if own != Self::read_own() {
            replace(&Self::own_path(), &own)?; // önce yöntemler: ayarlar onlara başvurur
        }
        replace(&Self::path(), &Config { own: vec![], ..self.clone() }.encode())
    }
}

/// Yarım yazılmış dosya kalmasın: önce yan dosyaya yazar, sonra yerine koyar.
fn replace(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, path)
}

fn pairs(v: &[(String, String)]) -> String {
    v.iter().map(|a| format!("{}\t{}", a.0, a.1)).collect::<Vec<_>>().join("\t")
}

fn parse_pairs(v: &str) -> Vec<(String, String)> {
    let p: Vec<String> = v.split('\t').map(clean_name).collect();
    p.chunks_exact(2).filter(|c| !c[0].is_empty() && !c[1].is_empty()).take(MAX_SITES).map(|c| (c[0].clone(), c[1].clone())).collect()
}

/// "C:\Yol\Oyun.EXE" → "oyun.exe". Program dosyası değilse None.
pub fn clean_app(s: &str) -> Option<String> {
    let s = s.trim().rsplit(['\\', '/']).next()?.to_lowercase();
    let ok = s.len() > 4 && s.len() <= 120 && s.ends_with(".exe") && !s.chars().any(|c| c.is_control() || "|=<>:\"?*".contains(c));
    ok.then_some(s)
}

/// Ad alanı ayraç karakterleri içeremez.
pub fn clean_name(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() && !matches!(c, '|' | '=')).collect::<String>().trim().chars().take(40).collect()
}

/// "https://www.Site.com/x" → "site.com". Geçersizse None.
pub fn normalize_domain(s: &str) -> Option<String> {
    let s = s.trim().to_lowercase();
    let s = s.split_once("://").map_or(s.as_str(), |x| x.1);
    let s = s.split(['/', '?', '#', ':']).next()?;
    let s = s.strip_prefix("*.").unwrap_or(s);
    let s = s.strip_prefix("www.").unwrap_or(s).trim_matches('.');
    let s = sys::to_ascii_domain(s)?;
    let labels: Vec<&str> = s.split('.').collect();
    let ok = s.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && labels.last().is_some_and(|l| l.len() >= 2);
    ok.then_some(s)
}

pub fn parse_domains(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    text.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter_map(normalize_domain)
        .filter(|d| seen.insert(d.clone()))
        .take(MAX_DOMAINS)
        .collect()
}

/// Alan adının kendisi ya da üst alanlarından biri kümede mi?
pub fn matches(set: &HashSet<String>, host: &str) -> bool {
    let mut h = host;
    while !set.is_empty() {
        if set.contains(h) {
            return true;
        }
        match h.split_once('.') {
            Some((_, rest)) => h = rest,
            None => break,
        }
    }
    false
}

/// Durum yanıtı gibi basit "anahtar=değer" metinleri için.
pub fn value<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| *k == key).map_or("", |x| x.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut c = Config { only_selected: true, method: "md5".into(), isp: "vodafone".into(), dns: "google".into(), ..Default::default() };
        c.sites[1].on = false;
        c.own.push(Own { id: "ozel1".into(), name: "Benimki".into(), strategy: Strategy { split2: true, ttl: 4, ..methods::NONE } });
        c.sites[2].method = "ozel1".into();
        c.auto = vec![("Roblox".into(), "ttl4".into()), ("Bitly".into(), "ozel1".into())];
        c.apps = vec!["oyun.exe".into()];
        c.quic = Quic::Listed;
        (c.dns, c.dns_url) = ("ozel".into(), "https://dns.ornek.com/abc".into());
        c.good = vec!["Discord".into(), "archive.today".into()];
        c.remember("001122aabbcc");
        c.method = "bol".into();
        c.remember("aabbccddeeff");
        c.remember("001122aabbcc");
        assert_eq!(c.networks.iter().map(|n| n.key.as_str()).collect::<Vec<_>>(), ["001122aabbcc", "aabbccddeeff"]);
        assert_eq!(Config::decode(&c.encode()), c);
        c.sites.clear();
        assert_eq!(Config::decode(&c.encode()), c);
    }

    #[test]
    fn deleting_a_method_leaves_nothing_behind() {
        let mut c = Config { own: vec![Own { id: "ozel1".into(), name: "x".into(), strategy: Strategy { split2: true, ..methods::NONE } }], ..Default::default() };
        c.method = "ozel1".into();
        c.isp = "vodafone".into();
        c.sites[0].method = "ozel1".into();
        c.auto = vec![("Roblox".into(), "ozel1".into())];
        assert!(c.strategy("ozel1").is_some_and(|s| s.split2) && c.site_method(&c.sites[1]) == Some("ozel1"));
        assert_eq!(c.next_own_id(), "ozel2");
        c.remove_own("ozel1");
        assert_eq!((c.method.as_str(), c.sites[0].method.as_str(), c.auto.len()), ("bol5", "", 0));
    }

    #[test]
    fn importing_keeps_existing_methods() {
        let own = |id: &str, name: &str, ttl| Own { id: id.into(), name: name.into(), strategy: Strategy { ttl, ..methods::NONE } };
        let mut c = Config { own: vec![own("ozel1", "Arkadaşın", 3), own("ozel2", "Ortak", 4)], method: "ozel1".into(), ..Default::default() };
        c.sites[0].method = "ozel2".into();
        c.merge_own(&[own("ozel1", "Benim", 5), own("ozel7", "Ortak", 4)]);
        assert_eq!(c.own.iter().map(|o| o.name.as_str()).collect::<Vec<_>>(), ["Benim", "Ortak", "Arkadaşın"]);
        assert_eq!(c.strategy(&c.method).unwrap().ttl, 3);
        assert_eq!(c.sites[0].method, "ozel7");
    }

    #[test]
    fn archive_is_tested_with_its_blocked_address() {
        let c = Config::decode("sites=2\nsite=1|archive.today|archive.today archive.ph archive.is\nsite=1|B|archive.today b.com");
        assert_eq!(c.sites[0].domains, ["archive.ph", "archive.today", "archive.is"]);
        assert_eq!(c.sites[1].domains[0], "archive.today"); // kullanıcının kendi yazdığı liste değişmez
        assert_eq!(Config::decode(&c.encode()), c);
    }

    #[test]
    fn old_files_still_load() {
        let c = Config::decode("block_quic=0\nmethod=md5\nsites=1\nsite=0|A|a.com\nnet=001122aabbcc|vodafone|bol|A");
        assert_eq!((c.quic, c.sites.len(), c.networks[0].good.len()), (Quic::Off, 1, 1));
        assert!(!c.sites[0].on && c.sites[0].domains == ["a.com"] && c.method == "md5");
    }

    #[test]
    fn apps() {
        assert_eq!(clean_app(r"C:\Oyunlar\Oyun.EXE").as_deref(), Some("oyun.exe"));
        for bad in ["", ".exe", "a.dll", "a|b.exe", "a=b.exe"] {
            assert_eq!(clean_app(bad), None, "{bad}");
        }
    }

    #[test]
    fn bad_values_keep_defaults() {
        assert_eq!(Config::decode("dns=kotu\nmethod=dengeli\nisp=x\ndns=ozel\ndns_url=http://a.b\nown=x|y|split2\nown=ozel1||split2\nown=ozel1|a|bozuk\napps=x\nsite=bozuk\nsite=1|a|<b>"), Config::default());
    }

    #[test]
    fn domains() {
        assert_eq!(normalize_domain("https://www.Örnek.com/yol?a=1").as_deref(), Some("xn--rnek-4qa.com"));
        assert_eq!(normalize_domain("*.site.com.tr:8080").as_deref(), Some("site.com.tr"));
        for bad in ["", "yerel", "a b.com", "<x>.com", "-a.com", "a..com"] {
            assert_eq!(normalize_domain(bad), None, "{bad}");
        }
        let set = HashSet::from(["banka.com.tr".to_string()]);
        assert!(matches(&set, "sube.banka.com.tr") && matches(&set, "banka.com.tr"));
        assert!(!matches(&set, "sahtebanka.com.tr") && !matches(&set, "com.tr"));
    }
}
