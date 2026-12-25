//! DPI atlatma yöntemleri ve her sağlayıcı için denenme sırası.

/// ClientHello'ya ne yapılacağı.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Strategy {
    /// 2. bayttan böl.
    pub split2: bool,
    /// Site adının ortasından böl.
    pub split_sni: bool,
    /// Parçaları ters sırayla gönder.
    pub reverse: bool,
    /// Önce giden parçanın başına bir bayt çöp ekle; sunucu sonradan gelen gerçek baytı kullanır.
    pub overlap: bool,
    /// Sahte paketin TTL değeri, 0 = yok.
    pub ttl: u8,
    /// TTL'i sunucunun uzaklığından hesapla.
    pub auto_ttl: bool,
    /// Sahte pakete TCP MD5 seçeneği ekle; Linux sunucular böyle paketi atar.
    pub md5: bool,
    pub bad_sum: bool,
    pub bad_seq: bool,
    pub repeat: u8,
}

pub const NONE: Strategy = Strategy {
    split2: false,
    split_sni: false,
    reverse: false,
    overlap: false,
    ttl: 0,
    auto_ttl: false,
    md5: false,
    bad_sum: false,
    bad_seq: false,
    repeat: 1,
};

impl Strategy {
    /// "split2,reverse,ttl=5" gibi; sıra önemsiz.
    pub fn encode(&self) -> String {
        let flags = [
            ("split2", self.split2),
            ("sni", self.split_sni),
            ("reverse", self.reverse),
            ("overlap", self.overlap),
            ("auto", self.auto_ttl),
            ("md5", self.md5),
            ("badsum", self.bad_sum),
            ("badseq", self.bad_seq),
        ];
        let mut v: Vec<String> = flags.iter().filter(|f| f.1).map(|f| f.0.to_string()).collect();
        v.push(format!("ttl={}", self.ttl));
        v.push(format!("repeat={}", self.repeat));
        v.join(",")
    }

    /// Tanınmayan ya da sınır dışı bir değer varsa, veya hiçbir şey yapmıyorsa None.
    pub fn decode(text: &str) -> Option<Strategy> {
        let mut s = NONE;
        for part in text.split(',') {
            match part.split_once('=') {
                Some(("ttl", v)) => s.ttl = v.parse().ok().filter(|v| *v <= 12)?,
                Some(("repeat", v)) => s.repeat = v.parse().ok().filter(|v| (1..=3).contains(v))?,
                None => match part {
                    "split2" => s.split2 = true,
                    "sni" => s.split_sni = true,
                    "reverse" => s.reverse = true,
                    "overlap" => s.overlap = true,
                    "auto" => s.auto_ttl = true,
                    "md5" => s.md5 = true,
                    "badsum" => s.bad_sum = true,
                    "badseq" => s.bad_seq = true,
                    _ => return None,
                },
                _ => return None,
            }
        }
        s.works().then_some(s)
    }

    /// Paketlerde gerçekten bir şey değiştiriyor mu?
    pub fn works(&self) -> bool {
        self.split2 || self.split_sni || self.fakes()
    }

    pub fn fakes(&self) -> bool {
        self.ttl > 0 || self.auto_ttl || self.md5 || self.bad_sum || self.bad_seq
    }
}

/// Kullanıcının kendi yaptığı yöntem.
#[derive(Clone, PartialEq, Debug)]
pub struct Own {
    /// "ozel" + sayı
    pub id: String,
    pub name: String,
    pub strategy: Strategy,
}

/// Adı ve açıklaması çeviri dosyalarında: `method.<id>` ve `method.<id>.info`.
pub struct Method {
    pub id: &'static str,
    /// None: pakete dokunma, yalnızca şifreli DNS.
    pub strategy: Option<Strategy>,
}

pub const METHODS: &[Method] = &[
    Method {
        id: "ters",
        strategy: Some(Strategy { split2: true, reverse: true, overlap: true, ..NONE }),
    },
    Method {
        id: "dengeli",
        strategy: Some(Strategy { split2: true, reverse: true, ttl: 5, bad_sum: true, bad_seq: true, ..NONE }),
    },
    Method {
        id: "ototl",
        strategy: Some(Strategy { split2: true, reverse: true, auto_ttl: true, ..NONE }),
    },
    Method {
        id: "ttl4",
        strategy: Some(Strategy { ttl: 4, ..NONE }),
    },
    Method {
        id: "ttl3",
        strategy: Some(Strategy { ttl: 3, ..NONE }),
    },
    Method {
        id: "ttl5",
        strategy: Some(Strategy { ttl: 5, ..NONE }),
    },
    Method {
        id: "md5",
        strategy: Some(Strategy { md5: true, ..NONE }),
    },
    Method {
        id: "md5ttl3",
        strategy: Some(Strategy { md5: true, ttl: 3, ..NONE }),
    },
    Method {
        id: "bol5",
        strategy: Some(Strategy { split2: true, ttl: 5, ..NONE }),
    },
    Method {
        id: "ters3",
        strategy: Some(Strategy { split2: true, reverse: true, ttl: 3, ..NONE }),
    },
    Method {
        id: "bol",
        strategy: Some(Strategy { split2: true, ..NONE }),
    },
    Method {
        id: "sni",
        strategy: Some(Strategy { split2: true, split_sni: true, reverse: true, bad_sum: true, bad_seq: true, ..NONE }),
    },
    Method {
        id: "guclu",
        strategy: Some(Strategy {
            split2: true,
            split_sni: true,
            reverse: true,
            auto_ttl: true,
            bad_sum: true,
            bad_seq: true,
            repeat: 2,
            ..NONE
        }),
    },
    Method {
        id: "dns",
        strategy: None,
    },
];

pub fn find(id: &str) -> Option<&'static Method> {
    METHODS.iter().find(|m| m.id == id)
}

pub struct Isp {
    pub id: &'static str,
    /// Türkçe adı. Çevrilmesi gerekenler dosyalarda `isp.<id>` olarak bulunur.
    pub name: &'static str,
    /// Önce denenecek yöntemler. Kalanlar METHODS sırasıyla bunların ardından denenir.
    first: &'static [&'static str],
}

// Kaynak: SplitWire-Turkey'in zapret/zapret2 hazır ayarları ile GoodbyeDPI-Turkey betikleri.
// Türk Telekom'da "dengeli" başta: gerçek hatta hazır ayardaki "ters", "ttl4" ve "ttl3" hiçbir siteyi açmadı.
// Topluluk önerisidir, hat başına değişebilir; bu yüzden tek ayar değil sıra tutulur.
pub const ISPS: &[Isp] = &[
    Isp { id: "turktelekom", name: "Türk Telekom", first: &["dengeli", "ters", "ttl4", "ttl3"] },
    Isp { id: "superonline", name: "Turkcell Superonline", first: &["ters", "md5", "md5ttl3", "ters3", "ototl"] },
    Isp { id: "vodafone", name: "Vodafone Ev İnterneti", first: &["bol5", "ototl", "bol", "ters"] },
    Isp { id: "turknet", name: "TurkNet", first: &["ters", "dengeli", "ototl"] },
    Isp { id: "kablonet", name: "Türksat Kablonet", first: &["ters", "ttl4", "dengeli"] },
    Isp { id: "millenicom", name: "Millenicom", first: &["ters", "ttl4", "ttl3", "dengeli"] },
    Isp { id: "ttmobil", name: "Türk Telekom Mobil", first: &["ttl5", "ters"] },
    Isp { id: "turkcellmobil", name: "Turkcell Mobil", first: &["ters", "ototl"] },
    Isp { id: "vodafonemobil", name: "Vodafone Mobil", first: &["ters", "bol"] },
    Isp { id: "diger", name: "Diğer / bilmiyorum", first: &["dengeli", "ters"] },
];

pub fn isp(id: &str) -> Option<&'static Isp> {
    ISPS.iter().find(|i| i.id == id)
}

impl Isp {
    pub fn default_method(&self) -> &'static str {
        self.first[0]
    }

    /// Paketlere dokunan bütün yöntemler, bu sağlayıcıda çalışma olasılığına göre.
    pub fn order(&self) -> Vec<&'static Method> {
        let mut v: Vec<&'static Method> = self.first.iter().filter_map(|id| find(id)).collect();
        for m in METHODS {
            if m.strategy.is_some() && !v.iter().any(|x| x.id == m.id) {
                v.push(m);
            }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strategies_survive_as_text() {
        for m in METHODS.iter().filter_map(|m| m.strategy) {
            assert_eq!(Strategy::decode(&m.encode()), Some(m));
        }
        for bad in ["", "ttl=0,repeat=1", "split2,ttl=13", "split2,repeat=0", "split2,repeat=9", "split2,x", "split2,ttl=-1", "reverse"] {
            assert_eq!(Strategy::decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_isp_tries_every_method_once() {
        for i in ISPS {
            assert!(i.first.iter().all(|id| find(id).is_some()), "{}", i.id);
            let mut ids: Vec<_> = i.order().iter().map(|m| m.id).collect();
            assert_eq!(ids.len(), METHODS.len() - 1);
            assert_eq!(ids[0], i.default_method());
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), METHODS.len() - 1);
        }
    }
}
