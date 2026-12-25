# Sinkid DPI

Türkiye'deki DPI ve DNS engellerini, site listesi hazırlamadan aşmak için yazılmış, kaynağı incelenebilir bir Windows uygulaması. GoodbyeDPI gibi arka planda servis olarak çalışır, ayarları küçük bir kumanda penceresinden değiştirilir.

![Sinkid DPI ekranları](kaynak/assets/ekran.png)

> **Durum: beta (0.10.0).** Sağlayıcı ayarları topluluk önerilerinden derlendi, her hatta denenmedi.

## İndir

**[Sinkid DPI'ı indir](https://github.com/S1nkidx/sinkid-dpi/releases/latest/download/Sinkid.DPI.exe)** (64 bit Windows 11; Windows 10 sürüm 2004 ve sonrasında da çalışması beklenir ama denenmedi). Tek resmî indirme yeri bu GitHub sayfasıdır.

Programın ücretli kod imzalama sertifikası olmadığı için Windows SmartScreen uyarı gösterebilir. İndirdiğin dosyayı [Güvenlik](#güvenlik) bölümündeki gibi doğrulayabilirsin.

## Kullanım

1. `Sinkid DPI.exe` dosyasını aç.
2. İnternet sağlayıcını seç ve **Test et**'e bas. Windows yönetici onayı ister. Program, sağlayıcına uygun yöntemleri engelli sitelerde sırayla dener.
3. Sonuç iyiyse **Kur**'a bas. Servis kurulur ve bilgisayarla birlikte başlar.

Sonrasında saatin yanındaki levye simgesini kullan: **sol tık** kumandayı, **sağ tık** önemli ayarların olduğu mini pencereyi açar. Değişiklikler doğrudan servise gider, yeniden kurulum gerekmez.

- **Tüm siteler:** Koruma her siteye uygulanır. Bozulan bir site olursa listeye ekleyip kapat.
- **Seçili siteler:** Koruma yalnızca listede açık olanlara uygulanır.
- **Kendi kendini onar:** Daha önce açılan siteler kapanırsa servis yeni yöntem arar.
- **Her ağı ayrı hatırla:** Ev, iş ve telefon interneti için çalışan yöntemi ayrı tutar. Ağlar, ağ geçidinin donanım adresiyle tanınır ve yalnızca bilgisayarında saklanır.
- **Site neden açılmıyor?** Siteler sekmesindeki teşhis, engelin DNS'te mi, DPI'da mı, IP adresinde mi olduğunu ya da sitenin kendisinin mi kapalı olduğunu bulur.
- **Siteye özel yöntem:** Tek yöntem bütün siteleri açamıyorsa arama, açılmayanlara ayrı yöntem bulur. Elle de seçebilirsin.
- **Kendi yöntemin:** Yöntem sekmesinde bölme ve sahte paket tekniklerini birleştirip kaydet. Program klasöründeki `yontemlerim.txt` dosyasında durur; güncellemede ve kaldırmada silinmez.
- **Muaf uygulamalar:** Seçtiğin programların bağlantılarına dokunulmaz.
- **Hız testi:** Cloudflare sunucusuyla indirme, yükleme ve gecikme ölçer. Yalnızca sen başlatınca çalışır.
- **Kendi DNS sunucun:** HTTPS üzerinden DNS (DoH, HTTP/1.1) adresini yaz. Önce denenir, sonra yönetici onayıyla kaydedilir.
- **Tek tuşla güncelleme:** Yeni sürüm GitHub'dan indirilir ve yalnızca geliştiricinin imzası doğruysa kurulur.
- **En hızlı DNS'i bul:** Sağlayıcıları senin hattında ölçer. İstersen zararlı siteleri engelleyen Cloudflare seçeneğini kullanabilirsin; iki sunucusuna da ulaşılamazsa normal DNS'e geçilir.
- **Bağlantı ekranı:** Modeme ve internete ping, paket kaybı ve DNS süresi. Yalnızca ekran açıkken 1.1.1.1 adresine ping atılır.
- **Süreli durdur:** Durum sekmesinden 15 dakikadan 24 saate kadar istediğin süreyle duraklatırsın, süre bitince koruma kendiliğinden açılır. Mini pencerede 15 dakika ve 1 saat düğmeleri de var.
- **Windows'un DNS'ini normale döndür:** DNS ayarı SplitWire gibi bir programa (127.0.0.1) bağlıysa Ağ sekmesinde görünür. Adresler yeni ayarla çözülemezse eskisi geri konur.
- **Discord sesli sohbeti:** Ses bağlantısının açılış paketinden önce sahte paket gönderir.
- **Dışa / içe aktar ve sorun raporu:** Ayarlarını dosya olarak paylaş ya da sorun bildirirken raporu yapıştır. Rapora IP adresin, eklediğin siteler ve muaf uygulamaların adları girmez. Dışa aktarılan dosyaya ağ kayıtların ve kendi DNS adresin yazılmaz.
- **Yardım ve geri bildirim:** Ayarlar'da sık sorulan soruların yanıtları ve geliştiriciye mesaj gönderme ekranı bulunur.

## Diller

Türkçe, İngilizce, Rusça, Almanca, İspanyolca ve Fransızca. İlk açılışta Windows'un dili kullanılır; pencerenin üstündeki dil düğmesinden ya da Ayarlar'dan değiştirilir.

Metinler `kaynak/core/lang` klasöründedir. Çeviri hatası görürsen programdaki geri bildirim ekranından yazabilirsin.

## Nasıl çalışır?

WinDivert ile yalnızca bağlantı açılış paketleri yakalanır ve sağlayıcının okuyamayacağı biçimde bölünür. DNS sorguları HTTPS üzerinden çözülür. Trafik başka bir sunucudan geçmez, yani bu bir VPN değildir: IP adresin değişmez ve gizlenmez.

## Sınırlar

- Doğrudan IP adresi engellenmiş siteler açılmaz, onlar için VPN gerekir.
- ECH kullanan bağlantılarda gerçek site adı görünmez, bu yüzden muaf listesi onlara uygulanamaz.
- Muaf uygulamaların DNS sorguları da şifreli DNS'ten geçer, çünkü bunları programlar adına Windows yapar.
- GoodbyeDPI, zapret ve benzerleriyle aynı anda çalışmaz.
- Dosya imzasızdır. Smart App Control açıksa Windows programı engeller, SmartScreen de uyarı gösterebilir.

## Gizlilik

Program kendiliğinden hiçbir yere kullanım verisi göndermez. **Geri bildirim** ekranında Gönder'e basarsan yazdığın mesaj, istersen bıraktığın e-posta ve sorun raporu, Cloudflare üzerinden geliştiricinin Discord sunucusuna iletilir. Mesaja IP adresin eklenmez. DNS sorguların seçtiğin sağlayıcıya (Cloudflare, Google ya da AdGuard) gider; ona ulaşılamazsa diğerleri, hiçbirine ulaşılamazsa Windows'un kendi DNS'i kullanılır. Test ve onarım sırasında listendeki sitelere bağlanılır. Ziyaret ettiğin siteler kaydedilmez. Hız testini başlatırsan speed.cloudflare.com adresine bağlanılır. Ayarların bilgisayarında, yalnızca yöneticilerin okuyabildiği bir klasörde durur. Yeni sürüm denetimi açıksa günde bir kez github.com adresine bağlanılır; Ayarlar'dan kapatılabilir.

## Güvenlik

Sinkid DPI'ın **yapmadıkları**, koddan denetlenebilir:

- Şifreli trafiği açmaz ve sertifika kurmaz. Sitelerdeki şifrelerini, çerezlerini ve mesajlarını göremez.
- Tarayıcı dosyalarına, çerez ve şifre kayıtlarına dokunmaz.
- Uzaktan komut almaz. Kendiliğinden dosya indirip çalıştırmaz; güncellemeyi yalnızca sen istersen ve imzası doğruysa kurar.
- QUIC ayarı "Listemdekiler" iken ya da muaf bir şey varken yalnızca bağlantının ilk paketinden site adını okur. Bu paket herkesin okuyabileceği biçimdedir, içerik okunmaz.
- Servisin kumandayla konuştuğu kanal ağdan erişilemez.

**Sahte sürümlere dikkat et.** Bu programı yalnızca bu GitHub sayfasından indir. Başka yerden gelen bir "Sinkid DPI" dosyası değiştirilmiş olabilir. İndirdiğin dosyanın özetini sürüm notundaki SHA-256 değeriyle karşılaştır:

```powershell
Get-FileHash ".\Sinkid DPI.exe"
```

Bir güvenlik açığı bulursan herkese açık yazmak yerine programdaki geri bildirim ekranından bildir.

## Derleme

[Rust](https://rustup.rs) 1.95 ya da üstü gerekir:

```powershell
powershell -ExecutionPolicy Bypass -File .\kaynak\build.ps1 -Test
```

Program bu klasörde `Sinkid DPI.exe` olarak oluşur. Yeni sürüm denetimi için depo adını ver: `.\kaynak\build.ps1 -Repo sahip/depo`. Verilmezse bu özellik görünmez. Yayınlanacak dosyayı imzalamak için `-Sign` ekle; anahtar için [kaynak/tools/imza.ps1](kaynak/tools/imza.ps1) dosyasındaki açıklamaya bak. GitHub sürüm etiketleri `v0.3.0` biçiminde olmalıdır. Geri bildirim ekranının çalışması için [kaynak/tools/geri-bildirim](kaynak/tools/geri-bildirim/README.md) klasöründeki adımlar gerekir.

| Klasör | İçerik |
|---|---|
| `kaynak/core` | Paket motoru, şifreli DNS, servis denetimi, kurulum |
| `kaynak/app` | Kumanda penceresi (Slint), tepsi simgesi, servis girişi |
| `kaynak/tools/geri-bildirim` | Geri bildirimleri Discord'a ileten Cloudflare Worker |
| `kaynak/tools/dlltool` | Rust'ın gnu araç zinciri için küçük yardımcı |

## Lisans

**Tüm hakları saklıdır.** Kaynak kod okunup denetlenebilsin diye açıktır. İzinsiz kopyalanamaz, çatallanıp başka sürüm yapılamaz, değiştirilmiş ya da değiştirilmemiş hali GitHub'da veya başka bir sitede, kimin adıyla olursa olsun yayımlanamaz ve satılamaz. Resmî programı kullanmak ücretsizdir. Koşulların tamamı [LICENSE](LICENSE) dosyasında.

*The source is available for reading and auditing only. All rights reserved, see [LICENSE](LICENSE).*

### Çizimler

- **Fok:** [thebeekeep, Pixilart](https://www.pixilart.com/art/seal-5650c509a768)
- **Geyik:** Noelle, [Deltarune](https://deltarune.com) (Toby Fox). Sinkid DPI, Deltarune ya da Toby Fox ile bağlantılı değildir.
- **Levye:** Sinkid DPI için çizildi.

Fok ve geyiğin hakları sahiplerine aittir ve bu projenin lisansına dahil değildir.

### Kullanılan projeler

- [WinDivert 2.2](https://github.com/basil00/WinDivert), LGPL v3.
- Sağlayıcı sıralaması [SplitWire-Turkey](https://github.com/cagritaskn/SplitWire-Turkey) ve [GoodbyeDPI-Turkey](https://github.com/cagritaskn/GoodbyeDPI-Turkey) hazır ayarlarına dayanır.
- Bütün kütüphaneler [THIRD_PARTY.md](kaynak/THIRD_PARTY.md) dosyasındadır.

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)
