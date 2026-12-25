# Geri bildirim aracısı

Programdaki "Geri bildirim gönder" ekranı mesajı bu küçük Cloudflare Worker'a yollar, o da Discord kanalına iletir.

Webhook adresini doğrudan programa koymuyoruz: exe dosyasından okunabilir, okuyan herkes kanala mesaj yağdırabilir ya da webhook'u silebilir.

## Kurulum

1. Discord'da kanal ayarları > Entegrasyonlar > Webhook'lar bölümünden yeni bir webhook oluştur ve adresini kopyala.
2. [Cloudflare](https://dash.cloudflare.com) panelinde bir Worker oluştur, kodun yerine `worker.js` içeriğini yapıştır ve yayınla.
3. Worker'ın ayarlarında `WEBHOOK` adlı bir **Secret** ekle, değeri webhook adresi olsun.
4. Programı Worker'ın adresiyle derle:

```powershell
.\build.ps1 -Feedback https://ornek.hesap.workers.dev
```

Webhook adresini kimseyle paylaşma ve depoya yazma. Sızarsa Discord'dan silip yenisini oluşturman ve `WEBHOOK` değerini değiştirmen yeterli, programı yeniden derlemek gerekmez.
