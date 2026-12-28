# sbypass — Selective DPI Bypass

<p align="center">
  <img src="assets/logo.png" width="112" height="112" alt="sbypass Logo">
  <br>
  <b>Windows 11 x64 için profil tabanlı, süreç bazlı DPI baypas çözümü: Discord, Roblox, tarayıcılar ve kendi eklediğiniz uygulamalar.</b>
  <br>
  <sub>Geliştirici: <a href="https://github.com/SametDrs">SametDrs</a></sub>
</p>

<p align="center">
  <img src="assets/ekrangoruntusu.png" width="360" alt="sbypass ana ekranı: koruma aktif, dört hedefin durumu">
</p>

> sbypass, SDPI projesinden türetilmiştir. İki uygulamayı aynı anda çalıştırmayın; sbypass, SDPI açıkken uyarı verir.

---

## 🎯 Neden sbypass?

SDPI yalnızca Discord için çalışıyordu. Aynı engel Roblox'u (site, istemci indirme, Studio) ve birçok başka siteyi de etkiliyor:

* **DNS + SNI engeli:** ISS, engelli alan adları için A ve AAAA sorgularına engel sayfası adresi (`195.175.254.2`, `2a01:358:4014:a00::3`) döndürür, ardından TLS SNI'ye göre bağlantıyı keser. Yalnızca DNS değiştirmek yetmez.
* **Sistem geneli araçların yan etkileri:** Tüm trafiği yönlendiren araçlar antivirüs yazılımlarıyla çakışabilir, oyun ve bankacılık trafiğini bozabilir.

**sbypass**, tüm internet bağlantısına dokunmak yerine yalnızca seçtiğiniz profillere ait süreçlerin (`PID` bazlı) paketlerini işler.

---

## 🧩 Profiller

Arayüzdeki **Hedefler** bölümünden açılıp kapatılır. En az bir profil açık olmalıdır.

| Profil | Kapsam |
|---|---|
| **Discord** | `%LOCALAPPDATA%\Discord*` altındaki, `"Discord Inc."` imzalı Discord süreçleri |
| **Roblox** | Roblox Player ve Roblox Studio (imzacı doğrulamalı); roblox.com ve rbxcdn alan adları için DNS düzeltme |
| **Tarayıcılar** | Chrome, Edge, Firefox, Brave, Opera (imzacı doğrulamalı); tarayıcının tüm trafiği için baypas |
| **Kendi uygulamaların** | Seçip onayladığınız en çok 16 `.exe` (ör. Rojo, Discord botu); uygulamanın tüm trafiği için baypas |

---

## 🚀 Öne Çıkan Özellikler

- **Kendi Uygulamanı Ekleme:** İmzalı uygulama yolu ve imzacısıyla, imzasız uygulama yolu ve SHA-256 özetiyle tanınır. İmzacı ya da imzasız dosya değişirse yeniden onayınız istenir.
- **Süreç Bazlı İzolasyon:** Hedef süreçler exe adı ve Authenticode imzacısıyla doğrulanır. Profil dışı uygulamaların TCP ve QUIC paketleri değiştirilmez; bu, Windows bağlantı tablosundan ayrıca ölçülür (`packets_non_discord_modified`). DNS düzeltme süreç değil alan adı bazlıdır.
- **Zehirli DNS Koruması:** ISS'nin döndürdüğü engel sayfası adresleri yakalanır ve DNS-over-HTTPS (Cloudflare/Google) ile doğru adreslerle değiştirilir. Tarayıcıda "Güvenli DNS" ayarına gerek kalmaz.
- **Alan Adı Bazlı DNS Düzeltme:** Yalnızca açık profillerin alan adları için giden sorgular DNS-over-HTTPS ile yanıtlanır. Diğer adların DNS yanıtına yalnızca içinde bilinen bir engel sayfası adresi varsa dokunulur: o adın doğru adresi Cloudflare ya da Google'a sorulur. Bu adlar günlüğe yazılmaz.
- **Engel Adresi Öğrenme (isteğe bağlı, varsayılan kapalı):** Ayarlardan açarsanız sbypass, ISS'nizin engel sayfası adresini öğrenir. Bunun için arada bir hem DNS sunucunuza hem Cloudflare/Google'a sabit birkaç ad sorar (discord.com, www.roblox.com, www.wattpad.com, pastebin.com ve karşılaştırma adları); ziyaret ettiğiniz siteleri kullanmaz ve kaydetmez. Öğrenilen adres bütün sitelerin yanıtlarında aranır. Aile, okul ya da şirket filtresi de ISS engeli gibi göründüğünden, böyle bir filtre kullanıyorsanız açmayın; DNS sunucusu elle ayarlanmışsa öğrenme kendiliğinden devre dışı kalır.
- **Gizlilik:** Tarayıcılarda ziyaret edilen sitelerin adları (SNI) günlüğe yazılmaz. Kendi uygulamalarınızda yalnızca Discord ve Roblox adresleri yazılır.
- **Ses, Görüntü ve Oyun Trafiği:** UDP 443 dışındaki UDP trafiği (RTP/DTLS, Roblox oyun trafiği) değiştirilmeden geçer. Hedeflerin QUIC (UDP 443) trafiği düşürülür; uygulama TCP'ye geçer.
- **Bağlantı Testi:** Discord ve Roblox için DNS, TCP ve gerçek TLS+SNI denemesi yapar; çalışan bir strateji bulursa önerir.
- **Otomatik Strateji Geçişi:** Kararı bu teste dayandırır; internet yokken strateji değiştirmez.
- **Kendini Toparlama:** Motor beklenmedik kapanırsa bildirim gösterir ve yeniden başlatmayı dener.
- **İmzalı Güncelleme:** Yeni sürümü bildirir, yalnızca **Güncelle** dediğinizde indirip kurar. İmzası geçersiz paketi kurmaz.
- **Canlı Ping Göstergesi** ve **Tek Tıkla Bağlantı Onarımı** SDPI'den devralınmıştır.
- **Hedef Durumu:** Her hedefin çalışıp çalışmadığı ve korunup korunmadığı ana ekranda ayrı görünür.
- **Hata Raporu:** Ayarlardan masaüstüne tek bir ZIP kaydeder; kullanıcı adı, yol, SID, IP ve site adları ayıklanır. sbypass raporu hiçbir yere göndermez; paylaşmadan önce yine de içine bakın.
- **Sistem Tepsisi:** Windows açılışında sessizce başlayabilir, pencere kapatıldığında tepside çalışmaya devam eder. Hedefler tepsi menüsünden de açılıp kapatılır; bu sırada motor yeniden başlar.

---

## 🛠️ Hızlı Başlangıç

1. [Son sürümden](https://github.com/SametDrs/sbypass/releases/latest) `sbypass_0.3.1_x64-setup.exe` dosyasını indirip çalıştırın ve yönetici iznini (UAC) onaylayın.
2. **Hedefler** bölümünden istediğiniz profilleri seçin.
3. Başka bir uygulama eklemek isterseniz **Ayarlar → Kendi uygulamaların → Uygulama ekle** yolunu izleyin ve **Kaydet**'e basın.
4. Ana ekranda ortadaki güç düğmesine basın. Halka yeşile döndüğünde koruma çalışıyordur; **Bağlantıyı test et** ile deneyebilirsiniz.

v0.1.0'da güncelleme özelliği yoktur; o sürümden yeni sürüme kurulum dosyasıyla geçin. Sonraki sürümler uygulama içinden güncellenir.

Ayarlar ve günlükler `%ProgramData%\sbypass` altında tutulur. Kaldırmak için Windows "Uygulamalar" listesinden **sbypass**'ı kaldırın.

### Kaynaktan derleme

```powershell
# 1) Paket motoru (C++ / WinDivert) -> engine/sbypass-engine.exe
cmake -S core -B core/build -G "Visual Studio 17 2022" -A x64
cmake --build core/build --config Release

# 2) Masaüstü uygulaması (Tauri 2) ve kurulum dosyası
cd desktop
npm install
npm run tauri build   # -> src-tauri/target/release/bundle/nsis/sbypass_0.3.1_x64-setup.exe
```

---

## ⚙️ Gereksinimler

- **İşletim Sistemi:** Windows 10 / 11 (64-bit), WebView2 (Windows 11'de hazır gelir)
- **Derleme için:** Visual Studio 2022 Build Tools (C++), Rust (stable), Node.js 20+
- **Ağ Sürücüsü:** WinDivert 2.2.2 (resmî imzalı ikili dosyalar `engine/` ve `drivers/` dizininde hazırdır)

---

## 🔒 Güvenlik ve Mimari İlkeleri

1. **Kill-Switch Yoktur:** Motor durdurulduğunda genel internet bağlantısı asla kesilmez.
2. **Güvenli Soket Yönetimi:** Motor kapandığında yalnızca hedef süreçlerin oturumları etkilenir; diğer uygulamalar kesintisiz çalışır.
3. **Korumalı IPC İletişimi:** C++ paket motoru ile Tauri arayüzü arasındaki iletişim, kullanıcının SID'ine kilitlenmiş yerel Named Pipe DACL ile korunur.
4. **SDPI'den Yalıtım:** Ayrı mutex, pipe, görev ve veri klasörü kullanır; SDPI kurulumuna dokunmaz.

---

## 💡 Teşekkür & Referanslar

* **[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)** (by ValdikSS) — Pasif DPI engelleme analizi ve TCP/TLS paket bölümleme teknikleri.
* **[Zapret](https://github.com/bol-van/zapret)** (by bol-van) — Gelişmiş multi-platform DPI atlatma teknikleri ve stratejileri.

---

## 📄 Lisans

Bu proje [Apache License 2.0](LICENSE) kapsamında lisanslanmıştır.  
Kullanılan harici bileşen: [WinDivert](https://reqrypt.org/windivert.html) (LGPL-3.0 / GPL-2.0).
