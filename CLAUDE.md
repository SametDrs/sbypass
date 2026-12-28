# sbypass

Windows için süreç bazlı DPI baypas uygulaması. `core/` C++ WinDivert motorudur, `desktop/` onu yöneten ve hep yönetici yetkisiyle çalışan Tauri 2 arayüzüdür. `docs/superpowers/specs/2026-12-15-sbypass-design.md` yalnızca v0.1.0'ın tasarımını anlatır.

## Komutlar

Sıra önemlidir: Rust derlemesi, denetimi ve testleri `engine/` içindeki motor dosyalarını ve `desktop/dist` klasörünü ister.

1. Motor (kökten): `cmake -S core -B core/build -A x64`, sonra `cmake --build core/build --config Release`. Çıktıyı `engine/` klasörüne de kopyalar.
2. Motor testleri (kökten): `ctest --test-dir core/build -C Release --output-on-failure --no-tests=error`
3. Arayüz (`desktop/`): `npm ci`, `npm run build`
4. Rust denetimi (`desktop/src-tauri/`): `cargo check --tests --locked`
5. Rust testleri (`desktop/src-tauri/`): `cargo test --locked`. Uygulama manifesti yüzünden yönetici ister, yoksa `os error 740` verir. CI bunları her push'ta koşturur.

## Tuzaklar

- Kullanıcı işlemleri `Shared::ops` kilidini doğrudan değil `claim()` ile alır; yoksa süren bağlantı testi yol vermez.
- `runtime` kilidi motor IPC'si, ağ isteği ya da uzun süren iş boyunca tutulmaz.
- Bağlantı testi ve strateji araması, denenen stratejiyi `register_probe` ile yalnızca kendi bağlantısına uygular. `update_config` canlı trafiği değiştirir; yalnızca doğrulanmış strateji için gönderilir.
- Güncelleme Tauri'nin `Update::install` işleviyle kurulmaz; o, dosyayı kullanıcının yazabildiği `%TEMP%` içine koyar. Kurulum dosyası yalnızca yöneticinin yazabildiği veri klasöründe durur.
- NSIS dosyalarında `taskkill` için `/T` kullanılmaz; güncellemeyi yapan kurulum programını da kapatabilir. Sistem araçları `$SYSDIR` ile tam yoldan çağrılır.
- Tarayıcı trafiğindeki site adları günlüğe yazılmaz.
- `get_status` çıktısına eklenen alan hata raporuna kendiliğinden girmez; `redact.rs` içindeki izin listesine de eklenir. Kişisel veri taşıyan alan eklenmez.
- Kendi uygulamalarda baypas, tarayıcılardaki gibi bütün sitelere uygulanır. Discord ve Roblox dışındaki site adları bunlarda da günlüğe yazılmaz.
- `--dns-learning` varsayılan kapalı kalır: aile, okul ya da şirket filtresi ISS engelinden ayırt edilemez ve aşılırdı.
- Mutex, pipe, zamanlanmış görev ve veri klasörü adları SDPI'ninkilerden ayrı kalır.

## Yayın

- Sürüm numarasının geçtiği dosyalar `scripts/release.ps1` içindeki `$versionFields` listesindedir. README'deki kurulum dosyası adı listede yoktur, elle değiştirilir.
- `scripts/release.ps1 -Version X.Y.Z` derler, imzalar ve `latest.json` üretir; yayınlamaz. Temiz çalışma ağacı, `TAURI_SIGNING_PRIVATE_KEY` ile `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` değişkenlerini ve yönetici oturumu ya da `-CiPassedFor <HEAD>` ister.
- İmza anahtarı repoya girmez.
- Kurulu uygulamalar `releases/latest` sürümünü güncelleme olarak görür; ön sürümleri görmez. Kurulum, motor ve güncelleme canlı denenmeden bir sürümü "Latest" yapma.
- "Latest" sürüme kurulum dosyası ile `latest.json` birlikte eklenir, etiketi `vX.Y.Z` olur; yoksa güncelleme bozulur.
