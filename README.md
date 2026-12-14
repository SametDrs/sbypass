# sbypass

sbypass, Windows üzerinde DPI engellerini yerel olarak aşmaya yarar. Discord profili kullanılabilir. Roblox ve Tarayıcılar profilleri planlanmaktadır.

sbypass, SDPI projesinden türetilmiştir. İki uygulamayı aynı anda çalıştırmayın.

## Derleme

Proje kök dizininde aşağıdaki komutları sırayla çalıştırın.

```powershell
cmake -S core -B core/build -G "Visual Studio 17 2022" -A x64
cmake --build core/build --config Release
cd desktop
npm run tauri build
```
