# Farever NetCheck

Лёгкая утилита с открытым исходным кодом для быстрой диагностики подключения, маршрута, пинга и настройки окружения под **Farever** (Shiro Games) в один клик.

> Без неподписанных `.exe`, сторонних драйверов и модификаций файлов игры — только открытые `.bat` + `.ps1` (читаются в Блокноте), диагностика сети/логов и безопасные 1-клик действия.

## Скачать и запустить в 1 клик

1. Скачайте архив последнего релиза: **[FareverNetCheck.zip](https://github.com/MKDimon/farever-netcheck/releases/latest/download/FareverNetCheck.zip)**
2. Распакуйте в любую папку.
3. Дважды кликните по **`FareverNetCheck.bat`**.
4. Откроется тёмное окно, проверка запустится автоматически и через ~5–10 секунд покажет понятный диагноз.

> **Почему `.bat` + `.ps1`, а не `.exe`?**
> Код полностью открыт, не требует Python/.NET, работает на любой Windows 10/11 «из коробки» и не вызывает подозрений антивирусов на неподписанные `.exe`. Если Windows при первом запуске скачанного `.bat` покажет SmartScreen — откройте файл Блокнотом (внутри всего 9 строк запуска `FareverNetCheck.ps1`) и нажмите «Подробнее → Выполнить».

## Что проверяет утилита

1. **Автопоиск Farever в Steam** (`libraryfolders.vdf` по всем дискам), чтение `options.ini` (`ServerRegion`, `DisplayPing`) и разбор `game.log` (последний `realmId`, адреса `master.farever.net` и игрового шарда `*.gameserver.farever.net`, ошибки `sys.ssl.Socket` и таймауты).
2. **DNS-проверка**: сравнивает системный DNS (включая обнаружение тормозов IPv6/dual-stack на 3–7 сек) с `1.1.1.1` и `8.8.8.8`.
3. **Реальное TCP + TLS 1.3 рукопожатие** до `master.farever.net:60442` и последнего шарда из `game.log` (именно так подключается сама игра — она работает по чистому TCP + TLS 1.3, без UDP).
4. **Пинг, джиттер, потери пакетов, Path MTU и первые 4 хопа маршрута** — помогает сразу увидеть, идёт трафик напрямую или через туннель, и нужен ли TCP MSS Clamping.
5. **Локальная среда и Zapret**: запущен ли Steam/Farever, нет ли блокирующих правил Windows Firewall, есть ли `farever.net` в списках установленного Flowseal Zapret и включены ли **Game Filter (TCP)** и **IPSet**.

## Кнопки в один клик

- **Быстрый тест (2 сек)** — мгновенная проверка живого `TCP + TLS 1.3` до `master.farever.net:60442` и шарда без долгого замера пинга/MTU. Удобно проверять стратегии, не перезапуская саму игру по 10 раз.
- **Настроить для Zapret** — сама находит установленную папку Flowseal (`zapret-discord-youtube`), безопасно дописывает `farever.net` в `lists\list-general-user.txt` (с бэкапом), проверяет `Game Filter` / `IPSet` и предлагает сразу открыть `service.bat` (а если Zapret не найден — открывает официальную страницу релизов Flowseal).
- **Полная проверка** — повторный прогон всех тестов.
- **Включить / Выключить DisplayPing** — безопасно переключает `DisplayPing` в `options.ini` (с бэкапом `options.ini.bak`).
- **Сбросить DNS** — выполняет `ipconfig /flushdns`.
- **Сброс Winsock (Админ)** — по подтверждению сбрасывает сетевой стек Windows (`flushdns` + `winsock reset` + `int ip reset`).
- **Копировать отчёт** — копирует краткую диагностику в буфер обмена для Steam/Discord.
- **HTML-отчёт** — сохраняет автономный отчёт с тёмной темой (`FareverNetCheck_Report.html`).

## Консольный режим

```powershell
# Полная проверка + HTML
powershell -NoProfile -ExecutionPolicy Bypass -File .\FareverNetCheck.ps1 -Cli -SaveHtml

# Быстрый тест TCP + TLS 1.3 (~1-2 сек)
powershell -NoProfile -ExecutionPolicy Bypass -File .\FareverNetCheck.ps1 -Quick
```

## Лицензия

[MIT](LICENSE)
