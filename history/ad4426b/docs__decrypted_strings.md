# bshield — статически расшифрованные строки

Шифр: **XOR 0x55**, разделитель — сырой байт 0x55 (→ null). Источник: `__const` 0x3dbfa0–0x40daf1.
Метод: py_eval сканирует регион, split по 0x55, XOR 0x55, фильтр printable. **211 строк**, дубликаты убраны.

## 1. Таблица детектов (2 копии: @0x3dbfa0 и @0x40ccfc)

### Tweak/injection-библиотеки (dyld image name-match)
`MobileSubstrate`, `RocketBootstrap`, `cynject`, `SubstrateLoader.dylib`, `SSLKillSwitch`, `TweakInject.dylib`, `CydiaSubstrate`, `PreferenceLoader`, `WeeLoader`, `libhooker`, `SubstrateInserter`, `SubstrateBootstrap`, `Substitute`, `FridaGadget`, `frida`, `libcyscript`, `dyld.bypass`

### Frida-пути
`/usr/lib/frida/frida-agent.dylib`, `/usr/sbin/frida-server`

### Jailbreak-пути (file-existence)
`/System/Applications/Utilities/Console.app`, `/System/Applications/Utilities/Terminal.app`, `/dev/fakevar`, `/.file`, `/.jbroot`, `/usr/lib/systemhook`, `/usr/lib/roothideinit.dylib`, `/usr/lib/roothidepatch.dylib`, `/Library/Caches`

### dlsym-резолвимые API (handle -3)
`_dyld_image_count`, `_dyld_get_image_name`, `openat`, `abort`, `exit`, `_exit`, `read`, `fread`, `fopen`, `pthread_create`

## 2. JSON-схема crash/telemetry-репорта (@0x40aa52–0x40ad28)

Поля POST-репорта (phone-home):
`application/json`, `txt`, `json_data`, `type`, `string`, `value`, `overflow`, `basic`, `exception`, `registers`, `state`, `index`, `current_thread`, `stack`, `notable_addresses`, `crash_info_message`, `reason`, `mach`, `exception_name`, `code`, `code_name`, `cpp_exception`, `nsexception`, `name`, `referenced_object`, `signal`, `build_code`, `version_name`, `created_at`, `zlxkmq`, `zlxkmv`, `report`, `crashed_thread`, `error`, `standard`, `user_atcrash`, `device_info`, `address`, `crashed`, `subcode`, `Hooking`, `message`, `minimal`, `threads`, `build-info-url`, `qxuzwl`, `?code=`

## 3. HTTP-транспорт
- `POST` @0x40b925 — метод phone-home-запроса
- `build-info-url` + `?code=` + decoded(`qxuzwl`) — support-URL, открывается через `UIApplication openURL:` в `sub_29D728`

## 4. Обфусцированные ключи полей/стадий
`zlxkmq`, `zlxkmv`, `qxuzwl`, `bzx`, `bzv` (стадии response-funnel в `sub_2B8F08`), `mango` (plaintext-тег в `sub_B43B4`)

## 5. Что НЕ расшифровывается статически
- **Ключи конфига** (endpoint URL, app-id, modes, timeout, callbacks): ChaCha20-подобный ARX-шифр, ключ строится рантайм из реестра `unk_452260`.
- **8469-байтный blob реестра** @0x3E0160: pure high-entropy (0 ASCII-ранов, нет смещённой таблицы) → полностью зашифрован. Декодер CFF-обфусцирован (`sub_93BFC`→`sub_94BE8`→`sub_95044`).
- **Сигма-константы** `"expand 32-byte k"` (0x61707865 и др.) отсутствуют → нестандартный/обфусцированный ChaCha-вариант.
- Ключ шифра рантайм-производный от зашифрованного реестра → **циркулярная зависимость**, без эмуляции CFF-init или динамического дампа не ломается.
