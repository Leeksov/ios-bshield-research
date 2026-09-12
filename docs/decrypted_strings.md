# bshield — статически расшифрованные строки

Шифр: **XOR 0x55**, разделитель — сырой байт 0x55 (→ null). Источник: `__const` 0x3dbfa0–0x40daf1.
Число «211 уникальных строк» из первоначального текста не воспроизведено:
это была подборка без полного адресного дампа и точного порога длины.
Новый строгий split-скан с длиной >=4 и ASCII 32..126 даёт 142 вхождения / 88
уникальных кандидатов: [JSON с адресами](../analysis/audit/xor-strings.json).
Это не оценка всех строк бинарника. Полная новая таблица второго слоя:
[391 поле реестра](registry-fields.md).

## 1. Таблица детектов (2 копии: @0x3dbfa0 и @0x40ccfc)

### Tweak/injection-библиотеки (dyld image name-match)
`MobileSubstrate`, `RocketBootstrap`, `cynject`, `SubstrateLoader.dylib`, `SSLKillSwitch`, `TweakInject.dylib`, `CydiaSubstrate`, `PreferenceLoader`, `WeeLoader`, `libhooker`, `SubstrateInserter`, `SubstrateBootstrap`, `Substitute`, `FridaGadget`, `frida`, `libcycript`, `dyld.bypass`

### Frida-пути
`/usr/lib/frida/frida-agent.dylib`, `/usr/sbin/frida-server`

### Jailbreak-пути (file-existence)
`/System/Applications/Utilities/Console.app`, `/System/Applications/Utilities/Terminal.app`, `/dev/fakevar`, `/.file`, `/.jbroot`, `/usr/lib/systemhook`, `/usr/lib/roothideinit.dylib`, `/usr/lib/roothidepatch.dylib`, `/Library/Caches`

### dlsym-резолвимые API (handle -3 = RTLD_SELF)
`_dyld_image_count`, `_dyld_get_image_name`, `openat`, `abort`, `exit`, `_exit`, `read`, `fread`, `fopen`, `pthread_create`

## 2. Строки crash/telemetry (@0x40aa52–0x40ad28)

Историческая тематическая подборка строк. Их наличие не доказывает полный формат
сетевого POST-payload; схема сообщения отдельно не восстановлена:
`application/json`, `txt`, `json_data`, `type`, `string`, `value`, `overflow`, `basic`, `exception`, `registers`, `state`, `index`, `current_thread`, `stack`, `notable_addresses`, `crash_info_message`, `reason`, `mach`, `exception_name`, `code`, `code_name`, `cpp_exception`, `nsexception`, `name`, `referenced_object`, `signal`, `build_code`, `version_name`, `created_at`, `zlxkmq`, `zlxkmv`, `report`, `crashed_thread`, `error`, `standard`, `user_atcrash`, `device_info`, `address`, `crashed`, `subcode`, `Hooking`, `message`, `minimal`, `threads`, `build-info-url`, `qxuzwl`, `?code=`

## 3. HTTP-транспорт
- `POST` @0x40b925 — метод phone-home-запроса
- `build-info-url` + `?code=` + decoded(`qxuzwl`) — support-URL, открывается через `UIApplication openURL:` в `sub_29D728`

## 4. Обфусцированные ключи полей/стадий
`zlxkmq`, `zlxkmv`, `qxuzwl`, `bzx`, `bzv` (стадии response-funnel в `sub_2B8F08`), `mango` (plaintext-тег в `sub_B43B4`)

## 5. Исправление выводов о дополнительных слоях

Внешний blob уже расшифрован с проверкой исходного Poly1305-тега. Извлечённое
состояние дешифрует все 391 поле ещё одним слоем custom-state ChaCha4. Результат
каждого поля совпал с оригинальным ARM64-кодом. Утверждение о неустранимой
«циркулярной зависимости» было ошибочным.

Внутри есть `bshield.Config.server_url`, `bshield.EncryptedConfig`,
`bshield.ShieldRequest`, URL из поля 10, пути детектов и числовые параметры.
Это имена/константы, а не доказательство восстановления произвольной внешней
конфигурации или сетевого payload. Дополнительные envelope-пути существуют;
соответствующие внешние ciphertext-образцы в репозиторий не предоставлены.

Полный разбор исправлений: [аудит репозитория](repository-audit.md).
