# Detection surface — evidence levels

The prior eight-category table mixed confirmed operations, string indicators
and broad runtime claims. The categories remain useful for navigation, but
presence of an import or pathname is not proof of a complete detection/response
path. The original table is preserved in the [initial commit](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb).

| Surface | Evidence in this sample | What remains unproven |
|---|---|---|
| Injection / hooking | Native dlsym symbol-instruction tests in `0x37B6E0`; dyld-related imports and decoded names; inner fields 156–159, 268–326 | Exhaustive detector-to-response mapping |
| Frida indicators | Inner fields 144/284 (`27042`), 303–308 (paths), plus XOR strings | Whether each path/port is tested in every host configuration |
| Jailbreak indicators | Inner fields 212–258, including Cydia/Sileo/Zebra/palera1n paths and URL schemes | Exact enabled rules and runtime outcomes |
| Dynamic image injection | Inner fields 260/261 (`DYLD_INSERT_LIBRARIES`) and 386–390 (dyld APIs) | Runtime policy and callback coverage |
| Debugging | Decoded `Debugging`; thread/debug-related APIs; native environment checks | Import presence alone does not classify all thread code as anti-debug |
| TLS | `0x11CE64` → system trust at `0x11CA14`, then certificate-derived check at `0x11CB98` | Complete pin set and configured validation implementation |
| File/resource integrity | Decoded RuleTable/FileId/ResourceId names and path data | Complete verification algorithm and rule serialization |
| Registry readiness | `0x3A0924` and inline ChaCha4 decoders | This is not itself an anti-tamper assertion or master detection gate |

The eight listed `loadShield:` sites (`0x55B8`, `0x61BC`, `0x7090`, `0x7C98`,
`0x88A4`, `0x9464`, `0xA114`, `0xACC8`) are **actual calls to the ready getter**.
They do not establish eight detection functions. The first two precede decoding
fields 0/1 (`i`, `n`) and Objective-C `valueForKey:` access. The binary contains
394 ready-getter BLs and 788 registry-lookup BLs overall; neither number is a
count of distinct security detections.

Darwin `dlsym` handle `-3` is `RTLD_SELF`, not `RTLD_DEFAULT` (`-2`). Absence of a
direct call to a dynamically resolved API does not imply absence of the API's
behavior, and presence of a static import does not prove a particular behavior.

New complete string evidence is in [registry-fields.md](registry-fields.md),
with raw hex and offsets in [fields.json](../analysis/recovery/fields.json).
The recovered Google Storage URL in field 10 is a stored string; this audit did
not contact it or verify it as the destination of any running application's data.
