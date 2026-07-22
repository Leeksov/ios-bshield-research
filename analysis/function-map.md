# Function Map

Address → function reference for the protection-relevant code in bshield.
All addresses are Mach-O VAs (image base `0x0`).

## Entry & bootstrap

| Address | Symbol | Role |
|---------|--------|------|
| `0x3d0d6c` | `InitFunc_0` | `__mod_init_func` — C++ static-ctor registration only (NOT bootstrap) |
| `0x52a8` | `+[ShieldLoader initShield]` | real entry: singletons + module dispatch |
| `0x54bc` | `+[ShieldLoader loadShield:]` | orchestrator (26 KB, 528 BB), 8 detection sites |

## Singletons & registry

| Address | Symbol | Role |
|---------|--------|------|
| `0xB32A4` | `sub_B32A4` | module registry singleton @ `unk_452280` |
| `0xB43B4` | `sub_B43B4` | config processor ("mango"), arms response (event 456) |
| `0x18188` | `sub_18188` | virtual module dispatcher (`vtable+0x10`) |
| `0x93F8C` | `sub_93F8C` | config registry singleton accessor @ `unk_452260` |
| `0x93BFC` | `sub_93BFC` | registry ctor: memcpy blob, parse |
| `0x3A04BC` | `sub_3A04BC` | real registry parser (calls VM, writes index) |
| `0x3A0924` | `sub_3A0924` | dispatch flag getter `*(cfg+128)&1` (master switch) |

## VM interpreters

| Address | Symbol | Size | Role |
|---------|--------|------|------|
| `0x37B6E0` | `sub_37B6E0` | 52 KB | blob-decryptor VM (active path, `flag=0`) |
| `0x388214` | `sub_388214` | 98 KB | alt blob VM (`flag=1`); also dyld-image scanner |
| `0x529FC` | `sub_529FC` | 88 KB | dyld-image scanner (twin) |
| `0x3A95B4` | `sub_3A95B4` | — | big-integer KDF (inside `sub_37B6E0`) |
| `0x3A9508` | `sub_3A9508` | — | byte-by-byte 8-byte LE load (limb reader) |

## Response chain

| Address | Symbol | Role |
|---------|--------|------|
| `0x2B8F08` | `sub_2B8F08` | response funnel entry (label, event_code) |
| `0x28F444` | `sub_28F444` | response armer (CFF, 11 states) — sets `dword_4572BC=1` |
| `0x28F7BC` | `sub_28F7BC` | event logger → `qword_4572C0` |
| `0x28F870` | `sub_28F870` | dispatch to handler table |
| `0x2A15A4` | `sub_2A15A4` | crash handler / exception ports (CFF, 43 states) |
| `0x2A233C` | `sub_2A233C` | thread killer (CFF, 29 states) — `task_threads` + `thread_terminate` |
| `0x2A4460` | `sub_2A4460` | sigaction installer |
| `0x2A3868` | `sub_2A3868` | `raise` signal |
| `0x29F510` | `sub_29F510` | `std::terminate` RAII install |

## String infrastructure

| Address | Symbol | Role |
|---------|--------|------|
| `0xC874` / `0xCA70` / `0xCC6C` | decryptors | raw XOR-0x55 loops (CFF-flattened) |
| `0xBE88` / `0xC084` / `0xC280` | decryptors | identical XOR-0x55 loops (OLLVM dupes) |
| `0x3A9B4C` … | lazy decryptors | 40 per-string decryptors (memcpy + decrypt in place) |
| `0xBB24` | `sub_BB24` | std::string `.data()` accessor (→ `sub_12DFC` → `sub_12E38`) |
| `0xECFC` | `sub_ECFC` | `std::map` membership lookup (`!sub_1036C`) |
| `0xED30` | `sub_ED30` | struct deref (`*(qword*)a`) — get std::string ptr |

## Cert pinning

| Address | Symbol | Role |
|---------|--------|------|
| `0x119ca4` | `-[Function14 connection:willSendRequestForAuthenticationChallenge:]` | NSURLConnection delegate |
| `0x11ab54` | `-[Function8 Function11:challenge:completionHandler:]` | URLSession delegate |
| `0x11CE64` | `sub_11CE64` | core validator |
| `0x11CA14` | `sub_11CA14` | host/pin match |
| `0x11CB98` | `sub_11CB98` | chain validate |

## Reporting

| Address | Symbol | Role |
|---------|--------|------|
| `0x2B9400` | `sub_2B9400` | HTTP POST transport (NSURLConnection sync) |
| `0x111394` | `sub_111394` | HTTP request builder |
| `0x29D728` | `sub_29D728` | support-URL `openURL:` (`build-info-url?code=…`) |
| `0xEE018` | `sub_EE018` | report field accumulator |

## Anti-tamper

| Address | Symbol | Role |
|---------|--------|------|
| `0x94104` | `sub_94104` | registry field lookup + integrity assert (788 xrefs); throws `std::runtime_error` @ `0x40DB2B` on mismatch |
| `0x2B035C` | `sub_2B035C` | `EXC_ARM_DA_DEBUG` exception handling |

## Key globals

| Address | Symbol | Role |
|---------|--------|------|
| `0x452260` | `unk_452260` | config registry object (layout: see crypto-analysis.md) |
| `0x452280` | `unk_452280` | module registry object |
| `0x451a20` | handler table | response dispatcher `{id, func_ptr}[]` |
| `0x4572BC` | `dword_4572BC` | response "armed" latch (0→1 on first detection) |
| `0x4572C0` | `qword_4572C0` | detection event log list |
| `0x457660` | `off_457660` | custom `std::terminate` handler |
| `0x3E0160` | blob | 8469-byte encrypted config blob |
| `0x3dbfa0` | string table | XOR-0x55 detection strings (dup @ `0x40ccfc`) |
| `0x40aa52` | crash JSON schema | XOR-0x55 report field names |
