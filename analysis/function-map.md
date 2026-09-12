# Function Map — audited 2026-09-13

Address → function reference for the protection-relevant code in bshield.
See [the claim audit](../docs/repository-audit.md); original wording is in the [initial commit](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb/analysis/function-map.md).
All addresses are Mach-O VAs (image base `0x0`). Rows whose supporting routines
are not listed in the audit evidence remain historical navigation leads, not
newly proven semantics. In particular the exact lazy-decoder family count,
report accumulator, support-URL assembly and complete pin policy are provisional.

## Entry & bootstrap

| Address | Symbol | Role |
|---------|--------|------|
| `0x3d0d6c` | `InitFunc_0` | `__mod_init_func` — C++ static-ctor registration only (NOT bootstrap) |
| `0x52a8` | `+[ShieldLoader initShield]` | real entry: singletons + module dispatch |
| `0x54bc` | `+[ShieldLoader loadShield:]` | host-object processing, 8 inline string-ready checks (not eight proven detectors) |

## Singletons & registry

| Address | Symbol | Role |
|---------|--------|------|
| `0xB32A4` | `sub_B32A4` | module registry singleton @ `unk_452280` |
| `0xB43B4` | `sub_B43B4` | bootstrap/config processing; passes 456 to response/report funnel |
| `0x18188` | `sub_18188` | virtual module dispatcher (`vtable+0x10`) |
| `0x93F8C` | `sub_93F8C` | accessor to registry map owned through singleton slot `unk_452260` |
| `0x93BFC` | `sub_93BFC` | registry ctor: memcpy blob, parse |
| `0x3A04BC` | `sub_3A04BC` | registry parser (calls native decoder, fills vectors/state) |
| `0x3A0924` | `sub_3A0924` | parser-ready getter `*(obj+128)&1`; 394 direct BL sites |

## Native crypto and environment checks

| Address | Symbol | Size | Role |
|---------|--------|------|------|
| `0x37B6E0` | `sub_37B6E0` | 52 KB | embedded registry AEAD decoder (`flag=0`, index offset 0) |
| `0x388214` | `sub_388214` | 98 KB | alternate envelope decoder (`flag=1`, 81-byte prefix) |
| `0x529FC` | `sub_529FC` | 88 KB | vtable-referenced envelope method; vector at object+80 |
| `0x3A95B4` | `sub_3A95B4` | — | Poly1305 full-block processing |
| `0x3A9508` | `sub_3A9508` | — | byte-by-byte 8-byte LE load (limb reader) |

## Response chain

| Address | Symbol | Role |
|---------|--------|------|
| `0x2B8F08` | `sub_2B8F08` | response funnel entry (label, event_code) |
| `0x28F444` | `sub_28F444` | one-shot monitor setup — nonzero latch returns early |
| `0x28F7BC` | `sub_28F7BC` | event logger → `qword_4572C0` |
| `0x28F870` | `sub_28F870` | select monitor install/remove callbacks |
| `0x2A15A4` | `sub_2A15A4` | install Mach exception monitor and two handler threads |
| `0x2A233C` | `sub_2A233C` | remove two stored handler threads via terminate/cancel; no enumeration |
| `0x2A4460` | `sub_2A4460` | sigaction installer |
| `0x2A3098` | `sub_2A3098` | Objective-C exception monitor install (mask 8) |
| `0x2A3868` | `sub_2A3868` | `raise` signal |
| `0x29F510` | `sub_29F510` | `std::terminate` RAII install |

## String infrastructure

| Address | Symbol | Role |
|---------|--------|------|
| `0xC874` / `0xCA70` / `0xCC6C` | decryptors | raw XOR-0x55 loops (CFF-flattened) |
| `0xBE88` / `0xC084` / `0xC280` | decryptors | XOR-0x55 helper family (historical duplication attribution) |
| `0x3A9B4C` … | lazy decryptors | lazy string helper family; historical count 40 not re-enumerated |
| `0xBB24` | `sub_BB24` | std::string `.data()` accessor (→ `sub_12DFC` → `sub_12E38`) |
| `0xECFC` | `sub_ECFC` | iterator inequality (`!sub_1036C` pointer comparison) |
| `0xED30` | `sub_ED30` | struct deref (`*(qword*)a`) — get std::string ptr |

## Cert pinning

| Address | Symbol | Role |
|---------|--------|------|
| `0x119ca4` | `-[Function14 connection:willSendRequestForAuthenticationChallenge:]` | NSURLConnection delegate |
| `0x11ab54` | `-[Function8 Function11:challenge:completionHandler:]` | URLSession delegate |
| `0x11CE64` | `sub_11CE64` | server-trust challenge validator |
| `0x11CA14` | `sub_11CA14` | SSL hostname policy plus system trust evaluation |
| `0x11CB98` | `sub_11CB98` | certificate-derived data check through configured object |

## Reporting

| Address | Symbol | Role |
|---------|--------|------|
| `0x2B9400` | `sub_2B9400` | synchronous HTTP transport; caller-provided method; 10s timeout |
| `0x111394` | `sub_111394` | HTTP request builder |
| `0x29D728` | `sub_29D728` | support-URL `openURL:` (`build-info-url?code=…`) |
| `0xEE018` | `sub_EE018` | report field accumulator |

## Anti-tamper

| Address | Symbol | Role |
|---------|--------|------|
| `0x94104` | `sub_94104` | registry-map lookup (788 direct calls); integer key; X8 result; missing entry throws |
| `0x2B035C` | `sub_2B035C` | `EXC_ARM_DA_DEBUG` exception handling |

## Key globals

| Address | Symbol | Role |
|---------|--------|------|
| `0x452260` | `unk_452260` | singleton ownership slot; not the inner parser object |
| `0x452280` | `unk_452280` | module registry object |
| `0x451a20` | handler table | four 24-byte `{mask, install, remove}` monitor records |
| `0x4572BC` | `dword_4572BC` | monitor initialization latch (0→1 on first setup) |
| `0x4572C0` | `qword_4572C0` | event log data (complete consumers not re-audited) |
| `0x457660` | `off_457660` | custom `std::terminate` handler |
| `0x3E0160` | blob | 8469-byte encrypted config blob |
| `0x3dbfa0` | string table | XOR-0x55 string data; explicit rescan in analysis/audit |
| `0x40aa52` | crash JSON-related strings | XOR-0x55 labels; full report schema not recovered |
