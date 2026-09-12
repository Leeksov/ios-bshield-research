# bshield — iOS Anti-Tamper SDK Research

A static reverse-engineering study of **bshield**, an ARM64 Objective-C iOS
anti-tamper / anti-jailbreak protection library. All analysis performed
offline in IDA Pro via the IDA-MCP tooling — no device required for the
findings documented here.

> **Scope & intent.** This repository documents defensive security research:
> understanding what the SDK checks, how it responds, and where its
> protection surface lies. It is intended for malware analysis, app-security
> review, and education. Bypass guidance is included for authorized
> assessment contexts (your own app, pentest engagements, CTF).

---

## TL;DR

| | |
|---|---|
| **Target** | `bshield` — ARM64 Mach-O, statically links OpenSSL + protobuf |
| **Functions** | 13 880 (345 named) |
| **String cipher** | XOR `0x55` — **fully cracked** (211 strings) |
| **Config-blob cipher** | big-integer KDF + stateful stream cipher — **statically intractable** (proven) |
| **Entry** | `+[ShieldLoader initShield]` @ `0x52a8`, `+[ShieldLoader loadShield:]` @ `0x54bc` |
| **Response model** | **Deferred kill** — no inline `abort`; armed via Mach exception ports + signal handlers + crash threads |
| **Master bypass** | `sub_3A0924` @ `0x3a0924` → `MOV W0,#0; RET` (disables all 48 gated detections) |

---

## Table of Contents

- [Architecture](#architecture)
- [Detection Surface](#detection-surface)
- [Response Chain (Deferred Kill)](#response-chain-deferred-kill)
- [String Encryption](#string-encryption)
- [Config-Blob Encryption](#config-blob-encryption)
- [Bypass Guide](#bypass-guide)
- [Tooling](#tooling)
- [Repository Layout](#repository-layout)
- [Status: What is & isn't recovered](#status-what-is--isnt-recovered)

---

## Architecture

### Bootstrap
- `__mod_init_func` @ `0x3d0d6c` (`InitFunc_0`) — **not** the real bootstrap.
  Registers three C++ static-ctor globals (ids 0/1/2) with `__cxa_atexit`
  → destructor `sub_3D0D2C`. Pure static initialization, no protection logic.
- `+[ShieldLoader initShield]` @ `0x52a8` — real entry. Sets up:
  - `sub_B32A4` — module registry singleton @ `unk_452280`
  - `sub_B43B4` — config processor (contains plaintext tag `"mango"`), arms
    the response subsystem with event code `456` and calls dispatch hub
    `sub_3A0924`
  - `sub_18188` — virtual module dispatcher: iterates a `std::vector` of
    polymorphic module objects, calls `(vtable+0x10)(module, config)` per
    element. One module vtable: `off_42CB48`.
  - (`sub_5394`/`sub_53CC`/… — C++ value-semantic helpers, **not** subsystem
    inits, despite initial appearances.)
- `+[ShieldLoader loadShield:]` @ `0x54bc` (26 KB, 528 BB, cx 101) — the
  orchestrator. Takes a config `NSDictionary` from the host app. Contains
  8 detection call sites, each gated by the `sub_3A0924` config flag.

### The dispatch flag — `sub_3A0924`
A 28-byte accessor: `return *(uint8_t*)(cfg + 128) & 1;`. **48 call sites**
across the binary check this "protection enabled" master bit before every
detection entrypoint. Patching it to return 0 disables all of them at once.

### Two CFF/VM interpreters
- `sub_529FC` (88 KB, cx 1089) and `sub_388214` (98 KB, cx 1080).
- Both resolve libc/dyld APIs by name at runtime via `dlsym(handle = -3)`
  (`RTLD_DEFAULT`), so detection APIs have **no static BL callers**.
- Role: dyld-image scanners — enumerate loaded images, name-match against the
  tweak blocklist (see [String Encryption](#string-encryption)).

See [`docs/architecture.md`](docs/architecture.md) for the full functional map.

---

## Detection Surface

Inferred from linked imports (strings are encrypted inside the VM) plus the
decrypted string table.

| # | Detection | Function | Method | On-detect response |
|---|-----------|----------|--------|--------------------|
| 1 | dylib injection (tweak blocklist) | `sub_529FC`, `sub_388214` | dyld enum + name match | deferred kill |
| 2 | Frida agent / server | `sub_529FC`, `sub_388214` | name match + path check | deferred kill |
| 3 | Jailbreak paths | loadShield sites (see below) | `fopen`/`openat`/`NSFileManager` existence | deferred kill |
| 4 | dyld image add/remove hook | callback via `_dyld_register_func_for_add_image`/`_remove_image` + `_dladdr` | enumerate images / return-address check | deferred kill |
| 5 | Anti-debug | `task_threads`/`thread_get_state`/`thread_suspend`/`backtrace`/`clock_gettime`; `EXC_ARM_DA_DEBUG` in `sub_2B035C` | debugger/thread-state probe | deferred kill |
| 6 | Cert pinning | `sub_11CE64` @ `0x11ce64` → `sub_11CA14` + `sub_11CB98` | `SecTrust` validate + pin match | reject (`cancelAuthenticationChallenge`) |
| 7 | File / code integrity | loadShield sites + `fopen`/`fread`/`fileno` | file read & verify | deferred kill |
| 8 | Anti-tamper asserts | `sub_94104` (788 xrefs) | runtime integrity asserts | C++ exception → terminate |

**loadShield detection call sites** (post `sub_3A0924` flag check):
`0x55b8`, `0x61bc`, `0x7090`, `0x7c98`, `0x88a4`, `0x9464`, `0xa114`, `0xacc8`

**Decrypted detection strings** (selection):
`MobileSubstrate`, `CydiaSubstrate`, `libhooker`, `Substitute`,
`SubstrateLoader.dylib`, `SubstrateInserter`, `SubstrateBootstrap`,
`RocketBootstrap`, `PreferenceLoader`, `WeeLoader`, `TweakInject.dylib`,
`cynject`, `SSLKillSwitch`, `FridaGadget`, `frida`, `libcycript`,
`dyld.bypass`, `/usr/lib/frida/frida-agent.dylib`, `/usr/sbin/frida-server`,
`/dev/fakevar`, `/.file`, `/.jbroot`, `/usr/lib/systemhook`,
`/usr/lib/roothideinit.dylib`, `/usr/lib/roothidepatch.dylib`,
`/Library/Caches`, `Console.app`, `Terminal.app` …

Full table in [`docs/detection-map.md`](docs/detection-map.md).

---

## Response Chain (Deferred Kill)

bshield does **not** call `abort`/`exit` inline at detection sites. The kill
is armed and deferred:

```
detection site
   │
   ▼
sub_2B8F08(label, event_code)
   │
   ▼
sub_28F444                       ── arms dword_4572BC = 1
   ├── installs Mach exception ports
   ├── installs signal handlers
   ├── spawns crash-handler pthreads
   └── installs custom std::terminate handler
   │
   ▼  (logs event to qword_4572C0 with mach_absolute_time stamps)
   │
handler table @ 0x451a20
   ├── id 1 → sub_2A15A4  (crash handler, exception ports)  → sub_2A233C
   ├── id 2 → sub_2A4460  (sigaction + raise)
   └── id 4 → sub_29F510  (std::terminate install)
   │
   ▼
sub_2A233C  ── walks task_threads, calls thread_terminate per thread
```

The actual termination fires later, through the installed crash/exception
path, not at the detection site. Verified by the CFF deobfuscator:
`sub_2A15A4` (43 states) calls the killer `sub_2A233C` (29 states).

Full breakdown in [`docs/response-chain.md`](docs/response-chain.md).

---

## String Encryption

**Cipher: XOR `0x55`**, terminated by a raw byte `0x55` (which decrypts to
null). Confirmed three ways: decryptor assembly, decrypted dlsym symbol
builders, and decrypted jailbreak paths.

- String table @ `0x3dbfa0`–`0x3e0150` (duplicated @ `0x40ccfc`).
- Raw XOR-0x55 decryptors: `sub_C874`, `sub_CA70`, `sub_CC6C`, `sub_BE88`,
  `sub_C084`, `sub_C280` — identical OLLVM-duplicated
  `dst[i] = src[i] ^ 0x55` loops.
- 40 per-string lazy decryptors (`sub_3A9B4C`, `sub_3A9BCC`, …) each copy a
  blob and decrypt in place to a global. Sources decrypt to the **same** XOR-0x55
  strings — no additional cipher layer.

**211 strings recovered.** Full dump: [`docs/decrypted_strings.md`](docs/decrypted_strings.md).

---

## Config-Blob Encryption

The reporting/config payload is **not** protobuf (runtime is linked but no
message classes exist). It uses a custom registry:

- Registry singleton @ `unk_452260` (`sub_93F8C`), constructed from an
  **8469-byte encrypted blob** @ `0x3E0160`.
- Blob is parsed by the 52 KB CFF VM `sub_37B6E0` (1865 BB), which strips a
  16-byte trailer (`len -= 0x10`) and writes the plaintext index
  `{count, offset_table[count], state16[16]}` at a computed offset.

### Why the blob resists pure-static decryption

Proven at the instruction level inside `sub_37B6E0`:

1. **Big-integer key derivation** — `sub_3A95B4` (@ `0x3a96b0`+): `MUL` /
   `UMULH` / `ADCS` carry-chains with 44-bit field masking
   (`0xFFFFFFFFFFF`), reading serialized 8-byte limbs byte-by-byte
   (`sub_3A9508`). RSA/DH/KDF-like multi-precision math that derives the
   cipher key.
2. **Stateful stream cipher** — `data ^= S_table[keysched[i]] + accumulator`,
   where ciphertext bytes are fed **back** into the key schedule
   (`keysched[8] = (data>>16)&0xff`, …). 135 `EOR` sites, 129 data writes.
3. **Both the S-table and key schedule are constructed by the VM at runtime**
   (no `ADRP` static constants) — state evolves per-step.

⇒ Plaintext is a function of the entire execution history. A port-free static
decrypt is **mathematically impossible**. See
[`docs/crypto-analysis.md`](docs/crypto-analysis.md).

---

## Bypass Guide

All points statically verified. For authorized assessment only.

| # | Target | Patch / hook | Effect |
|---|--------|--------------|--------|
| 1 | `sub_3A0924` @ `0x3a0924` | `MOV W0,#0; RET` | disables all 48 gated detections (master switch) |
| 2 | `BL sub_B43B4` @ `0x52c0` & `0x5514` | NOP | response subsystem never arms |
| 3 | `dword_4572BC` | force `= 1` permanently | skip arm path; or NULL entries of handler table @ `0x451a20` |
| 4 | `sub_11CE64` @ `0x11ce64` | `MOV W0,#1; RET` | cert pinning always validates |
| 5 | `sub_2B9400` | hook | capture / suppress phone-home POST without crashing |
| 6 | `sub_2A233C` @ `0x2a233c` | NOP the two `BL thread_terminate` | neutralize the deferred killer |

Runtime alternatives: hook `_dyld_get_image_name` (sanitize names), hook
`fopen`/`openat`/`NSFileManager` (return not-found for JB paths), hook
`task_threads`/`thread_get_state` (defeat anti-debug).

Full guide: [`docs/bypass-guide.md`](docs/bypass-guide.md).

---

## Tooling

### `tools/cff_deobfuscator.py`
IDA Pro 9.4+ script that recovers readable control flow from OLLVM
control-flow flattening (state-machine variant). Finds the dispatcher,
extracts the `state → handler` map, follows next-state writes (including
`CSEL` conditionals), and DFS-linearizes from the entry state.

Verified on:
| Function | States | Role |
|----------|--------|------|
| `sub_28F444` | 11 | response armer |
| `sub_11970` | 18 | std::string copy (was misidentified as ChaCha20) |
| `sub_2A233C` | 29 | thread killer |
| `sub_2A15A4` | 43 | crash-handler / exception-port installer |

```python
# in IDA:
exec(open('/path/to/cff_deobfuscator.py').read())
print(cff_deobfuscator.run([0x28F444, 0x2A233C], annotate=True))
```

### `tools/unicorn_vm.py`
Offline (no-device) Unicorn emulator that runs the **real** blob-decryptor VM
`sub_37B6E0` against the encrypted blob @ `0x3E0160`. Parses the Mach-O,
maps all segments, stubs all 269 `__stubs` imports, and invokes the VM.

```bash
pip install unicorn
python3 tools/unicorn_vm.py
```

> **Status:** the VM executes (80–300 M instructions) but currently loops in
> the big-integer KDF `sub_3A95B4`, reading limbs from an uninitialized
> singleton. Completing offline decryption requires emulating the full
> `initShield` chain (ObjC runtime, `dispatch_once`, pthread). See
> [`docs/crypto-analysis.md`](docs/crypto-analysis.md#offline-emulation-status).

### `tools/frida_dump_registry.js`
Runtime dumper — the fastest path to the blob plaintext. Hooks
`sub_93F8C` after init (or `sub_37B6E0` on return) and dumps the decoded
registry at `unk_452260`.

```bash
frida -U -f <bundle-id> -l tools/frida_dump_registry.js
```

Registry object layout: `+0` type, `+4` state16[16], `+72` data ptr,
`+96` count, `+104` offset-table ptr, `+128` parse-ok flag. Field *N* bytes =
`data[offset_table[N] .. offset_table[N+1]]`.

### `tools/bshield_workflow.js`
Multi-agent analysis workflow (Claude Code / Workflow tool) that fan-out the
initial binary survey across phased subagents. Reference for how the
findings were produced.

---

## Repository Layout

```
bshield-research/
├── README.md                       # this writeup
├── LICENSE                         # MIT
├── tools/
│   ├── cff_deobfuscator.py         # IDA CFF deobfuscator
│   ├── unicorn_vm.py               # offline VM emulator
│   ├── frida_dump_registry.js      # runtime registry dumper
│   └── bshield_workflow.js         # analysis workflow
├── docs/
│   ├── decrypted_strings.md        # full 211-string table
│   ├── architecture.md             # entry points, bootstrap, VM
│   ├── detection-map.md            # 8 detections, full detail
│   ├── response-chain.md           # deferred-kill chain
│   ├── crypto-analysis.md          # big-int KDF + stream cipher
│   └── bypass-guide.md             # bypass points
└── analysis/
    └── function-map.md             # address → function reference
```

The target binary and IDA database (`context/`) are intentionally **not**
committed.

---

## Status: What is & isn't recovered

### ✅ Statically complete (bypass-sufficient)
- All 211 detection strings (XOR-0x55, cracked)
- All 8 detection mechanisms + their methods
- The full response chain and its deferred-kill mechanics
- Every bypass point (master switch, arming, handler table, pinning, transport)
- Cert-pinning chain and transport/JSON schema of the phone-home report

### ⚠️ Requires VM execution
The **plaintext of the config blob** — endpoint, config keys, detection
rules. Its cipher is state-dependent (big-int KDF → stream cipher with a
VM-constructed key schedule), so a port-free static decrypt is impossible.
Three recovery paths:

| Path | Effort | Device? |
|------|--------|---------|
| Port the 1865-block CFF VM by hand | multi-day, high error risk | no |
| Emulate the full `initShield` chain in Unicorn | multi-session | no |
| **Frida hook `sub_93F8C` post-init** | **~5 min** | **yes** |

The endpoint URL may not even live in the blob — `loadShield:` takes a
config `NSDictionary` from the host app, and no plaintext URL exists in the
binary.

---

## Disclaimer

This research is provided for defensive security analysis, authorized
assessment, and educational purposes. Use the bypass guidance only on
software you own or are explicitly authorized to test. The authors do not
condone circumventing protections on software you do not own.
