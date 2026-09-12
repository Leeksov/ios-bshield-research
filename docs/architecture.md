# Architecture

> September 2026: see [the reassessment](obfuscation-reassessment.md) and
> [corrected crypto analysis](crypto-analysis.md). Earlier detection claims
> below are historical unless explicitly revalidated there.

Functional map of the bshield SDK. All addresses are Mach-O virtual
addresses (image base `0x0`).

## Binary profile

| | |
|---|---|
| Arch | ARM64, Mach-O 64-bit (`0xFEEDFACF`) |
| Type | iOS protection dylib (Obj-C) |
| Functions | 13 880 total, 345 named |
| Statically linked | OpenSSL (crypto), google protobuf (runtime only — no message classes) |
| Image base | `0x0` (use segment-specific VA/file translation) |

## Segments (protection-relevant)

| Segment | Range | Role |
|---------|-------|------|
| `__text` | `0x4d20`–`0x3d17cc` | all code |
| `__stubs` | `0x3d17cc`–`0x3d2468` | 269 import stubs (hooked by `tools/unicorn_vm.py`) |
| `__const` | `0x3dbfa0`–`0x40daf1` | encrypted string table + config blob |
| `__cstring` | `0x40daf1`–`0x422b60` | plaintext strings (selectors, format strings) |
| `__mod_init_func` | `0x42ca50`–`0x42ca58` | single entry → `InitFunc_0` |
| `__bss` | `0x451ff0`–`0x457aa4` | runtime globals (registry, response latch) |
| `__common` | `0x457aa8`–`0x458580` | import pointers |

## Bootstrap

### `InitFunc_0` @ `0x3d0d6c` — *not* the bootstrap

Registers three C++ static-ctor globals (ids `0`, `1`, `2`) with
`__cxa_atexit` → destructor `sub_3D0D2C`. Pure static initialization; no
protection logic runs here.

### `+[ShieldLoader initShield]` @ `0x52a8` — real entry

```
sub_B32A4()                       module registry singleton @ unk_452280
sub_B43B4(registry)               config processor ("mango" tag)
                                  arms response subsystem (event 456)
                                  calls dispatch hub sub_3A0924
sub_5394 / sub_53CC / ...         C++ value-semantic helpers
                                  (build std::vector of module ptrs — NOT subsystem inits)
sub_180C0 / sub_18188             virtual module dispatcher:
                                  for each module: (vtable+0x10)(module, config)
sub_1812C / sub_5464 / sub_5490   teardown / move helpers
```

One module vtable observed: `off_42CB48` (set by `sub_18020`).

### `+[ShieldLoader loadShield:]` @ `0x54bc` — orchestrator

26 KB, 528 basic blocks, cyclomatic complexity 101. Takes a config
`NSDictionary` from the host app. Config keys are themselves encrypted
(ChaCha20-like, see [crypto-analysis.md](crypto-analysis.md)) and resolved
via the registry.

Contains **8 detection call sites**, each gated by the `sub_3A0924` flag:
`0x55b8`, `0x61bc`, `0x7090`, `0x7c98`, `0x88a4`, `0x9464`, `0xa114`,
`0xacc8`.

## The dispatch flag — `sub_3A0924` @ `0x3a0924`

```c
bool sub_3A0924(struct Config *cfg) {
    return *(uint8_t*)(cfg + 128) & 1;
}
```

28 bytes, one basic block, complexity 1. Checked at **48 call sites** across
the binary — it is the global "protection enabled" master bit, tested before
every detection entrypoint. The 8 loadShield sites are just the boot-time
detections; the other 40 are runtime detection invocations sharing the same
gate.

## Two large native protection routines

| Function | Size | BB | cx | Role |
|----------|------|----|----|------|
| `sub_529FC` @ `0x529fc` | 88 KB | 3799 | 1089 | dyld-image scanner |
| `sub_388214` @ `0x388214` | 98 KB | 3765 | 1080 | dyld-image scanner (twin) |

Both:
- use `dlopen`/`dlsym` with `handle = -3` (`RTLD_DEFAULT`) to resolve libc
  and dyld APIs by name at runtime — so detection APIs have **no static BL
  callers**;
- resolve `_dyld_image_count` and `_dyld_get_image_name`, enumerate loaded
  images, and name-match against the tweak blocklist
  (see [decrypted_strings.md](decrypted_strings.md));
- are CFF-flattened: the `0x9BE5…`-style 64-bit constants are dispatcher
  *state values*, not opcodes.

## Authenticated blob decoder — `sub_37B6E0` @ `0x37b6e0`

Native table-based key preparation, custom-state ChaCha20/Poly1305 and environment
checks. The alleged opcode byte at `+0xA37` is a boolean hook-detection result.
A bytecode VM has not been established. The 8469-byte blob is now authenticated
and decrypted offline into an 8453-byte container with 391 fields. Details and
reproduction are in [crypto-analysis.md](crypto-analysis.md).

## ObjC classes

5 classes @ classlist `0x44fb10`:
`0x450b08` (ShieldLoader), `0x450b30`, `0x450b80`, `0x450bf8`, `0x450c48`.
Names obfuscated (`Function8`, `Function14`, …); selectors obfuscated
(`Function3:inClass:Function7:mode:key:`).

## Cert pinning

| Function | Role |
|----------|------|
| `-[Function14 connection:willSendRequestForAuthenticationChallenge:]` @ `0x119ca4` | NSURLConnection delegate |
| `-[Function8 Function11:challenge:completionHandler:]` @ `0x11ab54` | URLSession delegate |
| `sub_11CE64` @ `0x11ce64` | core validator → `sub_11CA14` (host/pin) + `sub_11CB98` (chain) |

Returns `1` = pin valid (allow), `0` = spoofed → `cancelAuthenticationChallenge`.
