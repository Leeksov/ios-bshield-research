# Crypto Analysis

Two distinct encryption layers in bshield. One is fully broken (strings);
the other is proven statically intractable (config blob).

## Layer 1 — String encryption: XOR `0x55` ✅ cracked

- **Cipher**: `plaintext = ciphertext ^ 0x55`
- **Terminator**: raw byte `0x55` (which decrypts to null).
- **Tables**: `0x3dbfa0`–`0x3e0150` (duplicated @ `0x40ccfc`).
- **Decryptors**: `sub_C874`, `sub_CA70`, `sub_CC6C`, `sub_BE88`, `sub_C084`,
  `sub_C280` — identical OLLVM-duplicated loops:
  ```asm
  LDRSB W8, [src, i]
  MOV   W9, #0x55
  EOR   W8, W8, W9
  STRB  W8, [dst, i]
  ```
- **40 per-string lazy decryptors** (`sub_3A9B4C`, `sub_3A9BCC`, …): each
  `memcpy`s a blob and decrypts in place to a global. Sources decrypt to the
  **same** XOR-0x55 strings — no additional layer.

**211 strings recovered.** See [decrypted_strings.md](decrypted_strings.md).

## Layer 2 — Config-blob encryption: intractable ⚠️

The reporting/config payload is **not** protobuf (the runtime is linked but
no message classes, descriptors, or `.proto` strings exist). It uses a
custom registry, populated from an encrypted blob.

### Registry construction

```
sub_93BFC   memcpy blob (8469 bytes @ 0x3E0160) into a working buffer
   │
   ▼
sub_93E10 → sub_94BE8 → sub_94D44 → sub_95044 (ctor, vtable off_42CFC8)
   │
   ▼
sub_3A08E4 → sub_3A04BC   (the real parser, 1064 B)
```

`sub_3A04BC(obj, blob_span, flag)`:
1. `obj+72` ← data buffer ptr
2. `if flag: *(obj+128) = sub_388214(obj+72, &v14) & 1` (VM #1, 98 KB)
   `else:    *(obj+128) = sub_37B6E0(obj+72, &v14) & 1` (VM #2, 52 KB)
   — `sub_93BFC` passes `flag=0`, so **`sub_37B6E0`** is the active path.
3. On success, reads the index from `data[v14]`:
   - `count` = `LE32` @ `obj+96`
   - `offset_table[count]` = `LE32[]` @ `obj+104`
   - `state16[16]` = `LE32[16]` @ `obj+4` (64-byte derived key/state)
   - `*(obj+0) = 2` (type tag)

> `obj+128` is the same byte `sub_3A0924` returns — so the dispatch flag is
> literally "did the registry VM parse succeed".

### Registry object layout

| Offset | Field |
|--------|-------|
| `+0` | type tag (`=2` after parse) |
| `+4` | `state16[16]` (16 × u32 — derived cipher key/state) |
| `+72` | data buffer pointer |
| `+96` | count |
| `+104` | offset-table pointer (`u32[count]`) |
| `+128` | parse-ok flag |

Field *N* bytes = `data[offset_table[N] .. offset_table[N+1]]`.

### Why it resists pure-static decryption

The blob is uniformly high-entropy (~220/256 distinct bytes per 512-byte
block, max frequency 1–2%) and contains **no** contiguous plaintext index
structure (verified: zero candidate layouts under all hypotheses). It is
genuinely encrypted at rest; the VM decrypts it in place and writes the
index at a computed offset.

Proven at the instruction level inside `sub_37B6E0`:

#### (a) Big-integer key derivation — `sub_3A95B4` @ `0x3a96b0`

CFF-flattened multi-precision integer math:
```asm
MUL    X8, X9, X10        ; 64×64 → 128
UMULH  X9, X9, X10        ; high half
ADDS   X9, X9, X11        ; carry-chain
ADCS   X8, X8, X10
AND    X9, X8, #0xFFFFFFFFFFF   ; 44-bit field masking
EXTR   X8, X8, X9, #0x2C        ; bitfield extract
```
Serialized 8-byte limbs are read byte-by-byte by `sub_3A9508`
(`LDRB [0..7]; ORR LSL #8..56`). This is RSA/DH/KDF-like multi-precision
arithmetic that **derives the cipher key**.

#### (b) Stateful stream cipher — around `0x37bb48`

```asm
LDR   W13, [X9,#0xD8]      ; data word
LSR   W13, W13, #0x10      ; extract byte
AND   W13, W13, #0xFF
LDR   X14, [X9,#0xE0]      ; key schedule
STRB  W13, [X14,#8]        ; FEED data byte back into key schedule
...
LDR   W13, [X11,X13,LSL#2] ; S_table[keysched[i]]
LDR   W14, [X9,#0xD4]      ; accumulator
ADD   W14, W13, W14        ; keystream = S_table[...] + accum
LDR   W13, [X9,#0xD8]      ; data
EOR   W13, W13, W14        ; data ^= keystream
STR   W13, [X9,#0xD8]
```

- 135 `EOR` sites, 129 writes to `ctx+0xD8` (data), 276 reads of
  `ctx+0xE0` (key schedule).
- Ciphertext bytes are fed **back** into the key schedule
  (`keysched[8] = (data>>16)&0xff`, `keysched[2] = (data>>8)&0xff`, …).

#### (c) VM-constructed state

The S-table base (`X11`/`X12`) is loaded from ctx fields `+0x58`, `+0x88`,
`+0xA0` — **no `ADRP` static constants**. Both the S-table and the key
schedule are constructed by the VM at runtime.

### Conclusion

⇒ Plaintext is a function of the **entire execution history**. A port-free
static decrypt is mathematically impossible. The 16-byte blob trailer
(`len -= 0x10`) — `4c 08 82 9c 45 1a 98 a5 e1 f6 e0 0d 41 fd 27 4d` — is
likely a nonce/MAC consumed by the KDF.

## Offline emulation status

[`tools/unicorn_vm.py`](../tools/unicorn_vm.py) runs the real VM code
offline:

- Parses the Mach-O, maps all segments (RWX).
- Stubs all 269 `__stubs` imports (hook on the `__stubs` region, emulate by
  name, `PC = LR`).
- Copies the blob to a RW scratch buffer, sets up the `{ptr, len}` span,
  and invokes `sub_37B6E0`.

**Result**: the VM executes (80–300 M instructions) but loops in
`sub_3A95B4` (the big-integer KDF), reading serialized limbs from an
**uninitialized singleton**. The isolated call is missing the upstream
init context — the symbol-name map and registry populated by the full
`initShield` chain **before** `sub_37B6E0` is called. `cxa_guard_acquire → 1`
(running init blocks) did not unblock it; the missing init is further
upstream.

### To complete offline decryption

Emulate the **full** init chain:
```
+[ShieldLoader initShield] @ 0x52a8
   → sub_B32A4 / sub_B43B4 / sub_18188 (module dispatch)
   → sub_93BFC (registry ctor)
   → sub_3A04BC
   → sub_37B6E0
```
This requires correct stubs for the ObjC runtime (`objc_msgSend` with real
selector dispatch), `dispatch_once` (running blocks), and pthread — each a
separate debugging iteration. The harness skeleton exists; the init-context
is the remaining blocker.

### Fastest path to plaintext

Runtime hook with [`tools/frida_dump_registry.js`](../tools/frida_dump_registry.js):
hook `sub_93F8C` after init (or `sub_37B6E0` on return) and dump the decoded
registry at `unk_452260`. ~5 minutes on a device, guaranteed.
