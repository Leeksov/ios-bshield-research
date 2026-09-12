# Repository audit — 2026-09-13

This audit revisits the [original research](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb) and the
[first recovery commit](https://github.com/Leeksov/bshield-research/commit/7a4d22423b48c7425861524c2d0ff8d3b42989e7).
It is not a claim that every one of 13,880 functions or every runtime path has
been reconstructed. Earlier versions remain available through Git history;
there is no separate snapshot directory in the current tree.

## Claim-by-claim results

| Earlier claim | Result | Evidence / correction |
|---|---|---|
| Registry cannot be decrypted statically | **False** | Original outer tag verifies; 8453 bytes recovered. |
| `0x3A95B4` is a big-integer KDF | **False** | Poly1305 block arithmetic; see crypto analysis. |
| Missing singleton initialization caused the huge loop | **False for that experiment** | Incorrect vector `{ptr,len}` caused unsigned length underflow. |
| `[ctx+0xA37]` is an opcode | **False** | Boolean hook-pattern result at `0x383380`–`0x383628`. |
| `0x529FC` and `0x388214` are two dyld scanner VMs | **Misleading / not established** | Both contain native crypto and repeated environment checks. `0x388214` parses an envelope with an 81-byte prefix and 16-byte trailer; `0x529FC` is referenced by a vtable at `0x42CF10` and also processes such an envelope. |
| No further decryption after the recovered blob | **False / previously unfinished** | Embedded 64-byte state decodes all 391 inner fields with custom-state ChaCha4. All fields match original native instructions. |
| `obj+0 = 2` is only a type tag | **Incomplete** | The field decoder uses this u32 as a double-round loop count: 2 means 4 rounds. |
| `0x452260` directly is the 136-byte parser object | **False** | It is a singleton ownership slot leading to a registry map. Hook `0x3A04BC`'s X0 to observe the actual parser object. |
| Offset table contains `count` elements | **False** | It contains `count+1`, including the end of the final field. |
| `0x94104` takes a string key and returns a field | **False** | Registry-map lookup with an integer key and hidden result in X8; inline field access happens later via offsets. It can throw on lookup failure. |
| `0x3A0924` has 48 callers and is a master detection switch | **False** | 394 direct BL sites. It reads the parser-ready bit; at sampled sites this gates string decoding. |
| Eight sites in `loadShield:` are eight detections | **False** | Those are string-ready/decode sites. The first decode fields 0/1 (`i`/`n`) before `valueForKey:`. Other sites use `32`, `s`, `e`. |
| Setting the ready getter false safely disables protection | **Not established** | It changes decoding behavior and can produce empty strings; functional side effects and other checks remain. |
| Every detection produces a deferred process kill | **Not established** | The documented chain largely describes installation/removal of crash monitors. The native AEAD routine instead rejects a tag after masking lengths. |
| `0x2A233C` enumerates and kills all task threads | **False** | Stops up to two stored crash-handler threads with `thread_terminate` or `pthread_cancel`; clears their handles. |
| NOP two `thread_terminate` calls neutralizes termination | **False as a general claim** | Other branches call `pthread_cancel`; the routine is cleanup of monitored threads, not a proven global kill mechanism. |
| Handler records are `{id,func}` and have three entries | **False / incomplete** | Four 24-byte records: `{mask,install,remove}` with masks 1,2,4,8. |
| Setting `4572BC=1` still logs/dispatches in `28F444` | **False** | The nonzero branch returns before setup, logging and dispatch. `28F870` independently tests the same latch. |
| `InitFunc_0` registers three C++ objects | **Confirmed** | `0x3D0D6C` initializes three objects and registers their destructors. |
| `initShield` calls registry setup and virtual modules | **Confirmed** | `0x52BC`, `0x52C0`, `0x5308`; `0x18188` iterates and calls vtable+16. |
| `B43B4` passes integer 456 to the response funnel | **Confirmed** | Call at `0xB443C`; calling it a universal kill event is not proven. |
| Only one direct imported `abort` call exists | **Confirmed for direct BLs** | `0x1DB10C` → `0x3D1CA0`; indirect/dlsym calls are a separate question. |
| Abort wrapper has 47 callers | **False** | 55 direct BLs to `0x1DB0EC` in this sample. |
| `dlsym(-3)` means `RTLD_DEFAULT` | **False** | Darwin `-3` is `RTLD_SELF`; default is `-2`. |
| Full pinning algorithm is established by `11CE64` | **Partly confirmed** | System hostname/trust validation is clear. A later certificate-derived check dispatches via a runtime object; the complete pin set/policy is not established. |
| `11CA14` performs host/pin matching, `11CB98` chain validation | **Misassigned** | `11CA14` sets the SSL hostname policy and evaluates trust. `11CB98` extracts data from the last certificate and invokes an additional filter. |
| `2B9400` always performs POST | **False** | It is a synchronous NSURLConnection helper taking the HTTP method as input; timeout is 10 seconds. |
| Protobuf runtime is linked but no message classes exist | **False** | Vtable `44F7E0` has type-name method `3A7200` decoding field 109 (`bshield.ShieldRequest`) and parser `3A121C` using `tag>>3` and wire tags 10/18/26/etc. |
| No URL in the encrypted registry | **False** | Field 10 contains a Google Storage URL. Presence does not prove an active reporting destination. |
| 211 unique XOR strings were fully documented | **Not reproducible as written** | Original page was a selection, not a full 211-row dump. Its stated split/printable rule lacks a length threshold. Explicit length>=4 yields 142 occurrences / 88 unique candidates. |
| `libcyscript` is the literal | **Typo** | The bytes decode to `libcycript`. |
| Old Frida dumper is ready/guaranteed | **False** | It used UInt64 as NativePointer, missed the terminal offset, misread the singleton and guessed string-key ABI. Replaced; pointer/layout/lifecycle mocks pass, device validation remains absent. |
| Old CFF script proves full CFG semantics | **Not established** | It uses local register/stack-offset heuristics and does not reliably follow multi-block handler tails. Keep as historical exploration; Unslopper has a separate bounded planner. |
| Shown `D2` opcodes are `MOV W0` | **Incorrect label** | They are 64-bit `MOV X0` encodings. The 32-bit aliases use top byte `52`; neither demonstrates bypass correctness. |

Darwin handle constants were checked against the local SDK and
[Apple's dlfcn.h](https://github.com/apple-oss-distributions/dyld/blob/main/include/dlfcn.h).
Frida pointer types were checked against its
[official API](https://frida.re/docs/javascript-api/).

## Evidence and reproduction

- `analysis/audit/direct-calls.json`: direct BL addresses and counts, decoded
  from ARM64 instruction words without relying on an IDA xref result limit.
- `analysis/audit/monitor-table.json`: exact four table records.
- `analysis/audit/xor-strings.json`: explicit reproducible candidate rule and VAs.
- `analysis/recovery/fields.json`: all 391 decoded fields with offsets and hex.
- `analysis/recovery/field-native-validation.json`: all 391 original-code slice
  comparisons. Authentication remains the outer-container tag, not a separate
  per-field MAC.
- `analysis/audit/pseudocode/`: selected decompiler excerpts. Types and comment
  addresses may be inferred; instruction-level evidence takes precedence.

```sh
python3 tools/audit_binary.py --output analysis/audit
python3 tools/bshield_recover.py --output work/recovery
python3 tools/verify_field_slice.py --registry analysis/recovery/registry.bin \
  --output work/field-validation.json
python3 -m unittest discover -s tests -v
node tests/test_frida_registry.js
```

## Further encrypted inputs

The recovered state unlocks the inner string table; it is not a universal key
for arbitrary BShield data. The binary also contains paths for encrypted
external/config/request envelopes. `0x388214` uses data after offset 81, excludes
16 trailer bytes and returns index offset 81. `0x529FC` checks a minimum envelope
size of 97 and operates on an object vector at +80. These are real additional
crypto paths. No matching external ciphertext/config capture was supplied in
`context/`, so they are not claimed decrypted by this work. Message names such
as `bshield.EncryptedConfig` identify code/data roles, not recovered secrets or
proof that a particular remote object has been fetched. No recovered URL was
contacted during this audit.
