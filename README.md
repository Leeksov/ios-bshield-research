# BShield — iOS obfuscation and registry research

Offline analysis of a pinned ARM64 Mach-O protection library. The target binary
and IDA database are not distributed; place the sample at `context/bshield`.

**September 2026 correction:** the original write-up confused native code with
an interpreter and Poly1305 with a big-integer KDF. The registry is now recovered
offline with its original authentication tag verified. See
[the reassessment](docs/obfuscation-reassessment.md) for evidence and limits.
The follow-up [repository audit](docs/repository-audit.md) corrects further
claims. Original documentation and scripts remain available in the [initial commit](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb).

| Item | Verified result |
|---|---|
| Sample SHA-256 | `206dbaf5382a5d6ad5c592c82e2eac263891310c18d51203a7e57c200450e8b6` |
| String protection | XOR `0x55` in the examined decoder |
| CFF | 64-bit stack state, equality-chain dispatcher, conditional state stores |
| `0x37B6E0` | Native key preparation, ChaCha-style AEAD, environment checks |
| `0x3A95B4` | Poly1305 block processing, 44/44/42-bit limbs |
| Blob | 8469 bytes at VA `0x3E0160`, including a 16-byte tag |
| Recovered container | 8453 bytes, 391 fields, valid monotonic offset index |
| Inner field cipher | custom-state ChaCha4; all 391 fields decoded and native-verified |
| Emulated key preparation | 14,970 instructions using either loader |
| Alleged opcode at `+0xA37` | Boolean hook-detection result, not a fetched opcode |

## Reproduce the authenticated recovery

Requires Python 3.9+ and Unicorn. Chomper additionally requires its iOS rootfs.
Checked package versions are Unicorn 2.1.2 and Chomper 0.3.8; each new runtime
report records package/Python versions. The iOS rootfs is supplied separately
and its contents can affect the full diagnostic call.

```sh
python3 -m pip install -r requirements.txt
python3 tools/bshield_recover.py --output work/recovery-unicorn

# Optional second loading path:
python3 -m pip install -r requirements-chomper.txt
python3 tools/bshield_recover.py --backend chomper \
  --rootfs /path/to/rootfs/ios --output work/recovery-chomper

python3 -m unittest discover -s tests -v
```

Chomper/rootfs setup is documented by the
[upstream project](https://github.com/sledgeh4w/chomper). Both paths execute the
same ARM64 prefix on Unicorn; they are not independent CPU implementations.

The tool verifies the sample hash, maps virtual addresses through Mach-O
segments, passes a `{begin, end, capacity}` vector, and stops before the
runtime detector code. It captures the native ChaCha state and cross-checks its
block-zero output against the native Poly1305 key. A separate Python reference
then verifies the existing tag **before** releasing plaintext. No patched tag
comparison or assumed detector outcome is used in the recovery.

Output:

- `recovery.json`: sample hash, captured state/key, instruction count, verified
  tag and plaintext hash.
- `registry.bin`: authenticated outer-container plaintext.
- `registry.json`: index, embedded field state and 391 raw field slices. The
  slices preserve the inner ciphertext.
- `fields.json`: all 391 decoded strings with IDs, offsets and exact bytes; see
  [the readable table](docs/registry-fields.md).

Checked results are in [analysis/recovery](analysis/recovery). The extracted
outer state is not a standard IETF ChaCha key/nonce tuple: the implementation replaces
the normal constant words as well. See [crypto analysis](docs/crypto-analysis.md).

`tools/unicorn_vm.py` is a compatibility entry point for the new tool. The old
harness passed `{ptr, len}`, causing unsigned length underflow, silently ignored
memory errors and fabricated import results. Its long loops did not demonstrate
missing initialization or cryptographic impossibility.

A full native-call diagnostic is also available as
`tools/bshield_chomper_trace.py --rootfs /path/to/rootfs/ios --output work/native.json`.
In the recorded rootfs, the native checks alter the MAC length to 8192 and the
function returns false. The rejected tag is independently reproduced in tests;
this is distinct from the successful authenticated prefix recovery. Exit status
0 means that the native diagnostic call returned (inspect `retval` and the tag
comparison); an interrupted/error run writes a diagnostic report and exits 1.
Its instruction budget applies to the target call, not Chomper/rootfs loading.

## Unslopper

The plugin implementation belongs in
[Leeksov/unslopper](https://github.com/Leeksov/unslopper), separate from this
research repository. The new equality-chain path reuses its exact-width,
bounded context planner at `MMAT_GLBOPT1`. It handles shared conditional stores
without truncating 64-bit state values to 32 bits. Unknown selectors leave the
original graph intact; the emitted graph is checked on a detached copy first.

Seven BShield functions were compared with the plugin off, on, and on again:

| VA | Role | Lines off → on |
|---|---|---:|
| `0x3A95B4` | Poly1305 blocks | 102 → 61 |
| `0x28F444` | Monitor setup | 89 → 22 |
| `0x11970` | String helper | 136 → 61 |
| `0x2A233C` | Crash-handler thread cleanup | 164 → 29 |
| `0x2A15A4` | Mach exception monitor setup | 342 → 99 |
| `0xC874` | XOR decoder | 53 → 13 |
| `0x4DCC` | Vector size, negative control | 4 → 4 |

All 21 decompilations passed strict microcode verification; repeated runs had
identical reported metrics. Structural verification is not a general semantic
equivalence proof. Results cover this small corpus, not every protected function
or all previously supported protectors. Machine-readable evidence:
[analysis/unslopper-validation.json](analysis/unslopper-validation.json).

## Verify the inner layer and audit

```sh
python3 tools/verify_field_slice.py --registry analysis/recovery/registry.bin \
  --output work/field-validation.json
python3 tools/audit_binary.py --output work/audit
node tests/test_frida_registry.js
```

All 391 inner field results match the original native ARM64 decoder slice.
The recovered state also exposes protobuf type names and configuration keys.
It is not a universal key for the separate external-envelope paths; those need
matching input samples. The Frida dumper now hooks the parser object correctly,
with pointer/layout/lifecycle mock tests; no on-device success is claimed.
It checks the parser entry bytes before hooking, skips the alternate envelope
mode, and reattaches after a module reload. The entry check is not a full-image
hash verification.

The Python suite also runs on a public checkout without the private sample:
two native tests are explicitly skipped there. Node.js 18+ is required for the
JavaScript mock tests. Generated `work/` output is ignored by Git.

## Tool scope

| Tool | Status |
|---|---|
| `bshield_recover.py` / `unicorn_vm.py` | Supported authenticated recovery CLI |
| `verify_field_slice.py` | Independent native-slice comparison; records input hash |
| `audit_binary.py` | Read-only direct-call, monitor-table and XOR-string inventory |
| `bshield_chomper_trace.py` | Environment-dependent native diagnostic |
| `frida_dump_registry.js` | Parser observer; mocked tests only |
| `cff_deobfuscator.py` | Legacy IDA heuristic explorer, not a sound CFG proof; annotations are opt-in |
| `bshield_workflow.js` | Historical orchestration template with stale instance/API assumptions; not a runnable supported CLI |

## Earlier research

The following have been corrected against the pinned binary. Each distinguishes
confirmed behavior from unverified runtime claims; original versions are kept
in the [initial commit](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb).

- [Architecture](docs/architecture.md)
- [Detection map](docs/detection-map.md)
- [Response chain](docs/response-chain.md)
- [Previously recovered XOR strings](docs/decrypted_strings.md)
- [Historical assessment notes](docs/bypass-guide.md)
- [Function map](analysis/function-map.md)

This repository supports security research, analysis and interoperability on
software you are authorized to examine.
