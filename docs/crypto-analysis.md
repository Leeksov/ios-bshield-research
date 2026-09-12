# Crypto analysis — corrected September 2026

The original claims of a statically intractable KDF and missing singleton
initialization are withdrawn. The new result is authenticated offline recovery,
not a speculative cipher identification.

## Recovered outer container

Sample SHA-256:
`206dbaf5382a5d6ad5c592c82e2eac263891310c18d51203a7e57c200450e8b6`.

`0x37B6E0(vector*, uint32_t* index_offset)` receives a C++ byte vector:
`{begin, end, capacity_end}`. `0x4DCC` returns `end - begin`; `0x4DEC` returns
`begin + index`. The previous `{ptr, len}` input made that subtraction underflow.
Fixing the ABI alone lets the old Unicorn experiment reach `SVC` at `0x37F8FC`
after 280,873 instructions, rather than spending millions in Poly1305.

The function prepares a 64-byte state using a native, unrolled table transform.
It copies a seed from `0x40BC60` and reads four static 256-entry u32 tables at
`0x40BCA0`, `0x40C0A0`, `0x40C4A0`, `0x40C8A0`. These are static lookup tables;
the earlier claim that absence of nearby `ADRP` proved runtime construction was
incorrect. Their primitive family is not yet independently identified.

At `0x37EEDC`, capture 64 bytes at `SP+0x3C0`. Ten double rounds of ChaCha use
rotations 16/12/8/7. The first four state words are also custom values, so using
a stock ChaCha20-Poly1305 API with an ordinary key and nonce would be incorrect.
The block counter replaces state word 12. Counter zero generates the Poly1305
key; counter one starts payload encryption.

At `0x37F7B4`, X1 points to the native block-zero output. Its first 32 bytes
exactly match the independent reference implementation. `0x3A9420` initializes
the Poly1305 context. `0x3A95B4` processes 16-byte blocks with 44/44/42-bit limbs,
20-times cross products and reduction modulo `2^130-5`; it is not RSA, DH or a
key derivation function.

The construction uses the ChaCha/Poly1305 rounds and AEAD padding/length scheme
described in [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), with the custom
ChaCha initial state noted above. Here AAD length is zero and ciphertext length
is 8453. Authenticate:

```text
ciphertext || zero padding to 16 bytes || LE64(0) || LE64(8453)
```

The computed tag is `4c08829c451a98a5e1f6e00d41fd274d`, exactly equal to the
original 16-byte trailer. A changed ciphertext byte or tag byte is rejected.
Only after a matching tag is the payload decrypted.

## Native environment dependence

The full native function includes path/syscall, image-name and function-hook
checks between Poly1305 message updates. Their results affect masks applied to
the length bytes before final authentication (`0x383818`–`0x38385C` and
`0x387714`–`0x387758`). A standalone exploratory call under the installed Chomper
rootfs completed in 379,225 instructions with `false`. That run did not establish
a clean-device environment and is not a successful native registry parse.
The captured final MAC block encodes `(0, 8192)` instead of `(0, 8453)`.
The reference Poly1305 with those altered length bytes independently reproduces
the native rejected tag `76a3b704e11cb1136794468df4eac8f3`. This is direct evidence
of the integrity-check interaction, not merely an inference from pseudocode.
Reproduce with:

```sh
python3 tools/bshield_chomper_trace.py --rootfs /path/to/rootfs/ios \
  --output work/chomper-native.json
```

The recorded run is in `analysis/recovery/chomper-native.json`.

The recovery tool stops before these checks and verifies the original blob with
the mathematically specified AEAD length block. Exact tag agreement validates
that reconstruction for this blob; it does not establish all detector semantics
or claim the full SDK runs successfully under Chomper.

## Container layout

Authenticated plaintext SHA-256:
`66589dfdd457e2b04ef81d7c1f5fea4dc029ad0972670514857f2016f7e956ab`.

| Offset | Content |
|---|---|
| `0` | LE32 count = 391 |
| `4` | 392 LE32 offsets (count **plus one**) |
| `1572` | 64-byte state for subsequent field processing |
| `1636` | First field |
| `8453` | End of final field and plaintext |

Offsets are monotonically nondecreasing and all fields are in bounds. The raw
field slices preserve the inner ciphertext.

## Inner layer: custom-state ChaCha4

`0x3A04BC` sets the parser object's first u32 to 2 and stores the embedded 16-word
state at +4. The inline field loop in `0xB43B4` actually uses that first u32 as a
**double-round count**, so fields use four ChaCha rounds, not twenty. For an
absolute byte position `p` in the original container:

```text
block counter = floor(p / 64) + 1
keystream byte = block(state, counter, two double rounds)[p % 64]
plaintext byte = ciphertext[p] XOR keystream byte
```

Starting the stream at zero for each field is wrong: offsets are absolute.
The script `tools/verify_field_slice.py` executes original instructions from
`0xB4584` to `0xB4EF4` with explicit parser-state and buffer inputs. Every one of
the 391 fields matches the independent Python decoder, including unaligned and
cross-block fields. No calls, syscalls or instruction patches are needed.
All 391 results are readable strings in this sample. They inherit authenticity
from the verified outer container; no separate per-field tag is asserted.

The table includes a URL (field 10), `bshield.Config.server_url` (17),
`bshield.ShieldRequest` (109), `controller` (150), paths, protocol labels and
numeric strings. See [registry-fields.md](registry-fields.md) and the exact
`analysis/recovery/fields.json` data.

Additional native routines (`0x388214`, `0x529FC`) handle envelopes with an
81-byte prefix and 16-byte trailer. Their input ciphertexts and complete
protocol/key mapping have not been recovered here. Decoding the inner table
does not establish that its state decrypts every other payload.

## Reproduction and validation

See the README commands and `tools/bshield_recover.py`. Both loaders capture the
same state/key in 14,970 instructions and produce identical plaintext. This is
a loader cross-check; both rely on Unicorn for CPU execution. The Python cipher
reference is independently checked against RFC ChaCha and Poly1305 vectors.

`tests/test_bshield_recover.py` also covers malformed registry boundaries,
authentication failures, a bounded execution failure and actual binary recovery
when the private sample is available. The binary is SHA-gated; address reuse on
another build is rejected.

The XOR `0x55` string layer remains a separate mechanism; `0xC874` was simplified
and inspected again. The earlier XOR-string selection is retained with corrected claims; the
reproducible scan and its explicit filtering rule are in `analysis/audit`.
