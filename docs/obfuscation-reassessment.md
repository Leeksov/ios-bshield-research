# Obfuscation reassessment

Evidence from the pinned binary, IDA 9.4 and bounded emulation, September 2026.
The initial markdown is research history, not authoritative proof.

## What was mistaken for a VM

The large native function `0x37B6E0` does not provide the claimed evidence of a
bytecode interpreter. The field accessed at `[base+0xA37]` is written as 0 or 1
by native tests of instructions returned by `dlsym`:

- `0x383380`: false when no symbol was found.
- `0x3833C0`, `0x383448`, `0x3834D8`, `0x383598`: true for tested branch/hook
  instruction patterns.
- `0x38361C`: false for the remaining path.
- `0x383628`: read the boolean result.

This is a detector result. There is no opcode fetch, virtual PC or guest handler
semantics established by those accesses. Calling it a bit-test opcode dispatcher
was incorrect. Nor does a long native function or a high basic-block count alone
prove virtualization. The much larger `0x529FC` and `0x388214` have now also been decompiled. They
contain native envelope processing and repeated environment checks; they are
not merely dyld scanners. Their complete protocol is still not reconstructed,
and no global absence-of-VM claim is made.

## Actual flattening

The examined smaller functions store random-looking **64-bit** constants into a
stack slot and return to a chain of equality comparisons. Payload blocks assign
a next state; ARM64 `CSEL` can lower to two predecessors sharing a store tail.
These constants identify native CFG states, not bytecodes.

`0x3A95B4` gives a compact example: the chain selects initialization, block-count
check, data-limb load/multiply, modular reduction, state writeback and return.
After unflattening it is a normal Poly1305 block loop. The XOR decoder at
`0xC874` similarly becomes a byte loop. This resembles OLLVM-style CFF; the exact
compiler/protector provenance is not established by the pattern alone.

## Unslopper change

The pre-existing equality detector primarily searched registers, while this
sample's optimized carrier is `mop_S` with width 8. Some older state-tracking
paths also assume 32-bit values. Simply removing a mask would not provide correct
stack-carrier discovery or prove shared-tail behavior.

The update extends `src/core/stack_jtbl.cpp` in the separate Unslopper repository:

1. Recognize pure `jz`/`jnz` blocks comparing a 4- or 8-byte stack carrier to
   same-width immediates. Require a shared entry and at least four constants.
2. Reuse exact byte-width propagation, overlapping-write invalidation and
   backward demand analysis already used by the stack jump-table pass.
3. Specialize reachable `(block, known state facts)` contexts. Each equality
   decision uses the full-width value; unmatched constants follow the actual
   comparison result, including default exits.
4. Preserve both successors of payload conditions. Shared state-store tails get
   distinct contexts when their reaching values differ.
5. Reject unresolved states, unsupported effects or context-budget overflow
   before editing. Verify the proposed graph on a serialized copy before
   applying it to live microcode.

No ARM64 instruction bytes are patched. The source and plugin belong in
Unslopper; this repository records BShield evidence and reproduction results.
See `analysis/unslopper-validation.json` for the seven-function off/on/repeat
corpus. All 21 final microcode graphs passed strict verification. This checks
structural validity, not every possible semantic equivalence property.

## Limits and next investigations

- Completed follow-up: all 391 fields decoded and checked against native code;
  see [registry-fields.md](registry-fields.md).
- Identify the unrolled four-table key-preparation primitive independently.
- Reconstruct the complete external-envelope protocols of the two other giants
  using matching ciphertext samples; code-level observations are in the audit.
- Expand Unslopper's regression corpus beyond these six CFF functions and one
  ordinary vector-size helper.

The authenticated outer-container result is complete and reproducible despite
those remaining research questions.
