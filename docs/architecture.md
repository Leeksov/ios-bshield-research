# Architecture — audited map

This map describes the pinned ARM64 sample. See [the full audit](repository-audit.md)
for corrections to the original version, retained in the [initial commit](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb).
Addresses are Mach-O VAs at image base zero; use segment-specific file translation.

## Bootstrap and object layers

`InitFunc_0` at `0x3D0D6C` initializes three C++ globals and registers their
cleanup routines. `+[ShieldLoader initShield]` at `0x52A8` calls `0xB32A4`,
`0xB43B4` and the virtual module iterator `0x18188`. The iterator calls methods
at vtable+16. `loadShield:` at `0x54BC` processes host-supplied objects and returns
an Objective-C result; its eight parser-ready tests gate inline string decoding,
not eight independently established detection calls.

The singleton slot at `0x452260`, guard at `0x452268`, and accessor `0x93F8C`
lead to a registry-map object. `0x94104` looks up an integer key and returns an
ownership wrapper via X8; it throws on a missing map entry. This is separate
from the inner string index. Do not apply the parser-object layout directly to
the singleton map address or its accessor result.

`0x93BFC` copies the embedded 8469-byte blob. The construction chain reaches
`0x95044` → `0x3A08E4` → `0x3A04BC`. The latter owns the following layout:

| Offset | Field |
|---:|---|
| +0 | u32 double-round count (2 after successful parse) |
| +4 | 16 u32 words of inner ChaCha state |
| +72/+80/+88 | byte-vector begin/end/capacity |
| +96 | field count |
| +104/+112/+120 | u32 offset-vector begin/end/capacity |
| +128 | parse-ready bit |

The u32 vector has count+1 entries. `0x3A0924` is a 28-byte ready-bit getter,
with 394 direct call sites in the original text. It is not a proven master
protection flag; sampled callers use it to decide whether they can decode a
string or must return an empty result.

## Native crypto paths

| Routine | Bytes | Observed purpose |
|---|---:|---|
| `0x37B6E0` | 52020 | Embedded registry AEAD path; index offset 0 |
| `0x388214` | 98984 | Alternate envelope parser; 81-byte prefix, 16-byte trailer, index offset 81 |
| `0x529FC` | 88992 | Vtable-referenced envelope operation on vector at object+80; minimum length 97 |
| `0x3A95B4` | 1432 | Poly1305 full-block processing |

The large routines contain repeated native environment checks as well as crypto.
They should not be reduced to "dyld scanners" or identified as bytecode VMs from
their size. Full decompilation was obtained for both larger routines by temporarily
raising Hex-Rays' size limit, then restoring its default. Their complete external
protocol/key derivation is not claimed recovered.

For the embedded blob, two loaders independently reproduce the same prefix
execution and extracted state; a separate crypto reference authenticates and
decrypts the container. The inner state then decrypts all 391 fields. See
[crypto analysis](crypto-analysis.md) and [the field table](registry-fields.md).

## Response, TLS and reporting

The table at `0x451A20` consists of four `{mask, install, remove}` records,
24 bytes each, for Mach, signal, C++ and Objective-C exception monitors. It is
not a three-entry global kill dispatcher. See [response-chain.md](response-chain.md).

`0x11CE64` handles a server-trust challenge. `0x11CA14` evaluates system trust
with the hostname policy. `0x11CB98` extracts certificate-derived data and
invokes another configured check; the complete pin policy remains unresolved.

`0x2B9400` builds and sends an NSURLConnection synchronous request with a caller-
provided method and a ten-second timeout. A recovered URL string alone does not
prove the destination of every report. The binary includes protobuf message-
specific code: the vtable at `0x44F7E0` provides a `bshield.ShieldRequest` name
method and a wire-tag parser, contrary to the earlier "runtime only" claim.
