# Response and crash-monitor chain — corrected

The original "deferred kill" interpretation overstated what the cited code
proved. The examined table and thread operations describe crash-monitor setup
and teardown. Security checks do exist, including the crypto-linked checks in
`0x37B6E0`, but these monitor routines do not by themselves establish a universal
process-kill mechanism. Original notes are preserved under the [initial commit](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb).

## Setup and dispatch

`0xB43B4` calls `0x2B8F08` with integer 456 at `0xB443C`. The label construction
and reporting funnel remain visible; the meaning of 456 as a universal kill
trigger is not established.

`0x28F444` reads `0x4572BC`. If nonzero, it returns a stored value immediately.
Only its zero branch sets the latch to one, calls `0x2B094C`, logs through
`0x28F7BC`, and calls `0x28F870`. The old text incorrectly placed logging and
dispatch after both branches. `0x28F870` separately stores a selection value and,
when the latch is nonzero, invokes `0x29E5BC(~selection)` and `0x29DD10(...)`.

## Monitor table

The table starts at `0x451A20`; records have a 24-byte stride. The adjacent
count is read through `qword_451A18` by the dispatch code.

| Mask | Install | Remove | Observed role |
|---:|---|---|---|
| 1 | `0x2A15A4` | `0x2A233C` | Mach exception ports / two crash-handler threads |
| 2 | `0x2A4460` | `0x2A53E8` | Signal handlers |
| 4 | `0x29F510` | `0x29FFF8` | C++ terminate handler |
| 8 | `0x2A3098` | `0x2A3500` | Objective-C uncaught exception handler |

The third word is a removal callback, not another detection action. The original
map omitted mask 8 and conflated removal with killing the whole application.

`0x2A15A4` creates threads labeled "Crash Handler (Secondary)" and "Crash Handler
(Primary)", saves pthread handles and Mach thread IDs, and installs exception
ports. Its cleanup path calls `0x2A233C`.

`0x2A233C` has **no task-thread enumeration loop**. It checks two saved handles
and avoids the current thread. Depending on a mode flag it calls either
`thread_terminate` at `0x2A24F0`/`0x2A26E4`, or `pthread_cancel` at
`0x2A252C`/`0x2A2720`, then clears the handles and enabled flag.

## Limits of the original conclusions

- A lack of direct `BL abort` at a detection site does not exclude indirect
  calls, dlsym-resolved APIs, or other responses.
- There is one direct BL to the imported abort stub, from `0x1DB10C`. Its wrapper
  has 55 direct callers, not 47.
- Forcing the setup latch does not prove all protection is disabled.
- NOPing two thread-termination calls neither proves the application survives
  nor removes the alternative pthread-cancel branches.
- In the recorded Chomper execution, the registry routine returns false after
  environment-dependent masking changes the authenticated length from 8453 to
  8192. That behavior was independently reproduced, without invoking a process
  kill. It is the response concretely demonstrated by the recovery experiment.

Evidence: [monitor table](../analysis/audit/monitor-table.json),
[direct calls](../analysis/audit/direct-calls.json),
[repository audit](repository-audit.md).
