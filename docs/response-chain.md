# Response Chain (Deferred Kill)

bshield does **not** call `abort`/`exit`/`_exit`/`thread_terminate` inline at
detection sites. The kill is armed on first detection and deferred — it
fires later through installed Mach exception ports, signal handlers, and
crash-handler threads.

## Why "deferred"?

- The only static `abort()` caller (`sub_1DB0EC`) is OpenSSL's `OPENSSL_die`
  assertion panic, **not** a security response. Its 47 xrefs-into are all in
  OpenSSL crypto code (`0x20f0dc`–`0x227944`).
- `_exit`/`exit` are **not even imported statically** — resolved via the dlsym
  table at runtime.
- No detection site contains an inline `BL abort`/`BL exit`.

## The chain

```
detection site
   │
   ▼
sub_2B8F08(label, event_code)                 @ 0x2b8f08
   │  builds a std::string label, calls sub_28F400 (sets dword_4572B8=1,
   │  dword_45527C=15), then sub_28D45C / sub_28D5E4 / sub_28D664
   │  ("bzx"/"bzv" labeled funnel stages).
   ▼
sub_28F444(a1,a2,a3,a4)                       @ 0x28f444   (CFF, 11 states)
   │  if dword_4572BC == 0  (first detection):
   │      dword_4572BC = 1                    ── ARMS the system (one-shot latch)
   │      sub_2B094C()                        ── task_threads enum + Mach port setup
   │      record event
   │  sub_28F7BC                              ── logs event to qword_4572C0
   │      (detection event log list, mach_absolute_time stamps at +112/+120)
   │  sub_28F870(event_code)                  ── dispatch to handler table
   ▼
handler table @ 0x451a20                      (read by sub_29DD10 / sub_29E5BC)
   ├── id 1 → sub_2A15A4  (crash handler primary/secondary)
   │            ├── task_get/set_exception_ports
   │            ├── spawns pthread crash handlers
   │            └── sub_2A233C  (thread killer)        @ 0x2a233c
   ├── id 2 → sub_2A4460  (sigaction installer)
   │            └── sub_2A3868  (raise signal)         @ 0x2a3868
   └── id 4 → sub_29F510  (std::terminate RAII)
                └── std::set_terminate(off_457660)     @ 0x29f510
   ▼
sub_2A233C  (CFF, 29 states)                  @ 0x2a233c
   │  walks task_threads (input dword_457750)
   │  iterates thread_act list
   │  calls thread_terminate twice             (0x2a24f0, 0x2a26e4)
   ▼  (process dies via exception/signal path, not inline at detection site)
```

## Key globals

| Global | Role |
|--------|------|
| `dword_4572BC` @ `0x4572bc` | one-shot "armed" latch (0→1 on first detection). Force `=1` permanently to skip the arm path, or `=0` to skip dispatch. |
| `qword_4572C0` @ `0x4572c0` | detection event log list. Only written by `sub_28F7BC`; not read at any app-continue or phone-home point. |
| `off_457660` @ `0x457660` | custom `std::terminate` handler (`0xFFFF…` until runtime install). |
| handler table @ `0x451a20` | array of `{id, func_ptr}` entries. |

## Trigger from ShieldLoader

The response pipeline is armed at shield load, not at detection time:
- `sub_B43B4` (contains `"mango"` tag) is called **unconditionally** from
  `+[ShieldLoader initShield]` @ `0x52c0` and `+[ShieldLoader loadShield:]`
  @ `0x5514`.
- It builds a label and calls `sub_2B8F08(&label, 456)` — event code `456`
  (`0x1C8`) is the registration/arm event.

So the response system is armed at load; later detections only log and
dispatch through the already-installed handlers.

## CFF verification

The CFF deobfuscator ([`tools/cff_deobfuscator.py`](../tools/cff_deobfuscator.py))
recovers the state graphs that confirm this chain:

| Function | States | Confirms |
|----------|--------|----------|
| `sub_28F444` | 11 | read `dword_4572BC` → CSEL (arm/skip) → `sub_28F7BC` (log) → `sub_28F870` (dispatch) → RET |
| `sub_2A15A4` | 43 | calls killer `sub_2A233C` + Mach exception-port stubs (`0x3D1F40`–`0x3D23A8`) |
| `sub_2A233C` | 29 | calls `task_threads`/`thread_terminate` stubs (`0x3D2144`, `0x3D2408`) |
