# Historical patch claims — audited limitations

The original guide is preserved verbatim in
[the initial commit](https://github.com/Leeksov/bshield-research/tree/22aefe1c2b7a64177b1e33af09bff4d24b6ef4fb/docs/bypass-guide.md). Its assertion that all
listed bypasses were verified is withdrawn. No on-device bypass validation was
performed by this audit.

| Original proposal | Audited conclusion |
|---|---|
| Return zero from `0x3A0924` to disable every detection | It is a registry-ready getter. At examined callers, false yields an empty decoded string. Broad protection and host-app behavior were not validated. |
| NOP calls to `0xB43B4` to prevent every response | Those calls exist, but the function also performs initialization and reporting operations. Universal effects were not established. |
| Force the latch at `0x4572BC` | Nonzero makes `0x28F444` return early; another routine tests the latch separately. No general safety or completeness claim follows. |
| NULL the alleged `{id,func}` handler table | The real table has four `{mask,install,remove}` records. The old layout was wrong; mutating it was not tested. |
| Return one from `0x11CE64` to bypass pinning | Alters this validator's result. Complete pinning coverage and other network paths were not established. |
| NOP two thread-termination calls | They belong to crash-handler cleanup, with alternative pthread-cancel branches. This does not establish global termination suppression. |
| Hook `0x2B9400` as a guaranteed harmless POST suppression | It accepts the HTTP method as an argument and returns request-related state through a hidden result. Host effects were not validated. |

The old byte labels were also wrong: `00 00 80 D2` and `20 00 80 D2` encode
`MOV X0,#0/#1`, not `MOV W0`. Correct labeling does not validate a proposed bypass.

The previous Frida examples could modify read-only image-name memory and assumed
pointer/call semantics without runtime evidence. They remain available as
historical text, not as tested recommendations. The registry dumper has instead
been corrected to observe the actual parser object and its vector bounds;
its JavaScript pointer/layout mocks pass, while device testing remains pending.

For data recovery, use the authenticated offline workflow in the README. It now
recovers both the outer registry and all inner fields, without treating a patched
success return as cryptographic verification.
