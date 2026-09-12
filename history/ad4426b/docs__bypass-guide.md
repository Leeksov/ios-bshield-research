# Bypass Guide

All points statically verified. **For authorized assessment only** — your own
app, pentest engagements, CTF.

## Static patches

| # | Target | Address | Patch / hook | Effect |
|---|--------|---------|--------------|--------|
| 1 | master switch | `sub_3A0924` @ `0x3a0924` | `MOV W0, #0; RET` (`00 00 80 D2 C0 03 5F D6`) | disables all 48 gated detections at once |
| 2 | response arming | `BL sub_B43B4` @ `0x52c0` & `0x5514` | NOP (`1F 20 03 D5`) | response subsystem never arms (event 456 not fired) |
| 3 | response latch | `dword_4572BC` @ `0x4572bc` | force `= 1` permanently | skip the arm path; or `= 0` to skip dispatch |
| 4 | handler table | `0x451a20` | NULL each entry (`sub_2A15A4`, `sub_2A233C`, `sub_2A4460`) | neutralize deferred-kill dispatch |
| 5 | cert pinning | `sub_11CE64` @ `0x11ce64` | `MOV W0, #1; RET` (`20 00 80 D2 C0 03 5F D6`) | pin always validates |
| 6 | thread killer | `sub_2A233C` @ `0x2a233c` | NOP the two `BL thread_terminate` (`0x2a24f0`, `0x2a26e4`) | killer can't terminate threads |
| 7 | phone-home | `sub_2B9400` | hook | capture / suppress the POST without crashing |

### ARM64 patch bytes (little-endian)

```
MOV W0, #0   →  00 00 80 D2
MOV W0, #1   →  20 00 80 D2
RET          →  C0 03 5F D6
NOP          →  1F 20 03 D5
```

### Recommended single-point disable

Patch #1 alone (`sub_3A0924 → MOV W0,#0; RET`) disables every detection that
goes through the `cfg+128` gate — that's all 48 gated sites including the 8
loadShield detections. This is the smallest, cleanest bypass.

If the target also checks `dword_4572BC` at continue points (not observed,
but defensive), combine with #3.

## Runtime hooks (Frida)

For targets where binary patching isn't viable (code signature, on-device
only), hook the imported APIs the VM resolves via `dlsym`:

```js
// Sanitize dyld image names — defeats tweak-blocklist name-match.
const dyld = Module.findExportByName(null, '_dyld_get_image_name');
Interceptor.attach(dyld, {
  onLeave(retval) {
    const name = retval.readCString();
    const block = ['MobileSubstrate','CydiaSubstrate','libhooker','Substitute',
                   'FridaGadget','frida','libcycript','SubstrateLoader.dylib'];
    if (block.some(b => name.includes(b))) retval.writeUtf8String(''); 
  }
});

// Return not-found for jailbreak paths.
const fopen = Module.findExportByName(null, 'fopen');
Interceptor.attach(fopen, {
  onEnter(args) {
    const p = args[0].readCString();
    if (p && (p.includes('/dev/fakevar') || p.includes('jbroot') ||
              p.includes('frida') || p.includes('systemhook'))) {
      args[0] = Memory.allocUtf8String('/nonexistent');
    }
  }
});

// Defeat anti-debug thread probes.
Interceptor.attach(Module.findExportByName(null, 'task_threads'), {
  onLeave(retval) { retval.replace(0x2); /* KERN_FAILURE */ }
});
Interceptor.attach(Module.findExportByName(null, 'thread_get_state'), {
  onLeave(retval) { retval.replace(0x2); }
});
```

## Dumping the config blob plaintext

See [`tools/frida_dump_registry.js`](../tools/frida_dump_registry.js). Hook
`sub_93F8C` after init to dump the decoded registry (endpoint, config keys,
detection rules).

## Cert pinning (alternative)

Instead of patching `sub_11CE64`, the ObjC delegate methods can be hooked to
always call the `useCredential` / default handler:

- `-[Function14 connection:willSendRequestForAuthenticationChallenge:]` @ `0x119ca4`
- `-[Function8 Function11:challenge:completionHandler:]` @ `0x11ab54`

## What bypassing does *not* give you

The config-blob plaintext (endpoint, rules) is produced by the VM at runtime.
Bypassing detection does **not** decrypt the blob — for that, use the
registry dumper, not a bypass. See [crypto-analysis.md](crypto-analysis.md).
