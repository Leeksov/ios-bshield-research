/*
 * bshield registry dumper — runtime path to the config-blob plaintext.
 *
 * The config blob @ 0x3E0160 is decrypted by the VM sub_37B6E0 into a
 * registry object at unk_452260 (singleton via sub_93F8C). Static decryption
 * is intractable (big-int KDF + stateful stream cipher, see
 * docs/crypto-analysis.md). This script hooks the registry accessor after
 * init and dumps the decoded contents at runtime.
 *
 * Requires: bshield loaded in the target process (call +[ShieldLoader initShield]
 * / +loadShield: first). Base-relative offsets — rebase for ASLR via Module.
 *
 * Usage:
 *   frida -U -f <bundle-id> -l frida_dump_registry.js
 *   frida -U -n <process-name> -l frida_dump_registry.js
 */

'use strict';

// --- offsets from the Mach-O base (image base 0 in IDA) ---
const OFF = {
    sub_93F8C:       0x93F8C,   // registry singleton accessor (returns obj @ unk_452260)
    sub_37B6E0:      0x37B6E0,  // blob-decryptor VM (hook on return for full decode)
    sub_94104:       0x94104,   // registry field lookup (key name -> encrypted blob)
    sub_3A0924:      0x3A0924,  // dispatch flag getter (bypass observation)
    unk_452260:      0x452260,  // registry object global
    dword_4572BC:    0x4572BC,  // response "armed" latch
};

function base() {
    // bshield is a dylib; find its base via Process.enumerateModules.
    const m = Process.findModuleByName('bshield') ||
              Process.enumerateModules().find(x => x.name === 'bshield');
    if (!m) throw new Error('bshield module not loaded yet');
    return m.base;
}

function U64(p) { return p.readU64(); }
function U32(p) { return p.readU32(); }

// Registry object layout (proven in docs/crypto-analysis.md):
//   +0   type tag (u32, ==2 after parse)
//   +4   state16[16] (u32 each — derived cipher key/state)
//   +72  data buffer ptr
//   +96  count (u32)
//   +104 offset-table ptr (u32[count])
//   +128 parse-ok flag (u8)
function dumpRegistry(obj, label) {
    try {
        const type     = U32(obj.add(0));
        const ok       = obj.add(128).readU8() & 1;
        const dataPtr  = U64(obj.add(72));
        const count    = U32(obj.add(96));
        const offPtr   = U64(obj.add(104));
        console.log(`\n=== [${label}] registry @ ${obj} ===`);
        console.log(`  type=${type} parseOk=${ok} count=${count}`);
        if (!ok || count === 0 || count > 4096) {
            console.log('  (registry not parsed yet or empty)');
            return;
        }
        // state16
        const state = [];
        for (let i = 0; i < 16; i++) state.push(U32(obj.add(4 + 4*i)));
        console.log('  state16:', state.map(v => '0x'+(v>>>0).toString(16).padStart(8,'0')).join(' '));

        // offset table
        const offs = [];
        for (let i = 0; i < count; i++) offs.push(offPtr.add(4*i).readU32());

        // dump each field
        for (let i = 0; i < Math.min(count, 64); i++) {
            const start = offs[i];
            const end   = (i + 1 < count) ? offs[i+1] : 0; // last field: no explicit end
            let raw;
            if (end > start && end - start < 0x10000) {
                raw = dataPtr.add(start).readByteArray(end - start);
            } else {
                raw = dataPtr.add(start).readByteArray(64); // best-effort
            }
            const bytes = new Uint8Array(raw);
            const ascii = Array.from(bytes).map(b => (b>=32&&b<127)?String.fromCharCode(b):'.').join('');
            const hex = Array.from(bytes).map(b=>b.toString(16).padStart(2,'0')).join('').slice(0,64);
            console.log(`  field[${i}] off=0x${start.toString(16)} len=${end>start?end-start:'?'}: ${hex}  |${ascii}|`);
        }
        if (count > 64) console.log(`  ... (${count-64} more fields)`);
    } catch (e) {
        console.log(`  dump error: ${e}`);
    }
}

function installHooks() {
    const b = base();
    console.log(`bshield base = ${b}`);

    const sub_93F8C  = b.add(OFF.sub_93F8C);
    const sub_37B6E0 = b.add(OFF.sub_37B6E0);
    const sub_94104  = b.add(OFF.sub_94104);
    const sub_3A0924 = b.add(OFF.sub_3A0924);
    const unk_452260 = b.add(OFF.unk_452260);

    // 1) Dump registry whenever the accessor is called after init.
    //    sub_93F8C returns the object pointer in X0.
    Interceptor.attach(sub_93F8C, {
        onEnter(args) { this.depth = (this.depth||0)+1; },
        onLeave(retval) {
            // only dump once per few calls to avoid spam
            if (retval.isNull()) return;
            if ((global._lastDump||0) + 2000 < Date.now()) {
                global._lastDump = Date.now();
                dumpRegistry(retval, 'sub_93F8C return');
            }
        }
    });

    // 2) On VM return, the blob @0x3E0160 (now at base+0x3E0160) is decrypted
    //    in place (the VM decrypts the registry's working copy, not the
    //    original). Hook to capture the post-decode state.
    Interceptor.attach(sub_37B6E0, {
        onLeave(retval) {
            console.log('\n[VM] sub_37B6E0 returned');
            try {
                const obj = ptr(unk_452260).readPointer();
                if (!obj.isNull()) dumpRegistry(obj, 'post-VM unk_452260');
            } catch (e) { console.log('  post-VM read error: ' + e); }
        }
    });

    // 3) Capture config-key lookups: sub_94104(out, key_name, 0) returns the
    //    encrypted blob for a key. Logs the key name being resolved.
    Interceptor.attach(sub_94104, {
        onEnter(args) {
            // args: X0=out, X1=key (std::string*), X2=flag. std::string SSO: ptr at +0.
            try {
                const kp = args[1];
                const sp = kp.readPointer();
                const s = sp.readCString(128);
                console.log(`[key-lookup] sub_94104 name="${s}"`);
            } catch (e) {}
        }
    });

    // 4) Observe the response arm latch.
    Interceptor.attach(sub_3A0924, {
        onLeave(retval) {
            const v = retval.toInt32() & 1;
            if (v) {} // detection gate open — uncomment to log:
            // console.log('[gate] sub_3A0924 = ' + v);
        }
    });

    console.log('hooks installed. Trigger +[ShieldLoader initShield]/+loadShield: to populate the registry.');
}

// the module may not be loaded at attach time; retry.
function tryInstall() {
    try { installHooks(); }
    catch (e) {
        console.log('waiting for bshield... (' + e.message + ')');
        setTimeout(tryInstall, 500);
    }
}
tryInstall();
