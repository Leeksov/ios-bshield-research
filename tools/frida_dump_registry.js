/*
 * BShield parser-object dumper. Observes 0x3A04BC after it fills the object.
 * The global at 0x452260 owns a registry map, not the +128 parser object.
 * Outer and inner decryption are also available offline in bshield_recover.py.
 * Tested with pointer-memory mocks; no device execution is claimed.
 */
'use strict';

// Entry-byte guard for the pinned build; this is not a full image hash.
const PARSER_ENTRY = 'ff4304d1fc6f0fa9fd7b10a9fd030491';

function readRegistrySnapshot(obj) {
    const parsed = (obj.add(128).readU8() & 1) !== 0;
    if (!parsed) return { parsed: false };
    const rounds = obj.readU32();
    if (rounds !== 2) throw new Error('Unsupported parser round count');
    const begin = obj.add(72).readPointer();
    const end = obj.add(80).readPointer();
    const capacity = obj.add(88).readPointer();
    const count = obj.add(96).readU32();
    const offsetsBegin = obj.add(104).readPointer();
    const offsetsEnd = obj.add(112).readPointer();
    const offsetsCapacity = obj.add(120).readPointer();
    if (count === 0 || count > 4096 || begin.isNull() || offsetsBegin.isNull())
        throw new Error('Invalid registry count or pointer');
    if (end.compare(begin) < 0 || end.compare(begin.add(64 * 1024 * 1024)) > 0)
        throw new Error('Invalid data vector bounds');
    if (capacity.compare(end) < 0 || offsetsCapacity.compare(offsetsEnd) < 0)
        throw new Error('Vector end exceeds capacity');
    if (offsetsEnd.compare(offsetsBegin.add((count + 1) * 4)) !== 0)
        throw new Error('Offset vector must contain count + 1 entries');
    const length = end.sub(begin).toUInt32();
    const offsets = [];
    for (let i = 0; i <= count; i++) offsets.push(offsetsBegin.add(i * 4).readU32());
    if (offsets[0] !== 4 + (count + 1) * 4 + 64 || offsets[count] > length)
        throw new Error('Index outside container');
    for (let i = 0; i < count; i++)
        if (offsets[i] > offsets[i + 1]) throw new Error('Nonmonotonic offsets');
    const state = [];
    for (let i = 0; i < 16; i++) state.push(obj.add(4 + i * 4).readU32());
    return {
        parsed: true, roundsWord: rounds, count, offsets, state,
        containerLength: offsets[count],
        container: begin.readByteArray(offsets[count])
    };
}

function installParserHook(module) {
    const raw = new Uint8Array(module.base.add(0x3A04BC).readByteArray(PARSER_ENTRY.length / 2));
    const hex = Array.from(raw, byte => byte.toString(16).padStart(2, '0')).join('');
    if (hex !== PARSER_ENTRY) throw new Error('Unsupported or modified BShield parser entry');
    return Interceptor.attach(module.base.add(0x3A04BC), {
        onEnter(args) { this.parserObject = args[0]; this.mode = args[2].toUInt32() & 1; },
        onLeave() {
            try {
                if (this.mode !== 0) { send({ event: 'alternate-envelope-not-dumped' }); return; }
                const snapshot = readRegistrySnapshot(this.parserObject);
                if (!snapshot.parsed) {
                    send({ event: 'registry-parse-rejected' });
                    return;
                }
                const payload = snapshot.container;
                delete snapshot.container;
                send({ event: 'registry-container', ...snapshot }, payload);
            } catch (error) {
                send({ event: 'registry-dump-error', error: String(error) });
            }
        }
    });
}

if (typeof module !== 'undefined' && module.exports) module.exports = { readRegistrySnapshot };
if (typeof Process !== 'undefined') {
    let installed = null;
    Process.attachModuleObserver({
        onAdded(module) {
            if (!installed && module.name === 'bshield') {
                try {
                    installed = { base: module.base, listener: installParserHook(module) };
                } catch (error) {
                    send({ event: 'registry-hook-error', error: String(error) });
                }
            }
        },
        onRemoved(module) {
            if (installed && module.base.compare(installed.base) === 0) {
                installed.listener.detach();
                installed = null;
            }
        }
    });
}
