/*
 * BShield parser-object dumper. Observes 0x3A04BC after it fills the object.
 * The global at 0x452260 owns a registry map, not the +128 parser object.
 * Outer and inner decryption are also available offline in bshield_recover.py.
 * Tested with pointer-memory mocks; no device execution is claimed.
 */
'use strict';

function readRegistrySnapshot(obj) {
    const parsed = (obj.add(128).readU8() & 1) !== 0;
    if (!parsed) return { parsed: false };
    const rounds = obj.readU32();
    const begin = obj.add(72).readPointer();
    const end = obj.add(80).readPointer();
    const count = obj.add(96).readU32();
    const offsetsBegin = obj.add(104).readPointer();
    const offsetsEnd = obj.add(112).readPointer();
    if (count === 0 || count > 4096 || begin.isNull() || offsetsBegin.isNull())
        throw new Error('Invalid registry count or pointer');
    if (end.compare(begin) < 0 || end.compare(begin.add(64 * 1024 * 1024)) > 0)
        throw new Error('Invalid data vector bounds');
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
    Interceptor.attach(module.base.add(0x3A04BC), {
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
    let installed = false;
    Process.attachModuleObserver({
        onAdded(module) {
            if (!installed && module.name === 'bshield') {
                installParserHook(module);
                installed = true;
            }
        }
    });
}
