'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { readRegistrySnapshot } = require('../tools/frida_dump_registry.js');
const plaintext = fs.readFileSync(path.join(__dirname, '../analysis/recovery/registry.bin'));
const memory = Buffer.alloc(0x20000);
class Pointer {
    constructor(value) { this.value = value; }
    add(n) { return new Pointer(this.value + n); }
    sub(p) { return new Pointer(this.value - p.value); }
    compare(p) { return Math.sign(this.value - p.value); }
    isNull() { return this.value === 0; }
    toUInt32() { return this.value >>> 0; }
    readU8() { return memory.readUInt8(this.value); }
    readU32() { return memory.readUInt32LE(this.value); }
    readPointer() { return new Pointer(Number(memory.readBigUInt64LE(this.value))); }
    readByteArray(n) { return Buffer.from(memory.subarray(this.value, this.value + n)); }
}
const obj = new Pointer(0x100), data = 0x1000, table = 0x5000;
const count = plaintext.readUInt32LE(0);
memory.writeUInt32LE(2, obj.value);
plaintext.copy(memory, obj.value + 4, 4 + (count + 1) * 4, 4 + (count + 1) * 4 + 64);
memory.writeBigUInt64LE(BigInt(data), obj.value + 72);
memory.writeBigUInt64LE(BigInt(data + plaintext.length + 16), obj.value + 80);
memory.writeUInt32LE(count, obj.value + 96);
memory.writeBigUInt64LE(BigInt(table), obj.value + 104);
memory.writeBigUInt64LE(BigInt(table + (count + 1) * 4), obj.value + 112);
memory.writeUInt8(1, obj.value + 128);
plaintext.copy(memory, data);
plaintext.copy(memory, table, 4, 4 + (count + 1) * 4);
let result = readRegistrySnapshot(obj);
assert.equal(result.count, 391);
assert.equal(result.offsets.length, 392);
assert.equal(result.offsets[391], 8453);
assert.deepEqual(result.container, plaintext);
memory.writeUInt8(0, obj.value + 128);
assert.deepEqual(readRegistrySnapshot(obj), { parsed: false });
memory.writeUInt8(1, obj.value + 128);
memory.writeUInt32LE(900000, table + count * 4);
assert.throws(() => readRegistrySnapshot(obj), /outside container/);
memory.writeUInt32LE(plaintext.length, table + count * 4);
memory.writeBigUInt64LE(BigInt(table + count * 4), obj.value + 112);
assert.throws(() => readRegistrySnapshot(obj), /count \+ 1/);
console.log('Frida pointer/layout mocks: passed (not a device test)');
