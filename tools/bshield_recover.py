#!/usr/bin/env python3
"""Authenticated offline registry recovery for the pinned BShield ARM64 sample.

Emulate only the real key-preparation prefix. No detector/syscall patching:
stop before the runtime checks and verify the original tag independently.
Unicorn and Chomper are independent loading paths, not independent CPU engines.
"""
import argparse
import hashlib
import hmac
import json
import logging
from importlib.metadata import version
import platform
import struct
from pathlib import Path

SHA256 = '206dbaf5382a5d6ad5c592c82e2eac263891310c18d51203a7e57c200450e8b6'
ENTRY, STATE_READY, POLY_READY = 0x37B6E0, 0x37EEDC, 0x37F7B4
BLOB_VA, BLOB_LEN = 0x3E0160, 8469


def segments(data):
    if len(data) < 32 or struct.unpack_from('<I', data)[0] != 0xFEEDFACF:
        raise ValueError('Expected thin 64-bit Mach-O')
    command_end = 32 + struct.unpack_from('<I', data, 20)[0]
    if command_end > len(data):
        raise ValueError('Truncated load commands')
    off = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        if off + 8 > command_end:
            raise ValueError('Truncated load command header')
        cmd, size = struct.unpack_from('<II', data, off)
        if size < 8 or size % 8 or off + size > command_end:
            raise ValueError('Invalid load command')
        if cmd == 0x19:
            if size < 72:
                raise ValueError('Truncated segment command')
            nsects = struct.unpack_from('<I', data, off + 64)[0]
            if size != 72 + nsects * 80:
                raise ValueError('Invalid segment section count')
            name, va, vs, fo, fs = struct.unpack_from('<16sQQQQ', data, off + 8)
            if fo + fs > len(data) or fs > vs:
                raise ValueError('Invalid segment')
            yield va, vs, fo, fs
        off += size
    if off != command_end:
        raise ValueError('Load command size/count mismatch')


def read_va(data, va, size):
    if va < 0 or size < 0:
        raise ValueError('VA and size must be nonnegative')
    for base, _, off, length in segments(data):
        if base <= va and va + size <= base + length:
            return data[off + va - base:off + va - base + size]
    raise ValueError('VA is not file-backed')


def extract(binary, backend='unicorn', rootfs=None, budget=1_000_000):
    if backend not in ('unicorn', 'chomper'):
        raise ValueError('Unknown backend')
    if not isinstance(budget, int) or budget < 1:
        raise ValueError('Instruction budget must be positive')
    if backend == 'chomper' and (rootfs is None or not Path(rootfs).is_dir()):
        raise ValueError('Chomper requires an existing iOS rootfs')
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1,
        UC_ARM64_REG_X2, UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_LR)
    data = Path(binary).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError('Unsupported binary hash; addresses are sample-specific')
    if backend == 'chomper':
        from chomper import Chomper
        from chomper.const import ARCH_ARM64, OS_IOS
        logger = logging.getLogger('bshield.chomper')
        logger.addHandler(logging.NullHandler()); logger.propagate = False
        emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path=str(rootfs), logger=logger)
        module = emu.load_module(str(binary), exec_init_array=False, exec_objc_init=False)
        uc, slide = emu.uc, module.base
        alloc = emu.create_buffer
    else:
        uc, slide = Uc(UC_ARCH_ARM64, UC_MODE_ARM), 0
        for va, vs, off, fs in segments(data):
            if vs:
                lo = va & ~0xFFF; hi = (va + vs + 0xFFF) & ~0xFFF
                uc.mem_map(lo, hi-lo)
                if fs: uc.mem_write(va, data[off:off+fs])
        uc.mem_map(0x70000000, 0x100000)
        uc.mem_map(0x7F000000, 0x100000)
        uc.reg_write(UC_ARM64_REG_SP, 0x7F0FF000)
        cursor = [0x70000000]
        def alloc(size):
            ptr = cursor[0]; cursor[0] += (size+15)&~15
            if cursor[0] > 0x70100000: raise MemoryError('Scratch exhausted')
            return ptr
    blob = read_va(data, BLOB_VA, BLOB_LEN)
    buf, vector, output = alloc(len(blob)), alloc(24), alloc(4)
    uc.mem_write(buf, blob)
    uc.mem_write(vector, struct.pack('<QQQ', buf, buf+len(blob), buf+len(blob)))
    uc.reg_write(UC_ARM64_REG_X0, vector)
    uc.reg_write(UC_ARM64_REG_X1, output)
    uc.reg_write(UC_ARM64_REG_LR, 0)
    snapshot = {'backend': backend, 'instructions': 0, 'sha256': SHA256,
                'environment': runtime_versions(backend == 'chomper')}
    def hook(u, address, size, _):
        snapshot['instructions'] += 1
        if snapshot['instructions'] > budget:
            raise RuntimeError('Instruction budget exceeded')
        ea = address-slide
        if ea == STATE_READY:
            sp = u.reg_read(UC_ARM64_REG_SP)
            snapshot['state'] = bytes(u.mem_read(sp+0x3C0,64)).hex()
        if ea == POLY_READY:
            snapshot['poly_key'] = bytes(u.mem_read(u.reg_read(UC_ARM64_REG_X1),32)).hex()
            snapshot['stop_va'] = hex(ea)
            u.emu_stop()
        # This prefix calls only memcpy. Resolve at the original stub, before
        # any platform implementation. Every other import is an error.
        if 0x3D17CC <= ea < 0x3D2468:
            if ea != 0x3D1FB8:
                raise RuntimeError('Unexpected import at '+hex(ea))
            dst, src, n = [u.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2)]
            if n > 0x100000: raise ValueError('Unreasonable memcpy')
            u.mem_write(dst, bytes(u.mem_read(src,n)))
            u.reg_write(UC_ARM64_REG_PC,u.reg_read(UC_ARM64_REG_LR))
    handle=uc.hook_add(UC_HOOK_CODE,hook)
    try:
        uc.emu_start(slide+ENTRY, 0, timeout=30_000_000, count=budget+1)
    finally:
        uc.hook_del(handle)
    if 'poly_key' not in snapshot or 'state' not in snapshot:
        raise RuntimeError('Prefix did not reach the capture point')
    return blob, snapshot


def chacha_block(state, counter, double_rounds=10):
    """ChaCha rounds with the binary's arbitrary 16-word initial state.

    This sample does NOT use the standard expand-32-byte-k constants.
    """
    if len(state) != 64:
        raise ValueError('ChaCha state must be 64 bytes')
    if not isinstance(counter, int) or not isinstance(double_rounds, int):
        raise ValueError('Counter and round count must be integers')
    if not 0 <= counter < (1 << 32) or not 1 <= double_rounds <= 10:
        raise ValueError('Unsupported counter or round count')
    s=list(struct.unpack('<16I',state)); s[12]=counter; x=s.copy()
    def qr(a,b,c,d):
        def rol(v,n): return ((v<<n)|(v>>(32-n)))&0xffffffff
        x[a]=(x[a]+x[b])&0xffffffff; x[d]=rol(x[d]^x[a],16)
        x[c]=(x[c]+x[d])&0xffffffff; x[b]=rol(x[b]^x[c],12)
        x[a]=(x[a]+x[b])&0xffffffff; x[d]=rol(x[d]^x[a],8)
        x[c]=(x[c]+x[d])&0xffffffff; x[b]=rol(x[b]^x[c],7)
    for _ in range(double_rounds):
        for indices in [(0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),
                        (0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)]:
            qr(*indices)
    return struct.pack('<16I',*((a+b)&0xffffffff for a,b in zip(s,x)))


def poly1305(message,key):
    if len(key)!=32: raise ValueError('Poly1305 key must be 32 bytes')
    r=int.from_bytes(key[:16],'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    acc=0
    for i in range(0,len(message),16):
        acc=((acc+int.from_bytes(message[i:i+16]+b'\x01','little'))*r)%((1<<130)-5)
    return ((acc+int.from_bytes(key[16:],'little'))%(1<<128)).to_bytes(16,'little')


def recover(blob,state):
    if len(blob)<16: raise ValueError('Missing authentication tag')
    ciphertext,tag=blob[:-16],blob[-16:]
    mac_input=ciphertext+b'\0'*((-len(ciphertext))%16)+struct.pack('<QQ',0,len(ciphertext))
    actual=poly1305(mac_input,chacha_block(state,0)[:32])
    if not hmac.compare_digest(actual,tag): raise ValueError('Authentication failed')
    plaintext=bytearray()
    for off in range(0,len(ciphertext),64):
        plaintext.extend(a^b for a,b in zip(ciphertext[off:off+64],chacha_block(state,off//64+1)))
    return bytes(plaintext)


def registry(plaintext):
    if len(plaintext)<72: raise ValueError('Truncated registry')
    count=struct.unpack_from('<I',plaintext)[0]
    header=4+4*(count+1)+64
    if header>len(plaintext): raise ValueError('Index out of bounds')
    offsets=struct.unpack_from('<'+str(count+1)+'I',plaintext,4)
    if offsets[0]!=header or offsets[-1]!=len(plaintext) or any(a>b for a,b in zip(offsets,offsets[1:])):
        raise ValueError('Invalid registry boundaries')
    return {'count':count,'offsets':offsets,'field_state':plaintext[header-64:header].hex(),
            'fields':[{'id':i,'offset':a,'size':b-a,'raw_hex':plaintext[a:b].hex()}
                      for i,(a,b) in enumerate(zip(offsets,offsets[1:]))]}


def decode_fields(plaintext):
    """Decode the inner ChaCha4 layer with absolute container byte positions.

    Parser 0x3A04BC sets the object round-count word to 2 (double rounds).
    Slice 0xB4584..0xB4EF4 uses counter=position//64+1 and byte=position%64.
    The field state and ciphertext were authenticated by the outer layer.
    """
    info=registry(plaintext)
    state=bytes.fromhex(info['field_state'])
    blocks={}
    fields=[]
    for field in info['fields']:
        start=field['offset']; end=start+field['size']; decoded=bytearray()
        for pos in range(start,end):
            counter=pos//64+1
            if counter not in blocks: blocks[counter]=chacha_block(state,counter,2)
            decoded.append(plaintext[pos]^blocks[counter][pos%64])
        raw=bytes(decoded)
        try: text=raw.decode('utf-8')
        except UnicodeDecodeError: text=None
        fields.append({'id':field['id'],'offset':start,'size':len(raw),
                       'decoded_hex':raw.hex(),'text_utf8':text})
    return {'cipher':'custom-state ChaCha4','double_rounds':2,
            'counter':'absolute_offset // 64 + 1','count':info['count'],'fields':fields}


def runtime_versions(with_chomper=False):
    info={'python':platform.python_version(),'unicorn':version('unicorn')}
    if with_chomper: info['chomper']=version('chomper')
    return info


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',type=Path,default=Path(__file__).resolve().parents[1]/'context/bshield')
    parser.add_argument('--backend',choices=['unicorn','chomper'],default='unicorn')
    parser.add_argument('--rootfs',type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    if args.backend=='chomper' and (not args.rootfs or not args.rootfs.is_dir()):
        parser.error('--rootfs must name an existing iOS rootfs')
    blob,snapshot=extract(args.binary,args.backend,args.rootfs)
    state=bytes.fromhex(snapshot['state'])
    if chacha_block(state,0)[:32].hex()!=snapshot['poly_key']:
        raise ValueError('Native and reference ChaCha disagree')
    plaintext=recover(blob,state); decoded=registry(plaintext)
    snapshot.update(tag_verified=True,tag=blob[-16:].hex(),count=decoded['count'],
                    plaintext_sha256=hashlib.sha256(plaintext).hexdigest())
    args.output.mkdir(parents=True,exist_ok=True)
    (args.output/'registry.bin').write_bytes(plaintext)
    (args.output/'registry.json').write_text(json.dumps(decoded,indent=2)+'\n')
    (args.output/'fields.json').write_text(json.dumps(decode_fields(plaintext),indent=2)+'\n')
    (args.output/'recovery.json').write_text(json.dumps(snapshot,indent=2)+'\n')
    print(json.dumps(snapshot,indent=2))

if __name__=='__main__': main()
