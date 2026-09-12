#!/usr/bin/env python3
"""Compare every decoded field with the original ARM64 inline ChaCha4 slice.

No patched opcodes, imports, syscalls or guessed return values. Executes only
0xB4584..0xB4EF4 with explicit object/buffer inputs reconstructed from the parser.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from bshield_recover import SHA256, segments, registry, decode_fields, runtime_versions


def verify(binary,plaintext):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_SP,UC_ARM64_REG_FP,UC_ARM64_REG_PC
    data=Path(binary).read_bytes()
    if hashlib.sha256(data).hexdigest()!=SHA256: raise ValueError('Unsupported binary')
    info=registry(plaintext);reference=decode_fields(plaintext)
    if any(row['size'] > 0xf000 for row in reference['fields']):
        raise ValueError('Field exceeds slice scratch capacity')
    if len(plaintext) >= 1 << 32:
        raise ValueError('Slice uses 32-bit offsets')
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for va,vs,off,fs in segments(data):
        if vs:
            lo=va&~4095; hi=(va+vs+4095)&~4095
            uc.mem_map(lo,hi-lo)
            if fs:uc.mem_write(va,data[off:off+fs])
    uc.mem_map(0x70000000,0x10000); uc.mem_map(0x71000000,0x10000)
    sp=0x71008000;obj=0x70000000;buf=0x70001000
    baseline=uc.context_save()
    uc.mem_write(obj,struct.pack('<I',2)+bytes.fromhex(info['field_state']))
    rows=[]
    for row in reference['fields']:
        uc.context_restore(baseline)
        start=row['offset']; end=start+row['size']
        uc.mem_write(sp,b'\0'*0x1000)
        if end > start: uc.mem_write(buf,plaintext[start:end])
        uc.mem_write(sp+0x30,struct.pack('<Q',obj))
        uc.mem_write(sp+0x170,struct.pack('<I',start))
        uc.mem_write(sp+0x16c,struct.pack('<I',end))
        uc.reg_write(UC_ARM64_REG_SP,sp);uc.reg_write(UC_ARM64_REG_FP,sp+0x290)
        uc.reg_write(UC_ARM64_REG_X0,buf)
        uc.emu_start(0xB4584,0xB4EF4,timeout=1_000_000,count=1_000_000)
        if uc.reg_read(UC_ARM64_REG_PC)!=0xB4EF4:raise RuntimeError('Slice budget exceeded')
        actual=bytes(uc.mem_read(buf,row['size'])) if row['size'] else b''
        if actual.hex()!=row['decoded_hex']:raise AssertionError('Field mismatch '+str(row['id']))
        rows.append({'id':row['id'],'size':len(actual),'matched':True})
    return {'sample_sha256':SHA256,'registry_sha256':hashlib.sha256(plaintext).hexdigest(),
            'environment':runtime_versions(),'slice_start':'0xb4584','slice_stop':'0xb4ef4',
            'fields_checked':len(rows),'all_matched':True,'fields':rows}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=Path(__file__).resolve().parents[1]/'context/bshield')
    p.add_argument('--registry',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();result=verify(a.binary,a.registry.read_bytes())
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,indent=2)+'\n')
    print('Native fields matched:',result['fields_checked'])

if __name__=='__main__':main()
