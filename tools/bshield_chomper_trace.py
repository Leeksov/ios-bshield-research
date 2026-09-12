#!/usr/bin/env python3
"""Bounded full native call for comparison with authenticated prefix recovery.

Uses Chomper's existing environment. No clean-device status is asserted and no
checks are patched. A false return is recorded as native rejection, not success.
"""
import argparse
from collections import Counter
import hashlib
import json
import logging
from pathlib import Path
import struct
from bshield_recover import SHA256, BLOB_VA, BLOB_LEN, ENTRY, runtime_versions


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',type=Path,default=Path(__file__).resolve().parents[1]/'context/bshield')
    parser.add_argument('--rootfs',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--budget',type=int,default=2_000_000)
    args=parser.parse_args()
    if hashlib.sha256(args.binary.read_bytes()).hexdigest()!=SHA256:
        parser.error('Unsupported sample hash')
    if not args.rootfs.is_dir() or args.budget<1:
        parser.error('Existing rootfs and positive instruction budget required')
    from chomper import Chomper
    from chomper.const import ARCH_ARM64, OS_IOS
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2
    logger=logging.getLogger('bshield.trace'); logger.addHandler(logging.NullHandler()); logger.propagate=False
    emu=Chomper(arch=ARCH_ARM64,os_type=OS_IOS,rootfs_path=str(args.rootfs),logger=logger)
    module=emu.load_module(str(args.binary),exec_init_array=False,exec_objc_init=False)
    blob=emu.create_buffer(BLOB_LEN); vector=emu.create_buffer(24); output=emu.create_buffer(4)
    emu.uc.mem_write(blob,bytes(emu.uc.mem_read(module.base+BLOB_VA,BLOB_LEN)))
    emu.uc.mem_write(vector,struct.pack('<QQQ',blob,blob+BLOB_LEN,blob+BLOB_LEN))
    report={'sha256':SHA256,'environment':runtime_versions(True),'instructions':0,'phase':'native_call','updates':[],'tag_comparisons':[]}
    calls=Counter()
    def hook(uc,address,size,_):
        report['instructions']+=1
        ea=address-module.base; report['last_va']=hex(ea)
        if report['instructions']>args.budget: raise RuntimeError('Instruction budget exceeded')
        if 0x3d17cc<=ea<0x3d2468: calls[hex(ea)]+=1
        if ea==0x3a7f20:
            n=uc.reg_read(UC_ARM64_REG_X2); src=uc.reg_read(UC_ARM64_REG_X1)
            report['updates'].append({'length':n,'bytes':bytes(uc.mem_read(src,n)).hex() if 0<n<=16 else None})
        if ea==0x3a9164:
            actual=bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X0),16))
            expected=bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1),16))
            report['tag_comparisons'].append({'actual':actual.hex(),'expected':expected.hex(),'equal':actual==expected})
    handle=emu.uc.hook_add(UC_HOOK_CODE,hook)
    try:
        report['retval']=emu.call_address(module.base+ENTRY,vector,output)
        report['status']='returned'
    except Exception as exc:
        report['status']='stopped'; report['error']=str(exc)
    finally:
        emu.uc.hook_del(handle)
    report['index_offset']=struct.unpack('<I',bytes(emu.uc.mem_read(output,4)))[0]
    report['stub_visits']=dict(calls)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    return 0 if report['status']=='returned' else 1

if __name__=='__main__': raise SystemExit(main())
