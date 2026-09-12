#!/usr/bin/env python3
"""Reproduce bounded static claims: direct BL sites, handler table, XOR strings.

A direct-call count is not a detector count. Printable XOR candidates do not
prove runtime use. The sample is hash-pinned; the target is never executed.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from bshield_recover import SHA256,read_va

TARGETS=[0x3a0924,0x94104,0x529fc,0x388214,0x37b6e0,0x1db0ec,0x2a233c,0x3d1ca0,0x3d2408,0x3d2144]

def audit(data):
    if hashlib.sha256(data).hexdigest()!=SHA256:raise ValueError('Unsupported sample')
    start,end=0x4d20,0x3d17cc;raw=read_va(data,start,end-start)
    refs={hex(t):[] for t in TARGETS}
    for off in range(0,len(raw)-3,4):
        w=struct.unpack_from('<I',raw,off)[0]
        if w>>26!=0b100101:continue
        imm=w&0x3ffffff
        if imm&(1<<25):imm-=1<<26
        dst=start+off+imm*4
        if dst in TARGETS:refs[hex(dst)].append(hex(start+off))
    calls={'sha256':SHA256,'scope':'BL immediate instructions across __text; no indirect-call inference',
           'targets':{t:{'count':len(v),'sites':v} for t,v in refs.items()}}
    raw=read_va(data,0x3dbfa0,0x40daf1-0x3dbfa0);strings=[];pos=0
    for part in raw.split(b'\x55')[:-1]:
        text=bytes(v^0x55 for v in part)
        if len(text)>=4 and all(32<=v<127 for v in text):strings.append({'va':hex(0x3dbfa0+pos),'text':text.decode()})
        pos+=len(part)+1
    xor={'sha256':SHA256,'range':['0x3dbfa0','0x40daf1'],'rule':'split at raw 0x55; entire fragment XOR0x55; length>=4; ASCII32..126 only',
         'occurrences':len(strings),'unique':len({x['text'] for x in strings}),'strings':strings}
    table=[]
    for i in range(4):
        mask,install,remove=struct.unpack('<QQQ',read_va(data,0x451a20+24*i,24))
        table.append({'address':hex(0x451a20+24*i),'mask':mask,'install':hex(install),'remove':hex(remove)})
    return {'direct-calls':calls,'xor-strings':xor,'monitor-table':{'sha256':SHA256,'record_size':24,'records':table}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=Path(__file__).resolve().parents[1]/'context/bshield')
    p.add_argument('--output',required=True,type=Path);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=True)
    for name,content in audit(a.binary.read_bytes()).items():
        (a.output/(name+'.json')).write_text(json.dumps(content,indent=2)+'\n')
if __name__=='__main__':main()
