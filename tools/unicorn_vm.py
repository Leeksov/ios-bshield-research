#!/usr/bin/env python3
"""
Offline Unicorn emulation of bshield blob-decryptor VM sub_37B6E0.
Hooks __stubs region (stub_ea -> name) to emulate imports without touching GOT.
"""
import struct, sys
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL
from unicorn.arm64_const import *

BIN = "/Users/leeksov/Desktop/researches/bshield-research/context/bshield"
BLOB_VA = 0x3E0160
BLOB_LEN = 8469
VM_ENTRY = 0x37B6E0
STUB_LO, STUB_HI = 0x3d17cc, 0x3d2468

STACK_BASE = 0x7F000000; STACK_SIZE = 0x01000000; STACK_TOP = STACK_BASE + STACK_SIZE
HEAP_BASE  = 0x70000000; HEAP_SIZE  = 0x02000000
BLOB_COPY  = 0x7C000000
SPAN_ADDR  = 0x7D000000
DLSYM_RET  = 0x7E00F000
RETURN_SENTINEL = 0x7E00FFFE

# full stub map (269 entries, from IDA)
STUBS = {
0x3d17cc:"CFDataGetBytePtr",0x3d17d8:"CFDataGetLength",0x3d17e4:"CFRelease",0x3d17f0:"CFRetain",
0x3d17fc:"NSClassFromString",0x3d1808:"NSGetUncaughtExceptionHandler",0x3d1814:"NSHomeDirectory",
0x3d1820:"NSSelectorFromString",0x3d182c:"NSSetUncaughtExceptionHandler",0x3d1838:"NSStringFromClass",
0x3d1844:"SecCertificateCopyData",0x3d1850:"SecPolicyCreateSSL",0x3d185c:"SecTrustEvaluate",
0x3d1868:"SecTrustEvaluateWithError",0x3d1874:"SecTrustGetCertificateAtIndex",0x3d1880:"SecTrustGetCertificateCount",
0x3d188c:"SecTrustSetPolicies",0x3d1898:"Block_object_assign",0x3d18a4:"Block_object_dispose",
0x3d18b0:"CFArrayCreate",0x3d18bc:"CFArrayGetCount",0x3d18c8:"CFDataCreate",0x3d18d4:"CFDictionaryCreate",
0x3d18e0:"CFDictionaryCreateMutable",0x3d18ec:"CFDictionaryGetValue",0x3d18f8:"CFNotificationCenterGetDarwinNotifyCenter",
0x3d1904:"CFNotificationCenterPostNotification",0x3d1910:"CFNumberCreate",0x3d191c:"CFRelease",
0x3d1a3c:"ZSt15thread_structC1",0x3d1a48:"ZSt15thread_structD1",0x3d1a84:"ZSt19thread_local_dataEv",
0x3d1ae4:"ZSt6thread6detachEv",0x3d1af0:"ZSt6threadD1",
0x3d1b5c:"ZdaPv",0x3d1b68:"ZdlPv",0x3d1b74:"ZdlPvSt11align_val_t",0x3d1b80:"Znam",0x3d1b8c:"Znwm",
0x3d1b98:"ZnwmSt11align_val_t",0x3d1bb0:"cxa_atexit",0x3d1bbc:"cxa_begin_catch",0x3d1bc8:"cxa_end_catch",
0x3d1bd4:"cxa_throw",0x3d1be0:"cxa_free_exception",0x3d1bec:"cxa_guard_abort",0x3d1bf8:"cxa_guard_acquire",
0x3d1c04:"cxa_guard_release",
0x3d1c40:"memcpy_chk",0x3d1c4c:"memmove_chk",0x3d1c58:"memset_chk",0x3d1c64:"snprintf_chk",
0x3d1c70:"stack_chk_fail",0x3d1c7c:"stack_chk_guard",0x3d1c88:"dyld_register_add",0x3d1c94:"dyld_register_remove",
0x3d1ca0:"abort",0x3d1cac:"atexit",0x3d1cb8:"atoi",0x3d1cc4:"backtrace",0x3d1cd0:"bzero",
0x3d1cdc:"calloc",0x3d1ce8:"class_getInstanceMethod",0x3d1cf4:"class_getSuperclass",
0x3d1d00:"clock_gettime_nsec",0x3d1d0c:"clock_gettime",0x3d1d18:"close",0x3d1d24:"closedir",
0x3d1d30:"connect",0x3d1d3c:"dispatch_after",0x3d1d48:"dispatch_get_global_queue",0x3d1d54:"dispatch_once",
0x3d1d60:"dispatch_queue_create",0x3d1d6c:"dispatch_sync",0x3d1d78:"dispatch_time",
0x3d1d84:"dladdr",0x3d1d90:"dlclose",0x3d1d9c:"dlerror",0x3d1da8:"dlopen",0x3d1db4:"dlsym",
0x3d1dc0:"fclose",0x3d1dcc:"feof",0x3d1dd8:"ferror",0x3d1de4:"fileno",0x3d1df0:"fopen",0x3d1dfc:"fread",
0x3d1e08:"fopen2",0x3d1e14:"fread2",0x3d1e20:"free",0x3d1e2c:"freeifaddrs",0x3d1e38:"fread3",
0x3d1e44:"free",0x3d1e50:"freeifaddrs2",0x3d1e98:"fwrite",
0x3d1f10:"imp_implementationWithBlock",0x3d1f7c:"mach_thread_self",0x3d1f94:"malloc",
0x3d1fac:"memcmp",0x3d1fb8:"memcpy",0x3d1fc4:"memmove",0x3d1fd0:"memset",
0x3d1fdc:"method_getImplementation",0x3d1fe8:"method_getTypeEncoding",0x3d1ff4:"method_setImplementation",
0x3d203c:"objc_msgSend",0x3d2048:"objc_msgSendSuper2",0x3d2054:"objc_release",0x3d2060:"objc_retain",
0x3d206c:"objc_retainAutorelease",0x3d2078:"objc_retainAutoreleaseReturnValue",
0x3d2084:"objc_retainAutoreleasedReturnValue",0x3d2090:"objc_retainBlock",0x3d20c0:"objc_sync_exit",
0x3d20cc:"object_getClass",
0x3d2114:"pthread_atfork",0x3d2120:"pthread_attr_destroy",0x3d212c:"pthread_attr_init",
0x3d2138:"pthread_attr_setdetachstate",0x3d2144:"pthread_cancel",0x3d2150:"pthread_create",
0x3d215c:"pthread_equal",0x3d2168:"pthread_from_mach_thread_np",0x3d2174:"pthread_getspecific",
0x3d2180:"pthread_key_create",0x3d218c:"pthread_key_delete",0x3d2198:"pthread_mach_thread_np",
0x3d21a4:"pthread_once",0x3d21b0:"pthread_rwlock_destroy",0x3d21bc:"pthread_rwlock_init",
0x3d21c8:"pthread_rwlock_rdlock",0x3d21d4:"pthread_rwlock_unlock",0x3d21e0:"pthread_rwlock_wrlock",
0x3d21ec:"pthread_self",0x3d21f8:"pthread_setname_np",0x3d2204:"pthread_setspecific",
0x3d2228:"read",0x3d2234:"readdir",0x3d2240:"realloc",0x3d227c:"snprintf",
0x3d22d0:"strcmp",0x3d2318:"strlen",0x3d233c:"strncpy",0x3d2384:"sysctl",0x3d2390:"sysctlbyname",
0x3d23b4:"task_threads",0x3d23d8:"thread_get_state",0x3d23e4:"thread_info",0x3d23f0:"thread_resume",
0x3d23fc:"thread_suspend",0x3d2408:"thread_terminate",0x3d2438:"vm_deallocate",0x3d2444:"vm_read_overwrite",
0x3d2450:"vsnprintf",
}

data = open(BIN, "rb").read()
magic = struct.unpack_from("<I", data, 0)[0]
assert magic == 0xFEEDFACF
ncmds = struct.unpack_from("<I", data, 16)[0]
off = 32; segs = []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmd == 0x19:
        segname, vmaddr, vmsize, fileoff, filesize, mp, ip, ns, sf = \
            struct.unpack_from("<16sQQQQIIII", data, off + 8)
        segs.append((vmaddr, vmsize, fileoff, filesize, ip))
    off += cmdsize

uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for vmaddr, vmsize, fileoff, filesize, ip in segs:
    if vmsize == 0: continue
    va = vmaddr & ~0x3FFF
    end = (vmaddr + vmsize + 0x3FFF) & ~0x3FFF
    uc.mem_map(va, end - va, UC_PROT_ALL)
    if filesize:
        uc.mem_write(vmaddr, data[fileoff:fileoff + filesize])

for base, sz in [(STACK_BASE,STACK_SIZE),(HEAP_BASE,HEAP_SIZE),(0x7E000000,0x100000),(SPAN_ADDR,0x1000),(BLOB_COPY,0x10000)]:
    uc.mem_map(base, sz, UC_PROT_ALL)
uc.mem_write(DLSYM_RET, bytes([0xC0,0x03,0x5F,0xD6]))  # ret
uc.mem_write(RETURN_SENTINEL, bytes([0xC0,0x03,0x5F,0xD6]))

# stack guard: 0x4585c8 -> ptr -> value
gv = HEAP_BASE + 0x100000
uc.mem_write(gv, struct.pack("<Q", 0xDEADBEEFCAFEBABE))
uc.mem_write(0x4585c8, struct.pack("<Q", gv))

heap_ptr = [HEAP_BASE]
def h_alloc(n, align=16):
    p = (heap_ptr[0] + align - 1) & ~(align - 1)
    heap_ptr[0] = p + max(n, 16)
    return p

insn_count = [0]; last_pc = [0]; pc_trace = []; log = []
call_log = []

def hook_code(uc, addr, size, ud):
    insn_count[0] += 1
    if insn_count[0] > 80_000_000:
        log.append("ABORT insn limit"); uc.emu_stop(); return
    if addr == RETURN_SENTINEL:
        log.append("returned to sentinel"); uc.emu_stop(); return
    last_pc[0] = addr
    pc_trace.append(addr)
    if len(pc_trace) > 80: pc_trace.pop(0)
    if STUB_LO <= addr < STUB_HI and addr in STUBS:
        name = STUBS[addr]
        lr = uc.reg_read(UC_ARM64_REG_LR)
        x0 = uc.reg_read(UC_ARM64_REG_X0); x1 = uc.reg_read(UC_ARM64_REG_X1); x2 = uc.reg_read(UC_ARM64_REG_X2)
        call_log.append((insn_count[0], name))
        if len(call_log) > 4000: pass
        if name == "dlsym":
            uc.reg_write(UC_ARM64_REG_X0, DLSYM_RET)
        elif name in ("Znwm","Znam","ZnwmSt11align_val_t"):
            uc.reg_write(UC_ARM64_REG_X0, h_alloc(x0))
        elif name in ("ZdlPv","ZdaPv","ZdlPvSt11align_val_t","free","vm_deallocate","freeifaddrs","freeifaddrs2","objc_release"):
            pass
        elif name in ("malloc",):
            uc.reg_write(UC_ARM64_REG_X0, h_alloc(x0))
        elif name in ("calloc",):
            uc.reg_write(UC_ARM64_REG_X0, h_alloc(x0*x1))
        elif name == "realloc":
            r = h_alloc(x1); uc.reg_write(UC_ARM64_REG_X0, r)
        elif name in ("memset","memset_chk","bzero"):
            if name=="bzero": v,n=0,x1
            else: v,n=x1&0xFF,x2
            try: uc.mem_write(x0, bytes([v])*n)
            except: pass
            if name!="bzero": uc.reg_write(UC_ARM64_REG_X0, x0)
        elif name in ("memcpy","memcpy_chk","memmove","memmove_chk"):
            dst,src,n = x0,x1,x2
            try: uc.mem_write(dst, bytes(uc.mem_read(src,n)))
            except: pass
            uc.reg_write(UC_ARM64_REG_X0, x0)
        elif name == "memcmp":
            try:
                a=bytes(uc.mem_read(x0,x2)); b=bytes(uc.mem_read(x1,x2))
                uc.reg_write(UC_ARM64_REG_X0, (a>b)-(a<b))
            except: uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "strcmp":
            a=bytes(uc.mem_read(x0,256)).split(b"\x00")[0]; b=bytes(uc.mem_read(x1,256)).split(b"\x00")[0]
            uc.reg_write(UC_ARM64_REG_X0, (a>b)-(a<b) & 0xFFFFFFFFFFFFFFFF if a>=b else (-(1)))
        elif name == "strlen":
            n=0
            while bytes(uc.mem_read(x0+n,1))[0]!=0: n+=1
            uc.reg_write(UC_ARM64_REG_X0, n)
        elif name == "strncpy":
            n=x2; b=bytes(uc.mem_read(x1,n))
            uc.mem_write(x0, b+b"\x00"*(n-len(b)))
            uc.reg_write(UC_ARM64_REG_X0, x0)
        elif name in ("snprintf","vsnprintf","snprintf_chk"):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("stack_chk_fail","abort"):
            log.append("%s called"%name); uc.emu_stop(); return
        elif name in ("cxa_atexit","atexit"):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("clock_gettime","clock_gettime_nsec"):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("dlerror","dladdr","dlclose","dlerror"):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "dlopen":
            uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFD)  # RTLD_DEFAULT-ish
        elif name in ("dispatch_once",):
            # block at x1; skip (return without running) — set flag done
            try: uc.mem_write(x0, bytes([1]))
            except: pass
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("dispatch_sync","dispatch_after","dispatch_time","dispatch_get_global_queue","dispatch_queue_create"):
            uc.reg_write(UC_ARM64_REG_X0, 0x7E00A000)
        elif name in ("pthread_once","pthread_key_create","pthread_key_delete","pthread_setspecific",
                      "pthread_getspecific","pthread_attr_init","pthread_attr_destroy","pthread_attr_setdetachstate",
                      "pthread_create","pthread_cancel","pthread_equal","pthread_self","pthread_mach_thread_np",
                      "pthread_from_mach_thread_np","pthread_setname_np","pthread_atfork",
                      "pthread_rwlock_init","pthread_rwlock_destroy","pthread_rwlock_rdlock","pthread_rwlock_wrlock","pthread_rwlock_unlock"):
            if name=="pthread_self" or name=="pthread_mach_thread_np": uc.reg_write(UC_ARM64_REG_X0, 0x1000)
            elif name=="pthread_once":
                try: uc.mem_write(x0, bytes([1]))
                except: pass
            else: uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("task_threads","thread_get_state","thread_info","thread_suspend","thread_resume","thread_terminate","mach_thread_self"):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("dyld_register_add","dyld_register_remove"):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("vm_read_overwrite","connect","close","closedir","read","readdir","fopen","fopen2","fread","fread2","fread3","fwrite","fclose","feof","ferror","fileno","sysctl","sysctlbyname","backtrace"):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("CFRetain","CFRelease","Block_object_assign","Block_object_dispose"):
            if name=="CFRetain": uc.reg_write(UC_ARM64_REG_X0, x0)
            else: uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "cxa_guard_acquire":
            # return 1 = initialization needed (let caller run init block, then release)
            uc.reg_write(UC_ARM64_REG_X0, 1)
        elif name in ("cxa_guard_release","cxa_guard_abort"):
            # mark guard byte initialized so subsequent inline checks skip
            try: uc.mem_write(x0, bytes([1]))
            except: pass
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("cxa_begin_catch","cxa_end_catch","cxa_throw","cxa_free_exception"):
            if name=="cxa_begin_catch": uc.reg_write(UC_ARM64_REG_X0, x0)
            elif name=="cxa_throw": log.append("cxa_throw!"); uc.emu_stop(); return
            else: uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "objc_msgSend":
            # minimal: return 0
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name in ("objc_retain","objc_retainAutorelease","objc_retainAutoreleaseReturnValue","objc_retainAutoreleasedReturnValue","objc_retainBlock","object_getClass","class_getInstanceMethod","class_getSuperclass","method_getImplementation","method_getTypeEncoding","method_setImplementation","imp_implementationWithBlock","NSClassFromString","NSSelectorFromString","NSStringFromClass","NSHomeDirectory","NSGetUncaughtExceptionHandler","NSSetUncaughtExceptionHandler","SecCertificateCopyData","SecPolicyCreateSSL","SecTrustEvaluate","SecTrustEvaluateWithError","SecTrustGetCertificateAtIndex","SecTrustGetCertificateCount","SecTrustSetPolicies","CFDataGetBytePtr","CFDataGetLength","CFArrayCreate","CFArrayGetCount","CFDataCreate","CFDictionaryCreate","CFDictionaryCreateMutable","CFDictionaryGetValue","CFNotificationCenterGetDarwinNotifyCenter","CFNotificationCenterPostNotification","CFNumberCreate","atoi"):
            if name=="objc_retain" or name=="objc_retainAutoreleasedReturnValue" or name=="objc_retainAutoreleaseReturnValue": uc.reg_write(UC_ARM64_REG_X0, x0)
            else: uc.reg_write(UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, lr)
        return

def hook_mem(uc, access, addr, size, value, ud):
    if addr < 0x1000 or addr > 0x80000000:
        log.append("MEM bad @0x%x sz=%d acc=%d (pc=0x%x)"%(addr,size,access,last_pc[0]))
        return False
    try:
        uc.mem_map(addr & ~0x3FFF, 0x4000, UC_PROT_ALL); return True
    except Exception:
        return False

uc.hook_add(UC_HOOK_CODE, hook_code)
uc.hook_add(UC_HOOK_MEM_UNMAPPED, hook_mem)

uc.mem_write(BLOB_COPY, data[BLOB_VA:BLOB_VA+BLOB_LEN])
uc.mem_write(SPAN_ADDR, struct.pack("<QQ", BLOB_COPY, BLOB_LEN))
uc.reg_write(UC_ARM64_REG_X0, SPAN_ADDR)
v14_stack = STACK_TOP - 0x100
uc.reg_write(UC_ARM64_REG_X1, v14_stack)
uc.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x200)
uc.reg_write(UC_ARM64_REG_LR, RETURN_SENTINEL)
uc.reg_write(UC_ARM64_REG_X8, STACK_TOP - 0x300)

print("== emulating sub_37B6E0 ==")
try:
    uc.emu_start(VM_ENTRY, RETURN_SENTINEL, timeout=300*1000000, count=300_000_000)
except Exception as e:
    log.append("EXC: %s (pc=0x%x insn=%d)"%(e,last_pc[0],insn_count[0]))

print("insn:", insn_count[0], "last_pc: 0x%x"%last_pc[0])
print("pc_trace tail:", [hex(x) for x in pc_trace[-30:]])
from collections import Counter
cc = Counter(n for _,n in call_log)
print("import calls (top 25):")
for n,c in cc.most_common(25): print("  %-30s x%d"%(n,c))
for l in log[-20:]: print(l)

v14 = struct.unpack("<Q", uc.mem_read(v14_stack,8))[0]
print("\nv14 = 0x%x"%v14)
dec = bytes(uc.mem_read(BLOB_COPY, BLOB_LEN))
print("blob[0:64] after:", dec[:64].hex())
# look for plaintext
runs=[]
cur="";cs=0
for i,c in enumerate(dec):
    if 32<=c<127:
        if not cur:cs=i
        cur+=chr(c)
    else:
        if len(cur)>=5: runs.append((cs,cur))
        cur=""
if len(cur)>=5: runs.append((cs,cur))
print("plaintext runs >=5:", len(runs))
for cs,s in runs[:40]: print("  0x%x %r"%(cs,s))
if v14 < BLOB_LEN-72:
    cnt=struct.unpack_from("<I",dec,v14)[0]
    print("count@v14 =",cnt)
