# Detection Map

The 8 detection categories, their functions, methods, and responses.

All detection strings are XOR-0x55 encrypted (see
[decrypted_strings.md](decrypted_strings.md)); detection APIs are resolved
at runtime via `dlsym(handle=-3)`, so they have no static `BL` callers.

## Summary table

| # | Detection | Function | Method | On-detect response |
|---|-----------|----------|--------|--------------------|
| 1 | dylib injection (tweak blocklist) | `sub_529FC`, `sub_388214` | dyld enum + name match | deferred kill |
| 2 | Frida agent / server | `sub_529FC`, `sub_388214` | name match + path check | deferred kill |
| 3 | Jailbreak paths | loadShield sites | `fopen`/`openat`/`NSFileManager` existence | deferred kill |
| 4 | dyld image add/remove hook | callback via `_dyld_register_func_for_add_image`/`_remove_image` + `_dladdr` | enumerate images / return-address check | deferred kill |
| 5 | Anti-debug | `task_threads`/`thread_get_state`/`thread_suspend`/`backtrace`/`clock_gettime`; `EXC_ARM_DA_DEBUG` in `sub_2B035C` | debugger/thread-state probe | deferred kill |
| 6 | Cert pinning | `sub_11CE64` → `sub_11CA14` + `sub_11CB98` | `SecTrust` validate + pin match | reject (`cancelAuthenticationChallenge`) |
| 7 | File / code integrity | loadShield sites + `fopen`/`fread`/`fileno` | file read & verify | deferred kill |
| 8 | Anti-tamper asserts | `sub_94104` (788 xrefs) | runtime integrity asserts | C++ exception → terminate |

## loadShield detection call sites

The 8 sites in `+[ShieldLoader loadShield:]` @ `0x54bc` that invoke a
detection function after the `sub_3A0924` flag check:

`0x55b8`, `0x61bc`, `0x7090`, `0x7c98`, `0x88a4`, `0x9464`, `0xa114`,
`0xacc8`

Each follows the pattern:
```c
if (sub_3A0924(config) != 0) {
    run_detection_N();   // the BL immediately after the CBZ
}
```

## Decrypted detection strings

### Tweak / injection libraries (dyld image name-match)
`MobileSubstrate`, `RocketBootstrap`, `cynject`, `SubstrateLoader.dylib`,
`SSLKillSwitch`, `TweakInject.dylib`, `CydiaSubstrate`, `PreferenceLoader`,
`WeeLoader`, `libhooker`, `SubstrateInserter`, `SubstrateBootstrap`,
`Substitute`, `FridaGadget`, `frida`, `libcycript`, `dyld.bypass`

### Frida paths
`/usr/lib/frida/frida-agent.dylib`, `/usr/sbin/frida-server`

### Jailbreak paths (file existence)
`/System/Applications/Utilities/Console.app`,
`/System/Applications/Utilities/Terminal.app`, `/dev/fakevar`, `/.file`,
`/.jbroot`, `/usr/lib/systemhook`, `/usr/lib/roothideinit.dylib`,
`/usr/lib/roothidepatch.dylib`, `/Library/Caches`

### dlsym-resolved APIs (handle `-3` / `RTLD_DEFAULT`)
`_dyld_image_count`, `_dyld_get_image_name`, `openat`, `abort`, `exit`,
`_exit`, `read`, `fread`, `fopen`, `pthread_create`

## Detection surface from imports

Detection categories inferred from linked imports (strings are encrypted in
the VM, so the import table is the ground truth for *what can be checked*):

- **dylib inject**: `_dyld_register_func_for_add_image` / `_remove_image` +
  `_dladdr`
- **anti-debug**: `_task_threads`, `_thread_get_state`, `_thread_info`,
  `_thread_suspend`, `_thread_terminate`, `_mach_thread_self`,
  `_pthread_mach_thread_np`, `_pthread_from_mach_thread_np`, `_backtrace`,
  `_clock_gettime`
- **file / jailbreak**: `_fopen`/`_fread`/`_fclose`/`_fileno`, `_closedir`
  (→ opendir/readdir), `_NSHomeDirectory`, `NSFileManager`
- **network / phone-home**: `_socket`, `_connect`, `NSURLConnection`
- **response**: `_abort` (only OpenSSL `OPENSSL_die`), `_thread_terminate`
