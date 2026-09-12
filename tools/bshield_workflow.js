/* Historical orchestration template, not an audited description of the binary.
 * The instance ID is stale and the original prompts contain assumptions now
 * corrected in docs/repository-audit.md (VM, crypto, monitor roles).
 * Retained for provenance; this audit did not execute the workflow.
 */
export const meta = {
  name: 'bshield-functional-map',
  description: 'Reverse the bshield ARM64 iOS protection library into a full functional map via parallel IDA-MCP subagents',
  phases: [
    { title: 'Map', detail: '7 finders map subsystems in parallel via IDA MCP (instance pp32)' },
    { title: 'Synthesize', detail: 'one agent assembles findings into a functional map + architecture' },
  ],
}

const INSTANCE = 'pp32'

const FINDINGS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['subsystem', 'summary', 'functions', 'call_flow', 'confidence'],
  properties: {
    subsystem: { type: 'string' },
    summary: { type: 'string', description: '2-4 paragraph plain-text summary of what this subsystem does' },
    functions: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['addr', 'role'],
        properties: {
          addr: { type: 'string', description: 'hex address, e.g. 0x529fc' },
          name: { type: 'string' },
          role: { type: 'string', description: 'what this function does in the subsystem' },
        },
      },
    },
    key_strings: { type: 'array', items: { type: 'string' }, description: 'notable strings/selectors and their addresses' },
    data_structures: { type: 'array', items: { type: 'string' }, description: 'global buffers, tables, vtables, opcode tables with addresses' },
    call_flow: { type: 'string', description: 'how control enters and moves through this subsystem, with addresses' },
    techniques: { type: 'array', items: { type: 'string' }, description: 'obfuscation/anti-analysis techniques observed (VM, CFF, inlining, etc.)' },
    open_questions: { type: 'array', items: { type: 'string' } },
    confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
  },
}

const COMMON = `You are reversing the "bshield" binary — an ARM64 Mach-O iOS app-protection / anti-tamper library loaded as a dynamic library. IDA Pro is connected via the ida-multi-mcp MCP server with instance_id "${INSTANCE}". Use the mcp__ida-multi-mcp__* tools (survey_binary, analyze_function, analyze_batch, decompile, callees, xrefs_to, xrefs_from, find, find_regex, get_bytes, get_string, func_profile, callgraph, trace_data_flow, list_funcs, py_eval). IDA runs on a single thread — avoid bulk operations; prefer analyze_batch with a few addresses at a time, and targeted decompile calls. Do NOT rename/comment — this is read-only mapping.

Binary facts: 13880 functions (mostly stripped/unnamed). ObjC class ShieldLoader is the entry point. +[ShieldLoader initShield] IMP=0x52a8, +[ShieldLoader loadShield:] IMP=0x54bc. mod_init constructor InitFunc_0=0x3d0d6c. Giant functions likely a VM interpreter: 0x388214 (98KB, complexity 1080), 0x529FC (88KB, complexity 1089, 0 callers→entered indirectly), 0x37B6E0 (52KB), 0x404e8 (44KB). Obfuscated selectors present: "Function5", "Function3:inClass:Function7:mode:key:". Imports include thread/task APIs (pthread, thread_suspend/resume/terminate, task_threads, thread_get_state), _dyld_register_func_for_add_image/remove_image, dlopen/dlsym/dladdr, NSURLConnection/NSURLSession cert-challenge selectors, NSHomeDirectory/NSFileManager. No CryptoKit/CommonCrypto imports → crypto is inlined.

Return raw structured data — your final output IS the return value, not a human message.`

const FINDERS = [
  {
    key: 'bootstrap',
    prompt: `${COMMON}

SUBSYSTEM: Entry & bootstrap.
Map how bshield initializes. Start at +[ShieldLoader initShield] (0x52a8) and +[ShieldLoader loadShield:] (0x54bc), and the __mod_init_func constructor InitFunc_0 (0x3d0d6c). Determine: what runs at library load (constructor) vs what runs when the host app calls initShield/loadShield:. Trace the immediate call graph (use callgraph with max_depth 2-3 from each root, and analyze_batch on the roots). Identify the order of operations: setup of globals, registration of dyld image callbacks, thread spawns, ObjC class registration. Note what argument loadShield: takes and how it's used. Report the bootstrap sequence as call_flow.`,
  },
  {
    key: 'vm',
    prompt: `${COMMON}

SUBSYSTEM: VM / bytecode interpreter core.
Investigate the giant control-flow-flattened functions: 0x388214, 0x529FC, 0x37B6E0, 0x404e8 (and 0x6b17c/0x320c0/0xb61e0/0x3c2e58 which share size/complexity — possible duplicated VM variants). Determine whether these are a bytecode virtual machine. Look for: an opcode dispatch loop (switch/table jump), an opcode/handler table in __const or __data, a program counter / context structure, bytecode blob(s) in __const/__data. Use analyze_function on each (note: very large — read the summary first), xrefs_to to find how they're entered, and get_bytes on candidate handler tables. Identify the VM context struct layout if possible. Report opcode-table addresses and the dispatch mechanism as data_structures/call_flow.`,
  },
  {
    key: 'antidebug',
    prompt: `${COMMON}

SUBSYSTEM: Anti-debug / anti-tamper / jailbreak detection.
Find routines that detect or react to debuggers, hooks, tampering, and jailbreak. Search for uses of: task_threads, thread_get_state, thread_suspend/resume/terminate, mach_thread_self, ptrace (via syscalls), sysctl (P_TRACED), dlopen/dladdr/dlsym (dylib injection checks), _dyld_register_func_for_add_image/remove_image (image-load hooks — find the registered callbacks and what they check), getenv, fork, stat/access on jailbreak paths, /Library/MobileSubstrate, /usr/sbin/sshd, /Applications/Cydia. Use find/find_regex for strings like "debug", "ptrace", "tracerpid", "cydia", "substrate", "jailbreak", "frida", "fishhook". Use xrefs_to on the imported symbols' GOT entries to find calling functions. For each detection routine, note what it checks and what it does on detection (crash, exit, report, tamper response). Report as functions + call_flow.`,
  },
  {
    key: 'crypto',
    prompt: `${COMMON}

SUBSYSTEM: Crypto & secrets.
No crypto framework imports → crypto is statically inlined or custom. Find: AES (S-box / T-tables / Rijndael constants 0x63, 0x01000000), SHA (init constants 0x67452301 etc.), MD5 (0x67452301 0xefcdab89), HMAC, RC4 KSA, ChaCha (expand 32-byte k / "expand 16-byte k"), curve25519, base64 tables, XOR/RC4 deobfuscation loops. Use find_regex for "-----BEGIN", "aes", "sha", "hmac", "rc4", "key", "secret", "token", "salt", and any embedded PEM/cert/key blobs. The obfuscated selector "Function3:inClass:Function7:mode:key:" looks like a crypto dispatch API — find its IMP (search selrefs / __objc_methname) and decompile the implementor. Look for hardcoded keys/IVs/salts in __const and __data (printable or high-entropy byte runs). Use get_bytes on suspected tables to confirm constants. Report algorithms, key material (with addresses), and the crypto API surface.`,
  },
  {
    key: 'network',
    prompt: `${COMMON}

SUBSYSTEM: Network & comms / cert pinning.
Map networking: NSURLConnection and NSURLSession challenge handlers. Find IMPs for selectors "connection:willSendRequestForAuthenticationChallenge:", "URLSession:didReceiveChallenge:completionHandler:", "URLSession:task:didReceiveChallenge:completionHandler:", and "protectionSpace" / NSURLAuthenticationMethodServerTrust usage. Determine the cert-pinning logic (SPKI hash compare, pinned hostnames, hardcoded cert data). Find where requests are built (NSMutableURLRequest, NSURL) and any hardcoded URLs/hostnames/endpoints — use find_regex for "http", "https", "://", hostnames, "/api/". Look for _connect/_socket usage (raw socket C2?). Determine: is data exfiltrated, is there a C2 server, what is sent (device fingerprint, detection results, telemetry). Report endpoints, pinning mechanism, and request construction as functions + key_strings.`,
  },
  {
    key: 'objc',
    prompt: `${COMMON}

SUBSYSTEM: ObjC runtime manipulation.
bshield uses obfuscated selectors ("Function5", "Function3:inClass:Function7:mode:key:", "class") and likely swizzles/method-exchanges host app classes. Find uses of objc_msgSend variants, class_addMethod, method_exchangeImplementations, class_replaceMethod, objc_getClass, objc_allocateClassPair, class_registerName, object_setClass, sel_registerName. Determine what classes/methods bshield registers or swizzles and why (hook protection, method guarding, hiding). Find the IMP for "Function3:inClass:Function7:mode:key:" and "Function5" (walk __objc_methname / __objc_selrefs / search selrefs). Decompile their implementors to understand the obfuscated message interface. Use find_regex on __objc_methname for "Function". Report the swizzle/registration map and the obfuscated-selector contract as functions + call_flow.`,
  },
  {
    key: 'persistence',
    prompt: `${COMMON}

SUBSYSTEM: Persistence, file I/O, and environment fingerprint.
Map disk and device interaction: NSHomeDirectory, NSHomeDirectoryForUser, NSTemporaryDirectory, NSFileManager (attributesOfItemAtPath, fileExistsAtPath, createDirectoryAtPath), fopen/fread/fwrite/fclose, _dyld_image_count/_dyld_get_image_name (enumerate loaded images), NSProcessInfo, currentDevice (model, systemVersion, identifierForVendor), sysctl, uname. Determine what files bshield reads/writes (configs, caches, state, dropped payloads), what environment it fingerprints (device model, OS, jailbreak artifacts, app bundle id), and whether it persists across launches. Use find_regex for ".plist", ".dat", ".bin", ".db", "Library/", "Documents/", file path fragments. Use xrefs_to on _fopen/_fread/_NSHomeDirectory GOT entries. Report paths, file formats, and fingerprint data as functions + key_strings.`,
  },
]

phase('Map')
const findings = await parallel(FINDERS.map(f => () =>
  agent(f.prompt, { label: `map:${f.key}`, phase: 'Map', schema: FINDINGS_SCHEMA, effort: 'high' })
    .then(r => ({ ...r, key: f.key }))
    .catch(() => null)
))

const mapped = findings.filter(Boolean)
log(`Mapped ${mapped.length}/${FINDERS.length} subsystems: ${mapped.map(m => `${m.key}(${m.confidence})`).join(', ')}`)

phase('Synthesize')
const synthPrompt = `${COMMON}

You are the synthesizer. Below are structured findings from 7 parallel finders, each mapping a subsystem of bshield. Produce a comprehensive, coherent FUNCTIONAL MAP of the entire bshield protection library: its architecture, bootstrap flow, the VM and what it protects, anti-debug/anti-tamper posture, crypto and any secrets, network/C2, ObjC runtime manipulation, and persistence. Identify how the subsystems connect (e.g. does the VM dispatch the anti-debug checks? does the network layer exfiltrate detection results?). Call out the overall protection architecture and design. Note the highest-value open questions. Write the map as clear markdown with section headers and addresses for every claim. Keep it technical and concrete.

FINDINGS JSON:
${JSON.stringify(mapped, null, 2)}`

const report = await agent(synthPrompt, { label: 'synthesize', phase: 'Synthesize', effort: 'high' })

return { subsystems: mapped, report }
