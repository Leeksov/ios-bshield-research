"""
bshield heuristic CFF explorer for IDA Pro 9.4+.

Historical local-block analysis: this is not a verified full CFG rewrite.
It can miss shared tails and does not provide a sound whole-function register
or stack-alias model. Prefer Unslopper for the validated BShield CFF corpus.

OLLVM-style CFF pattern found in bshield:
  - 64-bit "state" var on stack (e.g. var_58 @ SP+0x18)
  - entry:  MOV X8, #ENTRY_CONST ; STR X8, [state_slot] ; B dispatcher
  - dispatcher is split across a CHAIN of compare-blocks, each doing one
        MOV Xwork,#C-or-LDR work ; MOV Xr,#CONST ; SUBS Xwork,Xwork,Xr ; B.EQ handler
        ; B next_compare_block
    so state-const -> handler mapping is gathered by scanning ALL blocks and
    keeping only the SUBS whose first source operand == work_reg.
  - handler: <body> ; MOV X8, #NEXT_CONST ; STR X8, [state_slot] ; B dispatcher
      next-state may be conditional via CSEL Rd, Rn, Rm, cond  (two outcomes)
  - exit handler ends in RET (no next state)

Output per function:
  dispatcher ea, state_slot stack offset, work_reg, entry_state, and a table
  state -> {handler_ea, next_states[], ends_ret, conditional, BL calls[]}.

Usage inside IDA:
    import cff_deobfuscator
    print(cff_deobfuscator.run([0x28F444, 0x11970]))
  or to annotate IDA database with per-handler comments:
    cff_deobfuscator.run([0x28F444, 0x11970], annotate_db=True)
"""

import ida_funcs, ida_gdl, idc, ida_ua, idaapi

MASK64 = 0xFFFFFFFFFFFFFFFF


def _ops(ea):
    ins = ida_ua.insn_t()
    if ida_ua.decode_insn(ins, ea) == 0:
        return None, ""
    return ins, ida_ua.print_insn_mnem(ea)


def _reg(ea, n):
    """Register name of operand n (clean, no color tags) or ''."""
    ins, _ = _ops(ea)
    if ins is None:
        return ""
    if ins.ops[n].type == 1:  # o_reg
        return idc.print_operand(ea, n)
    return ""


def _imm(ea, n):
    """Immediate value of operand n (masked to 64-bit unsigned) or None."""
    ins, _ = _ops(ea)
    if ins is None:
        return None
    op = ins.ops[n]
    if op.type == 5:  # o_imm
        return op.value & MASK64
    return None


def _mem(ea, n):
    """For [Xn, #disp] memory operand: (operand_str, disp) or None."""
    ins, _ = _ops(ea)
    if ins is None:
        return None
    op = ins.ops[n]
    if op.type == 4:  # o_displ
        return (idc.print_operand(ea, n), op.addr & MASK64)
    return None


def _iter_insns(start, end):
    ea = start
    while ea < end and ea != idaapi.BADADDR:
        yield ea
        nxt = idc.next_head(ea, end)
        if nxt == idaapi.BADADDR or nxt <= ea:
            break
        ea = nxt


# ---------------------------------------------------------------------------
# Block-level helpers
# ---------------------------------------------------------------------------

def find_dispatcher(func):
    """Dispatcher = basic block with the most predecessors."""
    fc = ida_gdl.FlowChart(func, flags=ida_gdl.FC_PREDS)
    blocks = list(fc)
    best, best_n = None, -1
    for b in blocks:
        try:
            p = list(b.preds())
        except Exception:
            p = []
        if len(p) > best_n:
            best_n, best = len(p), b
    return best, blocks


def dispatcher_state_slot(disp):
    """First LDR Xdst,[base,#disp] in dispatcher -> (state_slot_disp, work_reg)."""
    for ea in _iter_insns(disp.start_ea, disp.end_ea):
        _, m = _ops(ea)
        if m == "LDR":
            d = _reg(ea, 0)
            mem = _mem(ea, 1)
            if d and mem:
                return mem[1], d
    return None, None


def parse_state_map(blocks, work_reg):
    """Scan ALL blocks; collect state_const -> handler_ea from the compare pattern
    `MOV Xr,#CONST ; SUBS Xwork,Xs,Xr ; B.EQ handler` (SUBS using work_reg)."""
    res = {}
    for b in blocks:
        rv, lc, has_work = {}, None, False
        for ea in _iter_insns(b.start_ea, b.end_ea):
            _, m = _ops(ea)
            if m == "MOV":
                r, v = _reg(ea, 0), _imm(ea, 1)
                if r and v is not None:
                    rv[r] = v
            elif m == "SUBS":
                op1, r2 = _reg(ea, 1), _reg(ea, 2)
                if op1 == work_reg:
                    has_work = True
                    if r2 in rv:
                        lc = rv[r2]
            elif m == "B.EQ":
                t = idc.get_operand_value(ea, 0)
                if has_work and lc is not None and t != idaapi.BADADDR:
                    res[lc] = t
                    lc = None
    return res


def parse_handler(start, end, state_slot):
    """Walk a handler [start,end). Track MOV reg->const and CSEL reg->{consts}.
    On STR Xr,[*,#state_slot] capture next-state(s). Also collect BL targets."""
    rv, rm, ns, calls = {}, {}, [], []
    ret = False
    for ea in _iter_insns(start, end):
        _, m = _ops(ea)
        if m == "MOV":
            r, v = _reg(ea, 0), _imm(ea, 1)
            if r and v is not None:
                rv[r] = v
                rm.pop(r, None)
        elif m == "CSEL":
            rd, rn, rmm = _reg(ea, 0), _reg(ea, 1), _reg(ea, 2)
            poss = []
            for rr in (rn, rmm):
                if rr in rv:
                    poss.append(rv[rr])
                elif rr in rm:
                    poss.extend(rm[rr])
            if rd:
                rm[rd] = list(dict.fromkeys(poss))
                rv.pop(rd, None)
        elif m == "STR":
            r = _reg(ea, 0)
            mem = _mem(ea, 1)
            if r and mem and mem[1] == state_slot:
                if r in rm:
                    ns.extend(rm[r])
                elif r in rv:
                    ns.append(rv[r])
        elif m == "BL":
            calls.append(idc.get_operand_value(ea, 0))
        elif m == "RET":
            ret = True
    seen, out = set(), []
    for v in ns:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out, ret, calls


# ---------------------------------------------------------------------------
# Top-level analyze
# ---------------------------------------------------------------------------

def analyze_cff(func_ea):
    """Return dict describing the CFF function, or None if not CFF."""
    func = ida_funcs.get_func(func_ea)
    if not func:
        return None
    disp, blocks = find_dispatcher(func)
    if disp is None:
        return None
    state_slot, work_reg = dispatcher_state_slot(disp)
    if state_slot is None:
        return None
    state2handler = parse_state_map(blocks, work_reg)
    if len(state2handler) < 3:
        return None  # not a flattened dispatcher
    blk_by_ea = {b.start_ea: b for b in blocks}

    # entry block = no preds, not the dispatcher
    entry_block = None
    for b in blocks:
        try:
            p = list(b.preds())
        except Exception:
            p = []
        if len(p) == 0 and b.start_ea != disp.start_ea:
            entry_block = b
            break
    entry_state = None
    if entry_block:
        ns, _, _ = parse_handler(entry_block.start_ea, entry_block.end_ea, state_slot)
        if ns:
            entry_state = ns[0]

    states = {}
    for sc, hea in state2handler.items():
        hb = blk_by_ea.get(hea)
        if hb is None:
            for b in blocks:
                if b.start_ea <= hea < b.end_ea:
                    hb = b
                    break
        if hb is None:
            states[sc] = (hea, [], False, [])
            continue
        ns, ret, calls = parse_handler(hea, hb.end_ea, state_slot)
        states[sc] = (hea, ns, ret, calls)

    return {
        'func': func_ea,
        'dispatcher': disp.start_ea,
        'state_slot': state_slot,
        'work_reg': work_reg,
        'entry_state': entry_state,
        'n_states': len(states),
        'states': states,
    }


def linearize(graph, max_depth=4096):
    """DFS from entry_state following unconditional single next-states.
    Stops at RET or a conditional branch (returns the alternatives)."""
    path, seen, cur, branches, depth = [], set(), graph['entry_state'], [], 0
    while (cur is not None and cur in graph['states']
           and cur not in seen and depth < max_depth):
        seen.add(cur)
        h, ns, ret, calls = graph['states'][cur]
        path.append((cur, h, ret, len(ns) > 1, ns, calls))
        depth += 1
        if ret:
            break
        if len(ns) != 1:
            branches.append((cur, ns))
            break
        cur = ns[0] if ns else None
    return path, branches


# ---------------------------------------------------------------------------
# Annotation
# ---------------------------------------------------------------------------

def annotate(graph):
    for sc, (h, ns, ret, calls) in graph['states'].items():
        nxt = ", ".join("0x%016X" % n for n in ns) or ("RET" if ret else "?")
        cmt = "Heuristic CFF state 0x%016X @ handler; next=%s%s" % (
            sc, nxt, " [cond]" if len(ns) > 1 else "")
        existing = idc.get_cmt(h, 0) or ''
        if cmt not in existing.splitlines():
            idc.set_cmt(h, (existing + '\n' + cmt).strip(), 0)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def format_report(graph):
    L = []
    L.append("=== 0x%X : disp=0x%X state_slot=%s work_reg=%s entry=%s states=%d ===" % (
        graph['func'], graph['dispatcher'],
        hex(graph['state_slot']) if graph['state_slot'] is not None else "?",
        graph['work_reg'],
        ("0x%016X" % graph['entry_state']) if graph['entry_state'] is not None else "?",
        graph['n_states']))
    for sc in sorted(graph['states'].keys(), key=lambda x: x & MASK64):
        h, ns, ret, calls = graph['states'][sc]
        nxt = ", ".join("0x%016X" % n for n in ns)
        if not nxt:
            nxt = "RET" if ret else "?"
        cl = ",".join("0x%X" % c for c in calls)
        L.append("  0x%016X h=0x%-8X ret=%s cond=%s next=%-40s calls=%s" % (
            sc, h, 'Y' if ret else '-', 'Y' if len(ns) > 1 else '-', nxt, cl))
    path, branches = linearize(graph)
    L.append("")
    L.append("linearized (entry -> first conditional/ret):")
    for i, (sc, h, ret, cond, ns, calls) in enumerate(path):
        L.append("  %2d. 0x%016X @ 0x%-8X%s%s  calls=%s" % (
            i, sc, h, "  RET" if ret else "",
            "  COND->" + ",".join("0x%016X" % n for n in ns) if cond else "",
            ",".join("0x%X" % c for c in calls)))
    return "\n".join(L)


def run(func_eas, annotate_db=False):
    reports = []
    for ea in func_eas:
        g = analyze_cff(ea)
        if g is None:
            reports.append("=== 0x%X : no supported CFF pattern recognized ===" % ea)
            continue
        if annotate_db:
            annotate(g)
        reports.append(format_report(g))
    return "\n\n".join(reports)


# Historical candidate functions (not all are CFF)
DEFAULT_TARGETS = [
    0x28F444,   # response armer (deferred-kill dispatcher)
    0x11970,    # std::string helper; not ChaCha
    0x54bc,     # +[ShieldLoader loadShield:] orchestrator (26KB, CFF)
    0x529FC,    # native envelope / environment-check giant
    0x388214,   # native envelope / environment-check giant (twin)
    0x2A233C,   # crash-handler thread cleanup
    0x2A15A4,   # crash-handler / exception-port installer
]

if __name__ == "__main__":
    print(run(DEFAULT_TARGETS, annotate_db=False))
