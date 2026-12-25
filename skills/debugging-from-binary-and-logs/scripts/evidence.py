#!/usr/bin/env python3
"""Extract debugging evidence from an x86-64 ELF and its log. Never reads source code.

Limits: needs symbols and a non-PIE build with constants passed as immediates (typically -O0).
Inlining, PIE, ARM and stripped binaries are not supported; use objdump/gdb by hand for those.
Constant arguments are tracked linearly between calls and can be wrong across branches.
"""
import argparse, os, re, subprocess, sys, tempfile
from collections import Counter

ARGS = {'edi':0,'rdi':0,'esi':1,'rsi':1,'edx':2,'rdx':2,'ecx':3,'rcx':3}
def sh(*c): return subprocess.run(c, capture_output=True, text=True, check=True, errors='replace').stdout
def short(s): return s.split('(')[0]

def static(path):
    raw = open(path, 'rb').read()
    if raw[:4] != b'\x7fELF' or raw[18] != 62: sys.exit(f'{path}: not an x86-64 ELF')
    if raw[16] != 2: sys.exit(f'{path}: PIE build, not supported by this script')
    secs = [tuple(int(x,16) for x in m.groups()) for m in re.finditer(
        r'\] (?:\.rodata|\.data\.rel\.ro)\s+\S+\s+(\w+) (\w+) (\w+)', sh('readelf','-SW',path))]
    def at(a, n):
        for v,o,s in secs:
            if v <= a < v+s: return raw[o+a-v:o+a-v+n]
        return b''
    def cstr(a):
        b = at(a, 400).split(b'\0')[0]
        return b.decode() if len(b) > 2 and all(32 <= c < 127 for c in b) else None
    funcs, vt = {}, []
    for l in sh('nm','-CS',path).splitlines():
        if m := re.match(r'(\w+) (\w+) (\w) (.*)', l):
            if m[3] in 'TtWw': funcs[int(m[1],16)] = short(m[4])
            if m[4].startswith('vtable for'): vt.append((int(m[1],16), int(m[2],16)))
    if not funcs: sys.exit(f'{path}: no function symbols (stripped?)')
    virt = {funcs[p] for a,n in vt for i in range(16,n,8)
            if (p := int.from_bytes(at(a+i,8),'little')) in funcs}
    calls, regs, strs, consts, ind = set(), [], {}, [], []
    cur, args = None, {}
    for l in sh('objdump','-dC','--no-show-raw-insn','-j','.text',path).splitlines():
        if m := re.match(r'\w+ <(.*)>:$', l): cur, args = short(m[1]), {}; continue
        m = re.match(r'\s*(\w+):\s+(.*)', l)
        if not m or not cur or cur.startswith('_'): continue
        ins = m[2]
        if i := re.match(r'mov\w*\s+\$0x(\w+),%(\w+)', ins):
            v = int(i[1],16); s = cstr(v)
            if s: strs.setdefault(s, set()).add(cur)
            if i[2] in ARGS: args[ARGS[i[2]]] = ('fn',funcs[v]) if v in funcs else ('str',s) if s else ('int',v)
        if c := re.match(r'call\s+(\w+) <', ins):
            if t := funcs.get(int(c[1],16)):
                calls.add((cur,t))
                show = ', '.join(repr(v) if k == 'str' else str(v) for _,(k,v) in sorted(args.items()))
                kinds = {k for k,_ in args.values()}
                if 'fn' in kinds: regs.append((cur, t, show, [v for k,v in args.values() if k == 'fn']))
                elif 'str' in kinds: consts.append((cur, t, show))
            args = {}
        elif re.match(r'call\s+\*', ins): ind.append((int(m[1],16), cur)); args = {}
    if not strs: sys.exit(f'{path}: no string references found; this build style is not supported')
    return dict(calls=calls, regs=regs, strs=strs, consts=consts, ind=ind, virt=virt, funcs=funcs)

def trace(path, st, timeout):
    """Observe the target of every indirect call by stepping into it under gdb."""
    if not st['ind']: return Counter()
    code = f"""
import gdb
gdb.execute('set debuginfod enabled off')
for a in {[a for a,_ in st['ind']]}: gdb.Breakpoint(f'*{{a:#x}}')
gdb.execute('run >/dev/null 2>&1', to_string=True)
while gdb.selected_inferior().pid:
    pc = lambda: int(gdb.parse_and_eval('(unsigned long)$pc'))
    a = pc(); gdb.execute('stepi', to_string=True); print(f'EDGE {{a:x}} {{pc():x}}', flush=True)
    gdb.execute('continue', to_string=True)
"""
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d,'t.py'); open(f,'w').write(code)
        try: out = subprocess.run(['gdb','-q','-batch','-x',f,os.path.abspath(path)],
                                  capture_output=True, text=True, timeout=timeout).stdout
        except subprocess.TimeoutExpired as e:
            print(f'  NOTE trace stopped after {timeout}s; partial'); out = (e.stdout or b'').decode()
    site = dict(st['ind'])
    c = Counter((site[int(a,16)], st['funcs'].get(int(p,16),'?'))
                for a,p in re.findall(r'EDGE (\w+) (\w+)', out) if int(a,16) in site)
    if not c: sys.exit('trace captured nothing: check that the binary runs here. This is not evidence.')
    return c

def anchors(log, st):
    pats = []
    for f,fn in st['strs'].items():
        rx = ''.join('%' if p == '%%' else r'.+?' if p.startswith('%') else re.escape(p)
                     for p in re.split(r'(%%|%[-+ #0]*\d*(?:\.\d+)?[hlz]*[a-zA-Z])', f))
        pats.append((len(f), re.compile(rx + r'\s*$'), '/'.join(sorted(fn))))
    pats.sort(key=lambda p: -p[0])
    for line in open(log, errors='replace').read().splitlines():
        yield line, next((fn for _,rx,fn in pats if rx.search(line)), 'UNMATCHED')

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--bin', required=True); p.add_argument('--log', required=True)
    p.add_argument('--good'); p.add_argument('--good-log')
    p.add_argument('--trace', action='store_true', help='EXECUTE the binaries under gdb')
    p.add_argument('--timeout', type=int, default=60)
    o = p.parse_args()
    B = static(o.bin); G = static(o.good) if o.good else None
    A = list(anchors(o.log, B))
    print('== ANCHORS (log line -> function)')
    for l,f in A: print(f'  {f:20} {l}')
    seen = {f for _,f in A}
    print('== LOG STRINGS IN BINARY THAT NEVER APPEAR IN THIS LOG')
    for s,fn in B['strs'].items():
        if ' ' in s and not any(re.search(re.escape(re.split('%',s)[0]), l) for l,_ in A): print(f'  {"/".join(sorted(fn)):20} {s}')
    print('== EDGES')
    for a,b in sorted(B['calls']): print(f'  [certain]    {a} -> {b}')
    for a,t,s,_ in B['regs']: print(f'  [registered] {a}: {t}({s})')
    cand = sorted(B['virt'] | {f for r in B['regs'] for f in r[3]})
    for c in sorted({c for _,c in B['ind']}): print(f'  [candidate]  {c} -> {{{", ".join(cand)}}}')
    tB = trace(o.bin, B, o.timeout) if o.trace else None
    if tB is not None:
        for (a,b),n in sorted(tB.items()): print(f'  [observed]   {a} -> {b} x{n}')
        never = [f for f in cand if f not in {b for _,b in tB}]
        print('  not observed in this run:', ', '.join(never) or 'none')
    print('== CALLS WITH CONSTANT STRINGS (compare names that should match)')
    for a,t,s in B['consts']:
        if not re.search(r"'[^']* [^']*'", s): print(f'  {a}: {t}({s})')
    if G:
        print('== BASELINE DIFF (- only in good, + only in bad)')
        def diff(name, g, b):
            for x in sorted(set(g)-set(b)): print(f'  - {name}: {x}')
            for x in sorted(set(b)-set(g)): print(f'  + {name}: {x}')
        reg = lambda s: [f'{a}: {t}({x})' for a,t,x,_ in s['regs']]
        con = lambda s: [f'{a}: {t}({x})' for a,t,x in s['consts']]
        diff('certain', map(' -> '.join, G['calls']), map(' -> '.join, B['calls']))
        diff('registered', reg(G), reg(B)); diff('string call', con(G), con(B))
        if o.good_log: diff('logged by', {f for _,f in anchors(o.good_log, G)}, seen)
        if o.trace: diff('observed', map(' -> '.join, trace(o.good, G, o.timeout)), map(' -> '.join, tB))
main()
