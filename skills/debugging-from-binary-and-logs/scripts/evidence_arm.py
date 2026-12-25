#!/usr/bin/env python3
"""List every lg2 log call in a stripped 32-bit ARM OpenBMC binary, and map journal text to it.

  evidence_arm.py BIN                         list log sites: level, file:line, function, message
  evidence_arm.py BIN --journal J.json        map entries of `journalctl -o json` by MESSAGE text
  evidence_arm.py BIN LIB.so... --journal J.json   also search libraries the program loads
  evidence_arm.py BIN --journal J.json --score   also compare with the journal's own CODE_* fields

No symbols are needed: lg2 keeps std::source_location and the format string in the binary.
Needs capstone and pyelftools. ARM mode only (no Thumb, no AArch64). Calls whose arguments
cannot be resolved are counted and reported, never guessed. Logs not made through lg2 are not covered.
"""
import argparse, bisect, json, os, re, struct, sys
from collections import Counter
import capstone
from elftools.elf.elffile import ELFFile

LEVEL = ['emerg','alert','crit','err','warning','notice','info','debug']
REG = {**{f'r{i}':i for i in range(13)}, 'sb':9, 'sl':10, 'fp':11, 'ip':12, 'sp':13, 'lr':14, 'pc':15}

class Image:
    def __init__(s, path):
        s.e = e = ELFFile(open(path,'rb'))
        if e['e_machine'] != 'EM_ARM': sys.exit(f'{path}: not a 32-bit ARM ELF')
        s.secs = [(x['sh_addr'], x['sh_size'], x.data()) for x in e.iter_sections()
                  if x['sh_addr'] and x['sh_type'] != 'SHT_NOBITS']
        dyn = e.get_section_by_name('.dynsym')
        s.got = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
                 for n in ('.rel.plt','.rel.dyn') if (x := e.get_section_by_name(n)) for r in x.iter_relocations()
                 if r['r_info_sym']}
        s.plt = s._plt()
        x = e.get_section_by_name('.ARM.exidx'); s.starts = []
        if x:
            for i in range(0, x['sh_size'], 8):
                w = struct.unpack_from('<I', x.data(), i)[0] & 0x7fffffff
                s.starts.append((x['sh_addr'] + i + (w - (1<<31) if w & 1<<30 else w)) & 0xffffffff)
            s.starts.sort()
    def at(s, a, n):
        for v,z,d in s.secs:
            if v <= a < v+z: return d[a-v:a-v+n]
        return b''
    def word(s, a):
        b = s.at(a,4); return struct.unpack('<I',b)[0] if len(b) == 4 else None
    def cstr(s, a):
        b = s.at(a,2000).split(b'\0')[0]
        return b.decode() if b and all(9 <= c < 127 for c in b) else None
    def loc(s, a):
        b = s.at(a,16)
        if len(b) < 16: return None
        f,fn,line,_ = struct.unpack('<4I', b); f, fn = s.cstr(f), s.cstr(fn)
        return (f, line, fn) if f and fn and re.search(r'\.[ch](pp|xx|c)?$', f) else None
    def disasm(s, name):
        x = s.e.get_section_by_name(name); md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        md.skipdata = True
        return md.disasm_lite(x.data(), x['sh_addr']) if x else ()
    def _plt(s):
        """Decode stubs: add ip,pc,#a / add ip,ip,#b / ldr pc,[ip,#c]!"""
        out, first, v = {}, None, 0
        num = lambda t: (lambda n: (n[0] if len(n) == 1 else ((n[0] >> n[1]) | (n[0] << (32-n[1]))) & 0xffffffff))(
            [int(k,0) for k in re.findall(r'#(-?\w+)', t)] or [0])
        for a,_,m,o in s.disasm('.plt'):
            if m in ('add','adr') and o.startswith('ip, ') and ('pc' in o or m == 'adr'): first, v = a, a+8+num(o)
            elif m == 'add' and o.startswith('ip, ip') and first: v += num(o)
            elif m == 'ldr' and o.startswith('pc, [ip') and first:
                if (g := v + num(o)) in s.got: out[first] = s.got[g]
                first = None
        return out
    def func(s, a):
        i = bisect.bisect_right(s.starts, a) - 1; return s.starts[i] if i >= 0 else None

COND = 'eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le'
BRANCH = re.compile(rf'(b|bl)({COND})?$')

class Tracker:
    """Constant propagation over registers and stack slots, one function at a time.

    A value is an int, or ('sp', k) for the stack address k bytes from the function's entry sp.
    ('arg', n) is the function's own n-th argument, used to see through small logging wrappers.
    Slots are keys ('sp', k). Pass 1 records every store so that pass 2 can resolve slots in code
    reached only through exceptions (catch blocks), when all stores to a slot agree.
    """
    def __init__(s, im):
        s.im, s.code = im, list(im.disasm('.text')); s.stores, s.frame = {}, {}
        s.saved, s.wrap = {}, {}
        s.run(False); s.run(True); s.sites, s.bad = s.run(True)   # second pass finds wrappers

    def run(s, final):
        im, sites, bad = s.im, [], []; s.partial = []
        R, pending, live, fn, starts = {}, {}, True, None, set(im.starts)
        def join(a, b): return {k:v for k,v in a.items() if b.get(k) == v}
        def off(b, n):
            return (('sp', b[1]+n) if b[0] == 'sp' else None) if isinstance(b,tuple) else (b+n) & 0xffffffff if b is not None else None
        def store(slot, v):
            if not isinstance(slot, tuple) or slot[0] != 'sp': return
            R.pop(slot,None)
            if v is not None: R[slot] = v
            if not final: s.stores.setdefault((fn,slot[1]), set()).add(v)
        def load(p):
            if isinstance(p, tuple):
                if p[0] != 'sp': return None
                if p in R: return R[p]
                known = s.stores.get((fn,p[1]), ()) if final else ()
                if len(known) == 1: return next(iter(known))
                return ('arg', 4+p[1]//4) if p[1] >= 0 and not known else None
            return im.word(p) if p is not None else None
        def clobber():
            for r in (0,1,2,3,12,14): R.pop(r,None)
        for a,_,m,o in s.code:
            sp = R.get(13)                             # deepest sp = the frame seen by catch blocks
            if not final and live and isinstance(sp,tuple) and sp[1] < s.frame.get(fn,('sp',1))[1]: s.frame[fn] = sp
            if a in starts: fn, R, live = a, {13:('sp',0), **{i:('arg',i) for i in range(4)}}, True; pending.clear()
            elif a in pending:
                p = pending.pop(a); R = join(R,p) if live else p; live = True
            elif not live:                             # reached by exception or a backward branch
                R = {13:s.frame[fn]} if fn in s.frame else {}; live = True
                if final:
                    for q in range(4,12):
                        if len(k := s.saved.get((fn,q), ())) == 1 and None not in k: R[q] = next(iter(k))
            ops = [x.strip() for x in o.split(',')]; d = REG.get(ops[0])
            val = lambda t: a+8 if t == 'pc' else R.get(REG.get(t))
            imm = lambda t: int(t[1:],0)
            if BRANCH.match(m) and o.startswith('#'):
                t = imm(o); call = m[:2] == 'bl' and m not in ('blt','bls','ble','blo')
                if call or t in im.plt:
                    w = (0,('ref',1),2) if 'do_log' in im.plt.get(t,'') else s.wrap.get(t)
                    if w and t != fn:
                        arg = lambda n: R.get(n) if n < 4 else load(off(R.get(13), 4*(n-4)))
                        lv = w[0][1] if isinstance(w[0],tuple) else arg(w[0])
                        lp = arg(w[1][1]); impl = load(lp) if w[1][0] == 'ref' else lp
                        mp = arg(w[2]) if isinstance(w[2],int) else w[2][1]
                        lc = im.loc(impl) if isinstance(impl,int) else None
                        ms = im.cstr(mp) if isinstance(mp,int) else None
                        isarg = lambda v: isinstance(v,tuple) and v[0] == 'arg'
                        if lc and ms: sites.append((a, LEVEL[lv] if lv in range(8) else '?', *lc, ms))
                        elif (isarg(lp) or isarg(impl)) and (isarg(mp) or ms):
                            s.wrap[fn] = (lv[1] if isarg(lv) else ('const',lv),
                                          ('ref',lp[1]) if isarg(lp) else ('impl',impl[1]),
                                          mp[1] if isarg(mp) else ('const',mp))
                        else:
                            bad.append(a)
                            if ms: s.partial.append((a, '?', '?', 0, f'(location unresolved; call at {a:#x} in function {fn or 0:#x})', ms))
                    clobber(); live = m != 'b'
                else:
                    if t > a: pending[t] = join(pending[t],R) if t in pending else dict(R)
                    live = m != 'b'
                continue
            if m == 'blx': clobber(); continue
            if m in ('bx','pop','ldm') and ('pc' in o or m == 'bx'): live = False; continue
            mem = re.search(r'\[(\w+)(?:, (#-?\w+|\w+))?\](!?)(, )?', o)
            addr = None
            if mem:
                n = 0 if mem[2] is None else imm(mem[2]) if mem[2][0] == '#' else val(mem[2])
                addr = off(val(mem[1]), n) if isinstance(n,int) else None
            wb = mem and (mem[3] or mem[4])            # base register is modified
            if m == 'push': 
                if isinstance(R.get(13),tuple): R[13] = off(R[13], -4*len(re.findall(r'\w+',o)))
                continue
            if m == 'pop':
                for r in re.findall(r'\w+', o): R.pop(REG.get(r),None)
                if isinstance(R.get(13),tuple): R[13] = off(R[13], 4*len(re.findall(r'\w+',o)))
                continue
            if m.startswith('str'):
                if m == 'str': store(addr, val(ops[0]))
                elif m == 'strd': store(addr, val(ops[0])); store(off(addr,4), val(ops[1]))
                else: store(addr, None)
                if m.startswith('strex'): R.pop(d,None)
                if wb: R.pop(REG.get(mem[1]),None)
                continue
            if m.startswith(('cmp','cmn','tst','teq','stm','vst','nop')): continue
            if m.startswith('ldm'):
                for r in re.findall(r'\w+', o): R.pop(REG.get(r),None) if r != 'sp' else None
                continue
            v = None
            if m == 'ldr' and mem and not mem[4] and o.endswith((']',']!')): v = load(addr)
            elif m == 'mov' and len(ops) == 2: v = imm(ops[1]) if ops[1][0] == '#' else val(ops[1])
            elif m in ('add','sub') and len(ops) == 3:
                p = val(ops[1]); q = imm(ops[2]) if ops[2][0] == '#' else val(ops[2])
                if m == 'add' and isinstance(q,tuple): p, q = q, p
                if p is not None and isinstance(q,int): v = off(p, q if m == 'add' else -q)
            if wb: R.pop(REG.get(mem[1]),None)
            if m.startswith(('ldrd','umull','smull')): R.pop(REG.get(ops[1]),None)
            if d is not None:
                R.pop(d,None)
                if v is not None: R[d] = v
                if not final and 4 <= d < 12: s.saved.setdefault((fn,d), set()).add(v)
        return sites, bad

def log_sites(im):
    t = Tracker(im); return t.sites + t.partial, t.bad

def patterns(sites):
    out = []
    for x in sites:
        rx = '.*?'.join(re.escape(p) for p in re.split(r'\{\w+\}', x[5]))
        out.append((len(re.sub(r'\{\w+\}','',x[5])), re.compile(rx, re.S), x))
    return sorted(out, key=lambda p: -p[0])

def match(msg, pats):
    """All sites whose format fits, keeping only the most specific format length."""
    hit = [(n,x) for n,rx,x in pats if n >= 3 and rx.fullmatch(msg)]
    return [x for n,x in hit if n == hit[0][0]] if hit else []

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('bin', nargs='+', help='the program first, then shared libraries it loads'); p.add_argument('--journal'); p.add_argument('--score', action='store_true')
    o = p.parse_args(); base = os.path.basename(o.bin[0]); sites = []
    for b in o.bin:
        x, bad = log_sites(Image(b)); sites += x
        if x or bad: print(f'== {os.path.basename(b)}: {sum(k[3] > 0 for k in x)} log calls resolved, {len(bad)} unresolved' + (f' at {", ".join(map(hex,bad[:6]))}' if bad else ''))
    if not o.journal:
        for a,l,f,n,fn,ms in sorted(sites, key=lambda x: (x[2],x[3])): print(f'  {a:#x} {l:7} {f.split("/")[-1]}:{n} {fn}\n      {ms!r}')
        return
    pats, c = patterns(sites), Counter()
    for line in open(o.journal, errors='replace'):
        try: j = json.loads(line)
        except ValueError: continue
        if os.path.basename(j.get('_EXE') or '') != base or not isinstance(j.get('MESSAGE'), str): continue
        hits = match(j['MESSAGE'], pats); truth = 'LOG2_FMTMSG' in j
        st = 'unmatched' if not hits else 'unique' if len(hits) == 1 else f'ambiguous'
        v = ''
        if o.score:
            if not truth: v = 'not-lg2'
            else:
                ok = any(h[2] == j.get('CODE_FILE') and str(h[3]) == j.get('CODE_LINE') for h in hits)
                v = 'correct' if ok else 'missed' if not hits else 'text-only' if any(h[3] == 0 for h in hits) else 'WRONG'
            c[(st,v)] += 1
        print(f'  [{st}{" "+v if v else ""}] {j["MESSAGE"][:110]}')
        for h in hits[:4]: print(f'      {h[2].split("/")[-1]}:{h[3]} {h[4][:120]}')
    if o.score: print('SCORE', dict((' '.join(k),n) for k,n in c.items()))
if __name__ == '__main__': main()
