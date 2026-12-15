/**
 * unbla — CPython `.pyc` structural co_consts weave reversal.
 *
 * BLA's opt-in `--weave-decoys` shield (`python-pyc-weave.ts`) splices unused
 * decoy `return None` CODE objects into the `co_consts` tuples of the module
 * and every nested code object, and — because CPython dedups equal consts
 * tuples into a single inline-registered owner with backward `TYPE_REF`s from
 * the holders — rewrites the shared tuples so each holder gets its own
 * synthesized tuple whose elements `TYPE_REF` the owner's inline elements.
 * Truncation cannot undo this: the decoys live inside the root object.
 *
 * This module reverses the weave byte-exactly. It parses the marshal stream
 * into a node tree, recognizes the injected structure (decoy CODE bodies, the
 * owner/holder tuple groups, BLA's element promotion), removes the decoys,
 * restores each shared tuple to its CPython shape (one inline-registered owner
 * + backward REFs), renumbers the reference table in output order, and restores
 * every element's original FLAG_REF registration from CPython's intrinsic
 * memoization rule. The result is validated against the format's own invariants
 * (re-parse to EOF, no decoy traits, no dangling refs, code objects preserved)
 * — never against a clean baseline.
 *
 * When the structure cannot be inverted with confidence (e.g. BLA's equal-tuple
 * `Q` trailing a shared tuple that is referenced from a non-consts context),
 * `reverseWeave` reports `fullyReversed: false` and the caller falls back to an
 * honest residual rather than emitting a possibly-wrong artifact.
 */

export const FLAG_REF = 0x80;
export const T = {
  NULL: 0x30, NONE: 0x4e, FALSE: 0x46, TRUE: 0x54, STOPITER: 0x53, ELLIPSIS: 0x2e,
  INT: 0x69, INT64: 0x49, FLOAT_TEXT: 0x66, FLOAT: 0x67, COMPLEX_TEXT: 0x78, COMPLEX: 0x79,
  LONG: 0x6c, BYTES: 0x73, INTERNED: 0x74, REF: 0x72, TUPLE: 0x28, LIST: 0x5b, DICT: 0x7b,
  CODE: 0x63, UNICODE: 0x75, SET: 0x3c, FROZENSET: 0x3e, ASCII: 0x61, ASCII_INTERNED: 0x41,
  SMALL_TUPLE: 0x29, SHORT_ASCII: 0x7a, SHORT_ASCII_INTERNED: 0x5a, SLICE: 0x3a,
};
export const SINGLETONS = new Set([T.NULL, T.NONE, T.TRUE, T.FALSE, T.ELLIPSIS, T.STOPITER]);
export const isTuple = (t) => t === T.SMALL_TUPLE || t === T.TUPLE;

/** CPython marshal CODE layout family for a magic number (mirrors pyc.js). */
export function layoutForMagic(magic) {
  if ((magic >= 3390 && magic <= 3394) || magic === 3400 || magic === 3401) return "py37";
  if (magic >= 3410 && magic <= 3439) return "py38"; // 3.8–3.10
  if (
    (magic >= 3450 && magic <= 3495) || // 3.11
    (magic >= 3500 && magic <= 3531) || // 3.12
    (magic >= 3550 && magic <= 3571) || // 3.13
    (magic >= 3600 && magic <= 3627) || // 3.14
    (magic >= 3650 && magic <= 3699) // 3.15 headroom
  ) return "py311";
  return null;
}

/**
 * Structural marshal parser: builds a node tree with node identity (for ref
 * targets), per-node FLAG_REF state, raw ranges for opaque payloads, and CODE
 * field indices. Refs resolve against the registration order seen so far
 * (CPython only emits backward refs).
 */
export class MarshalParser {
  constructor(b, layout) { this.b = b; this.l = layout; this.o = 0; this.refs = []; this.d = 0; }
  u8() { return this.b[this.o++]; }
  u32() { const v = this.b.readUInt32LE(this.o); this.o += 4; return v; }
  i32() { const v = this.b.readInt32LE(this.o); this.o += 4; return v; }
  raw(n, f, c) { this.o += c; n.parts.push([f, this.o]); }
  child(n) { const c = this.parse(); n.parts.push(c); return c; }
  parse() {
    if (++this.d > 300) throw new Error("marshal nesting too deep");
    const s = this.o;
    const by = this.u8();
    const t = by & ~FLAG_REF;
    const n = {
      type: t, start: s, end: s, parts: [],
      reg: (by & FLAG_REF) !== 0 && !SINGLETONS.has(t) && t !== T.REF,
      code: null,
    };
    if (n.reg) this.refs.push(n);
    this.body(n);
    n.end = this.o;
    this.d--;
    return n;
  }
  body(n) {
    const bs = this.o;
    switch (n.type) {
      case T.NULL: case T.NONE: case T.TRUE: case T.FALSE: case T.ELLIPSIS: case T.STOPITER: return;
      case T.INT: return this.raw(n, bs, 4);
      case T.INT64: case T.FLOAT: return this.raw(n, bs, 8);
      case T.COMPLEX: return this.raw(n, bs, 16);
      case T.FLOAT_TEXT: { const l = this.u8(); return this.raw(n, bs, l); }
      case T.COMPLEX_TEXT: { const r = this.u8(); this.o += r; const im = this.u8(); return this.raw(n, bs, im); }
      case T.LONG: { const d = Math.abs(this.i32()); return this.raw(n, bs, d * 2); }
      case T.BYTES: case T.INTERNED: case T.UNICODE: case T.ASCII: case T.ASCII_INTERNED: {
        const l = this.u32(); return this.raw(n, bs, l);
      }
      case T.SHORT_ASCII: case T.SHORT_ASCII_INTERNED: { const l = this.u8(); return this.raw(n, bs, l); }
      case T.SMALL_TUPLE: case T.TUPLE: case T.LIST: case T.SET: case T.FROZENSET: {
        const c = n.type === T.SMALL_TUPLE ? this.u8() : this.i32();
        n.countRaw = [bs, this.o];
        n.parts.push([bs, this.o]);
        for (let i = 0; i < c; i++) this.child(n);
        return;
      }
      case T.DICT: {
        for (;;) {
          if ((this.b[this.o] & ~FLAG_REF) === T.NULL) return this.raw(n, this.o, 1);
          this.child(n); this.child(n);
        }
      }
      case T.SLICE: this.child(n); this.child(n); this.child(n); return;
      case T.CODE: return this.code(n, bs);
      case T.REF: {
        const idx = this.u32();
        n.parts.push([bs, this.o]);
        n.refTarget = this.refs[idx];
        n.refIndex = idx;
        return;
      }
      default: throw new Error(`unsupported marshal type 0x${n.type.toString(16)}`);
    }
  }
  code(n, bs) {
    const hi = this.l === "py37" ? 5 : this.l === "py38" ? 6 : 5;
    this.raw(n, bs, hi * 4); // header ints (argcount .. flags)
    this.child(n); // co_code
    n.code = { consts: n.parts.length };
    this.child(n); // co_consts
    this.child(n); // co_names
    if (this.l === "py311") { this.child(n); this.child(n); } // localsplusnames, localspluskinds
    else { this.child(n); this.child(n); this.child(n); } // varnames, freevars, cellvars
    this.child(n); // filename
    this.child(n); // name
    if (this.l === "py311") this.child(n); // qualname
    this.raw(n, this.o, 4); // firstlineno
    this.child(n); // linetable / lnotab
    if (this.l === "py311") this.child(n); // exceptiontable
    n.code.flags = this.b.readInt32LE(bs + (hi - 1) * 4);
    n.code.argcount = this.b.readInt32LE(bs);
  }
}

export function children(n) { return n.parts.filter((x) => !Array.isArray(x)); }

/** BLA weave decoy: hand-built `return None` CODE (flags=CO_NOFREE, compiler bits clear). */
export function isDecoy(e) {
  return e.type === T.CODE && e.code && (e.code.flags & 0x40) !== 0 &&
    (e.code.flags & 0x03) === 0 && e.code.argcount === 0;
}

export function allCodes(root) {
  const out = [];
  (function w(n) {
    if (n.type === T.CODE) out.push(n);
    for (const pt of n.parts) if (!Array.isArray(pt)) w(pt);
  })(root);
  return out;
}

function sigL(els) {
  return els.map((x) => (x.type === T.REF ? `R@${x.refTarget?.start}` : `${x.type.toString(16)}${x.reg ? "R" : ""}`)).join(",");
}

/**
 * CPython's marshal writer only memoizes (FLAG_REF) *canonical* constants: the
 * small-int cache [-5,256], interned strings, and empty/1-byte bytes objects.
 * Everything else (fresh floats, complex, long, nested tuples, code, larger
 * bytes) is written unregistered. BLA's `referenceTo()` promotes every
 * non-singleton, non-REF element of a shared tuple, erasing this distinction;
 * reversal restores it from the element's own bytes (value/length/type).
 * Empirically grounded against CPython 3.11 marshal output.
 */
function intrinsicReg(e, b) {
  switch (e.type) {
    case T.INT: { const v = b.readInt32LE(e.start + 1); return v >= -5 && v <= 256 ? 1 : 0; }
    case T.SHORT_ASCII_INTERNED:
    case T.ASCII_INTERNED:
    case T.INTERNED:
      return 1;
    case T.BYTES: { const len = b.readUInt32LE(e.start + 1); return len <= 1 ? 1 : 0; }
    default:
      return 0; // FLOAT, COMPLEX, LONG, TUPLE, CODE, INT64, and any other fresh object
  }
}

/**
 * Reverse BLA's structural co_consts weave on a hardened `.pyc`.
 *
 * @param {Buffer} hardBuf full hardened file (header + woven root + optional trailer)
 * @returns {{ buffer: Buffer|undefined, fullyReversed: boolean, stats: object }}
 *   `buffer` is the re-serialized artifact (decoys removed, trailer dropped) even
 *   when `fullyReversed` is false; callers must check the flag before trusting it.
 */
export function reverseWeave(hardBuf) {
  const stats = {};
  const header = hardBuf.subarray(0, 16);
  const b = hardBuf.subarray(16);
  const layout = layoutForMagic(hardBuf.readUInt16LE(0));
  if (!layout) return { buffer: undefined, fullyReversed: false, stats: { ...stats, error: "no layout" } };
  const p = new MarshalParser(b, layout);
  const root = p.parse();
  if (root.type !== T.CODE) return { buffer: undefined, fullyReversed: false, stats: { ...stats, error: "root not code" } };
  const codes = allCodes(root).filter((c) => !isDecoy(c));
  stats.inputRealCodes = codes.length;

  // --- Recognize woven consts tuples: strip trailing decoys, keep the real prefix. ---
  const synth = [];
  for (const c of codes) {
    const cp = c.parts[c.code.consts];
    if (!isTuple(cp.type)) return { buffer: undefined, fullyReversed: false, stats: { ...stats, error: "consts not tuple" } };
    const els = children(cp);
    let k = els.length;
    while (k > 0 && isDecoy(els[k - 1])) k--;
    const L = els.slice(0, k), D = els.slice(k);
    if (L.every((e) => SINGLETONS.has(e.type) || e.type === T.REF)) synth.push({ code: c, tuple: cp, L, D });
  }

  // parent map: child node -> containing tuple (for REF-following)
  const parentOf = new Map();
  (function w(n) { for (const pt of n.parts) if (!Array.isArray(pt)) { parentOf.set(pt, n); w(pt); } })(root);
  const ownerCodeByTuple = new Map();
  for (const c of codes) ownerCodeByTuple.set(c.parts[c.code.consts], c);

  const decisions = [];
  const decided = new Set();

  // --- Group B: REF-linked holders (shared tuples with non-singleton elements).
  // A Case B holder's synthesized tuple mirrors ALL of the owner's elements
  // positionally (singleton -> raw singleton, non-singleton -> REF to the owner's
  // inline element). Verify that mirror before accepting an owner, or a Case A
  // tuple that merely references an element inside another tuple would be misread.
  const mirrors = (O, L) => {
    if (L.length !== O.length) return false;
    for (let i = 0; i < L.length; i++) {
      const oe = O[i], le = L[i];
      if (SINGLETONS.has(oe.type)) { if (le.type !== oe.type) return false; }
      else if (oe.type === T.REF) { if (le.type !== T.REF || le.refTarget !== oe.refTarget) return false; }
      else { if (le.type !== T.REF || le.refTarget !== oe) return false; }
    }
    return true;
  };
  const groupB = new Map(); // ownerTuple -> [holderSynth...]
  for (const s of synth) {
    const refEls = s.L.filter((e) => e.type === T.REF);
    if (refEls.length === 0) continue;
    let owner = null;
    const seen = new Set();
    for (const re of refEls) {
      const cand = parentOf.get(re.refTarget);
      if (!cand || !isTuple(cand.type) || !ownerCodeByTuple.has(cand) || seen.has(cand)) continue;
      seen.add(cand);
      const oEls = children(cand);
      let ok = oEls.length;
      while (ok > 0 && isDecoy(oEls[ok - 1])) ok--;
      if (mirrors(oEls.slice(0, ok), s.L)) { owner = cand; break; }
    }
    if (!owner) continue; // cannot identify owner -> conservative (left as Case A)
    if (!groupB.has(owner)) groupB.set(owner, []);
    groupB.get(owner).push(s);
    decided.add(s.tuple);
  }
  for (const [owner, holders] of groupB) {
    const oEls = children(owner);
    let ok = oEls.length;
    while (ok > 0 && isDecoy(oEls[ok - 1])) ok--;
    const L = oEls.slice(0, ok), D = oEls.slice(ok);
    // BLA promoted every non-singleton, non-REF element of this shared tuple
    // (referenceTo sets promote=true, so the writer emits FLAG_REF regardless of
    // the original registration). Restore CPython's intrinsic registration so the
    // strip is byte-exact. Singletons are raw and REFs are untouched.
    for (const e of L) {
      if (SINGLETONS.has(e.type) || e.type === T.REF) continue;
      e.reconstructedReg = intrinsicReg(e, b);
    }
    decisions.push({ tuple: owner, action: "owner", L, D });
    decided.add(owner);
    for (const h of holders) decisions.push({ tuple: h.tuple, action: "holder", ownerNode: owner, L: h.L, D: h.D });
  }

  // --- Group A: all-singleton synthesized tuples (no REFs). Group by signature;
  // CPython dedups equal tuples, so a group is one inline-registered owner
  // (earliest stream position — REFs point backward) + N holders (restored to REFs). ---
  const groupsA = new Map();
  for (const s of synth) {
    if (decided.has(s.tuple)) continue;
    if (s.L.some((e) => e.type === T.REF)) continue; // REF-linked: handled/skipped above
    const k = sigL(s.L);
    if (!groupsA.has(k)) groupsA.set(k, []);
    groupsA.get(k).push(s);
  }
  // registered empty tuples that are const-values (not code-consts fields): REF targets
  const constsFieldSet = new Set(codes.map((c) => c.parts[c.code.consts]));
  const emptyTargets = [];
  (function w(n) {
    if (isTuple(n.type) && n.reg && children(n).length === 0 && !constsFieldSet.has(n)) emptyTargets.push(n);
    for (const pt of n.parts) if (!Array.isArray(pt)) w(pt);
  })(root);
  for (const [, members] of groupsA) {
    members.sort((a, b2) => a.tuple.start - b2.tuple.start);
    if (members.length >= 2) {
      const owner = members[0];
      for (let i = 0; i < members.length; i++) {
        if (i === 0) decisions.push({ tuple: owner.tuple, action: "owner", L: owner.L, D: owner.D });
        else decisions.push({ tuple: members[i].tuple, action: "holder", ownerNode: owner.tuple, L: members[i].L, D: members[i].D });
      }
    } else {
      const m = members[0];
      if (m.L.length === 0 && emptyTargets.length === 1) decisions.push({ tuple: m.tuple, action: "holder", ownerNode: emptyTargets[0], L: m.L, D: m.D });
      else decisions.push({ tuple: m.tuple, action: "caseA", L: m.L, D: m.D });
    }
  }

  // --- Apply decisions: remove decoys, reconstruct owners, replace holders with REFs. ---
  const decByTuple = new Map(decisions.map((d) => [d.tuple, d]));
  let decoysRemoved = 0;
  for (const c of codes) {
    const cp = c.parts[c.code.consts];
    const els = children(cp);
    let k = els.length;
    while (k > 0 && isDecoy(els[k - 1])) k--;
    const D = els.slice(k);
    for (const d of D) { d.removed = true; decoysRemoved++; }
    const dec = decByTuple.get(cp);
    if (dec) {
      cp.countOverride = dec.L.length;
      if (dec.action === "owner") {
        cp.reconstructedReg = true;
      } else if (dec.action === "holder") {
        cp.removed = true;
        c.constsOverride = { type: T.REF, target: dec.ownerNode, isNew: true, removed: false, parts: [] };
      }
    } else {
      cp.countOverride = k; // Case A: decoys were trailing, now dropped
    }
  }
  stats.decoysRemoved = decoysRemoved;

  // --- Re-serialize with CPython-order reference renumbering. ---
  const refTable = new Map();
  let nextRef = 0;
  const out = [];
  const u32 = (n) => { const x = Buffer.alloc(4); x.writeUInt32LE(n >>> 0, 0); return x; };
  function emit(node) {
    if (node.removed) return;
    if (node.type === T.REF) {
      const tgt = node.target || node.refTarget;
      const idx = refTable.get(tgt);
      if (idx === undefined) throw new Error(`ref@${node.start} -> unregistered target`);
      out.push(Buffer.from([T.REF]), u32(idx));
      return;
    }
    const reg = node.reconstructedReg !== undefined ? node.reconstructedReg : node.reg;
    if (reg) { const idx = nextRef++; refTable.set(node, idx); }
    out.push(Buffer.from([node.type | (reg ? FLAG_REF : 0)]));
    if (isTuple(node.type) || node.type === T.LIST || node.type === T.SET || node.type === T.FROZENSET) {
      const count = node.countOverride !== undefined ? node.countOverride : children(node).length;
      if (node.type === T.SMALL_TUPLE) out.push(Buffer.from([count & 0xff]));
      else out.push(u32(count));
      for (const part of node.parts) if (!Array.isArray(part)) emit(part);
      return;
    }
    for (const part of node.parts) {
      if (Array.isArray(part)) { out.push(b.subarray(part[0], part[1])); }
      else if (node.type === T.CODE && node.code && node.parts.indexOf(part) === node.code.consts && node.constsOverride) {
        emit(node.constsOverride);
      } else emit(part);
    }
  }

  let buffer;
  try {
    emit(root);
    buffer = Buffer.concat([header, ...out]);
  } catch (e) {
    return { buffer: undefined, fullyReversed: false, stats: { ...stats, error: `emit failed: ${e.message}` } };
  }

  // --- Self-contained verification against the format's own invariants. ---
  try {
    const body = buffer.subarray(16);
    const vp = new MarshalParser(body, layout);
    const vroot = vp.parse();
    if (vroot.type !== T.CODE) throw new Error("root not code");
    if (vp.o !== body.length) throw new Error("root does not end at EOF");
    let decoysLeft = 0, realCodes = 0, unresolved = 0;
    (function w(n) {
      if (n.type === T.CODE) { if (isDecoy(n)) decoysLeft++; else realCodes++; }
      if (n.type === T.REF && !n.refTarget) unresolved++;
      for (const pt of n.parts) if (!Array.isArray(pt)) w(pt);
    })(vroot);
    if (decoysLeft > 0) throw new Error(`${decoysLeft} decoy code objects remain`);
    if (unresolved > 0) throw new Error(`${unresolved} unresolved refs`);
    if (realCodes !== stats.inputRealCodes) throw new Error(`code count ${realCodes} != input ${stats.inputRealCodes}`);
    stats.weaveReversed = true;
    return { buffer, fullyReversed: true, stats };
  } catch (e) {
    return { buffer: undefined, fullyReversed: false, stats: { ...stats, verifyError: e.message } };
  }
}