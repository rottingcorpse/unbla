/**
 * unbla — CPython `.pyc` decoy stripper.
 *
 * BLA's Python shield (`src/shields/formats/python.ts` +
 * `python-pyc-weave.ts`) protects a `.pyc` in two additive layers:
 *
 *   1. **Marshal decoy trailer** (always applied): after the root marshal
 *      object, BLA appends a run of `CONSTANT`-style string records
 *      (chaff `[Decompilation Advisory…]`, `PROTECTED_CANARY_CREDENTIAL=`,
 *      `TRANSPORT_ENDPOINT=`, diagnostic records). CPython's importlib stops
 *      at the root object, so the trailer is inert at runtime but REA's
 *      `inspect_python_pyc` inventories it. The root object itself is written
 *      back byte-for-byte.
 *   2. **Structural co_consts weave** (opt-in `--weave-decoys`, only for
 *      weavable CPython 3.11/3.12 magic 3495/3531): unused decoy `TYPE_CODE`
 *      objects (`return None`, `CO_NOFREE`, argcount 0) are spliced into the
 *      module's and nested code objects' `co_consts` tuples. This DOES modify
 *      the root object, so it is not removable by truncation alone.
 *
 * This stripper inverts layer 1 byte-exactly: it walks the marshal stream to
 * the end of the root object and truncates the trailer, recovering the original
 * bytes (verified byte-identical against real `bla harden` runs and against
 * CPython's own `marshal.load` end-offset). Layer 2 is inverted byte-exactly by
 * `pyc-weave.js` (structural recognition + decoy removal + reference-table
 * renumbering + original-registration restoration, validated against the
 * format's own invariants). When the weave cannot be inverted with confidence,
 * the decoys are reported honestly as residual rather than faked.
 */
import { reverseWeave } from "./pyc-weave.js";

const FLAG_REF = 0x80;
const T = {
  NULL: 0x30, NONE: 0x4e, FALSE: 0x46, TRUE: 0x54, STOPITER: 0x53, ELLIPSIS: 0x2e,
  INT: 0x69, INT64: 0x49, FLOAT_TEXT: 0x66, FLOAT: 0x67, COMPLEX_TEXT: 0x78, COMPLEX: 0x79,
  LONG: 0x6c, BYTES: 0x73, INTERNED: 0x74, REF: 0x72, TUPLE: 0x28, LIST: 0x5b, DICT: 0x7b,
  CODE: 0x63, UNICODE: 0x75, SET: 0x3c, FROZENSET: 0x3e, ASCII: 0x61, ASCII_INTERNED: 0x41,
  SMALL_TUPLE: 0x29, SHORT_ASCII: 0x7a, SHORT_ASCII_INTERNED: 0x5a, SLICE: 0x3a,
};

/** BLA decoy code-object body: RESUME 0; LOAD_CONST 0; RETURN_VALUE (py3.11+). */
const DECOY_RETURN_NONE = Buffer.from([0x97, 0x00, 0x64, 0x00, 0x53, 0x00]);

/** CPython marshal CODE layout family for a given magic number. */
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

/** Offset just past the single marshal object starting at `off`. Throws on malformed data. */
function skipObject(buf, off, layout) {
  if (off >= buf.length) throw new Error("truncated marshal data");
  const type = buf[off] & ~FLAG_REF;
  off += 1;
  switch (type) {
    case T.NULL: case T.NONE: case T.TRUE: case T.FALSE: case T.ELLIPSIS: case T.STOPITER:
      return off;
    case T.INT:
      return off + 4;
    case T.INT64: case T.FLOAT:
      return off + 8;
    case T.COMPLEX:
      return off + 16;
    case T.FLOAT_TEXT: {
      const l = buf[off];
      return off + 1 + l;
    }
    case T.COMPLEX_TEXT: {
      const r = buf[off]; off += 1 + r;
      const im = buf[off];
      return off + 1 + im;
    }
    case T.LONG: {
      const d = Math.abs(buf.readInt32LE(off));
      return off + 4 + d * 2;
    }
    case T.BYTES: case T.INTERNED: case T.UNICODE: case T.ASCII: case T.ASCII_INTERNED: {
      const l = buf.readUInt32LE(off);
      return off + 4 + l;
    }
    case T.SHORT_ASCII: case T.SHORT_ASCII_INTERNED: {
      const l = buf[off];
      return off + 1 + l;
    }
    case T.SMALL_TUPLE: {
      const n = buf[off]; off += 1;
      for (let i = 0; i < n; i++) off = skipObject(buf, off, layout);
      return off;
    }
    case T.TUPLE: case T.LIST: case T.SET: case T.FROZENSET: {
      const n = buf.readInt32LE(off); off += 4;
      if (n < 0 || n > buf.length - off) throw new Error("bad marshal sequence size");
      for (let i = 0; i < n; i++) off = skipObject(buf, off, layout);
      return off;
    }
    case T.DICT: {
      for (;;) {
        const t = buf[off] & ~FLAG_REF;
        if (t === T.NULL) return off + 1;
        off = skipObject(buf, off, layout);
        off = skipObject(buf, off, layout);
      }
    }
    case T.SLICE: {
      off = skipObject(buf, off, layout);
      off = skipObject(buf, off, layout);
      off = skipObject(buf, off, layout);
      return off;
    }
    case T.CODE:
      return skipCode(buf, off, layout);
    case T.REF:
      return off + 4;
    default:
      throw new Error(`unsupported marshal type 0x${type.toString(16)}`);
  }
}

function skipCode(buf, off, layout) {
  const headerInts = layout === "py37" ? 5 : layout === "py38" ? 6 : 5;
  off += headerInts * 4;
  off = skipObject(buf, off, layout); // co_code
  off = skipObject(buf, off, layout); // co_consts
  off = skipObject(buf, off, layout); // co_names
  if (layout === "py311") {
    off = skipObject(buf, off, layout); // co_localsplusnames
    off = skipObject(buf, off, layout); // co_localspluskinds
  } else {
    off = skipObject(buf, off, layout); // co_varnames
    off = skipObject(buf, off, layout); // co_freevars
    off = skipObject(buf, off, layout); // co_cellvars
  }
  off = skipObject(buf, off, layout); // filename
  off = skipObject(buf, off, layout); // name
  if (layout === "py311") off = skipObject(buf, off, layout); // co_qualname
  off += 4; // co_firstlineno
  off = skipObject(buf, off, layout); // co_linetable / co_lnotab
  if (layout === "py311") off = skipObject(buf, off, layout); // co_exceptiontable
  return off;
}

/**
 * Count BLA weave-decoy code objects. Mirrors BLA's weave signature and is
 * used to detect the opt-in co_consts weave.
 *
 * A decoy is a hand-built `return None` code object: co_code framed as a
 * BYTES record of `97 00 64 00 53 00` (RESUME 0; LOAD_CONST 0; RETURN_VALUE).
 * That body alone is ambiguous — the CPython compiler emits the identical
 * co_code for a genuine `def f(): return None`. The reliable discriminator is
 * the CODE header's `flags` field, which sits immediately before co_code in
 * every marshal layout (it is the last header int32):
 *
 *   - BLA builds decoys with `flags = 0x40` (CO_NOFREE only) — see
 *     buildDecoyCode in python-pyc-weave.ts.
 *   - The CPython compiler ALWAYS sets CO_OPTIMIZED|CO_NEWLOCALS (0x3) on code
 *     it generates, so a genuine function is 0x3 (or 0x43, 0x23, …) — never
 *     0x40 with the compiler bits clear.
 *
 * So a match only counts when the preceding flags word has CO_NOFREE set and
 * CO_OPTIMIZED|CO_NEWLOCALS clear (hand-built, not compiler-generated). This
 * keeps genuinely-clean modules that contain trivial `return None` functions
 * from being misreported as woven.
 */
export function countDecoyCodeObjects(buf) {
  let n = 0;
  const d = DECOY_RETURN_NONE;
  for (let i = 4; i + 11 <= buf.length; i++) {
    const t = buf[i];
    if ((t === T.BYTES || t === (T.BYTES | FLAG_REF)) &&
        buf[i + 1] === d.length && buf[i + 2] === 0 && buf[i + 3] === 0 && buf[i + 4] === 0 &&
        buf.subarray(i + 5, i + 11).equals(d)) {
      // flags field = the i32 immediately before the co_code BYTES record.
      const flags = buf.readUInt32LE(i - 4);
      const CO_NOFREE = 0x40;
      const CO_COMPILER_BITS = 0x03; // CO_OPTIMIZED | CO_NEWLOCALS
      if ((flags & CO_NOFREE) !== 0 && (flags & CO_COMPILER_BITS) === 0) {
        n++;
        i += 10;
      }
    }
  }
  return n;
}

/**
 * Offset just past the root marshal object, or null if the buffer is not a
 * parseable .pyc. Used by the self-contained verifier to prove the decoy
 * trailer is gone (root must end exactly at EOF).
 */
export function pycRootObjectEnd(buf) {
  if (!buf || buf.length < 16 || buf[2] !== 0x0d || buf[3] !== 0x0a) return null;
  const layout = layoutForMagic(buf.readUInt16LE(0));
  if (!layout) return null;
  try {
    const end = skipObject(buf, 16, layout);
    return end <= buf.length ? end : null;
  } catch {
    return null;
  }
}

/** BLA marker strings that appear in the marshal decoy trailer. */
const PYC_TRAILER_MARKERS = [
  "Decompilation Advisory", "PROTECTED_CANARY_CREDENTIAL=", "TRANSPORT_ENDPOINT=",
  "BLA_PROTECTED", "bla_verify_weave", "enclave_build_id", "RECONSTRUCTION_LEDGER",
  "Architecture Notice: Core business logic", "ENCLAVE_ATTESTATION_CONTRACT_",
  "SYMBOL_OFFSET_MANIFEST_",
];

/**
 * Strip BLA's additive `.pyc` layers.
 *
 * @param {Buffer} buf
 * @param {{ filename?: string }} [opts]
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual: string|undefined, confidence: string, stats: object }}
 */
export function stripPyc(buf, opts = {}) {
  const stats = {};
  if (!buf || buf.length < 16 || buf[2] !== 0x0d || buf[3] !== 0x0a) {
    return { text: undefined, removed: [], residual: "not a CPython .pyc (bad magic framing)", confidence: "low", stats };
  }
  const layout = layoutForMagic(buf.readUInt16LE(0));
  if (!layout) {
    return { text: undefined, removed: [], residual: `no marshal CODE layout known for pyc magic ${buf.readUInt16LE(0)}`, confidence: "low", stats };
  }
  let rootEnd;
  try {
    rootEnd = skipObject(buf, 16, layout);
  } catch (e) {
    return { text: undefined, removed: [], residual: `marshal walk failed (${e.message})`, confidence: "low", stats };
  }
  if (rootEnd > buf.length) {
    return { text: undefined, removed: [], residual: "marshal walk overran the file", confidence: "low", stats };
  }
  const root = buf.subarray(16, rootEnd);
  const trailerBytes = buf.length - rootEnd;

  // Layer 2 detection: structural co_consts weave (opt-in --weave-decoys).
  const decoys = countDecoyCodeObjects(root);
  stats.weaveDecoys = decoys;

  const out = Buffer.concat([buf.subarray(0, 16), root]);

  if (decoys >= 3) {
    // Weave mode: attempt a byte-exact structural reversal (decoy removal +
    // owner/holder tuple reconstruction + reference-table renumbering +
    // original-registration restoration). Trust it only when the re-serialized
    // artifact both passes the in-tree verifier and is free of decoy traits by
    // the same byte detector this stripper reports with; otherwise report the
    // decoys honestly as residual rather than fake a recovery.
    let reversed;
    try {
      reversed = reverseWeave(buf);
    } catch {
      reversed = { buffer: undefined, fullyReversed: false, stats: {} };
    }
    if (reversed.fullyReversed && countDecoyCodeObjects(reversed.buffer) === 0) {
      stats.hardened = true;
      stats.weaveReversed = true;
      stats.decoysRemoved = reversed.stats.decoysRemoved;
      stats.trailerBytes = trailerBytes;
      const removed = [];
      if (trailerBytes > 0) removed.push({ kind: "marshal-decoy-trailer", count: trailerBytes });
      removed.push({ kind: "co_consts-weave-decoys", count: reversed.stats.decoysRemoved });
      return { text: reversed.buffer, removed, residual: undefined, confidence: "high", stats };
    }
    // Could not reverse with confidence (e.g. BLA equal-tuple Q, or decoy traits
    // that survive re-serialization): honest residual, original root preserved.
    stats.hardened = true;
    stats.weaveReversed = false;
    if (reversed.stats.verifyError) stats.weaveVerifyError = reversed.stats.verifyError;
    return {
      text: out,
      removed: trailerBytes > 0 ? [{ kind: "marshal-decoy-trailer", count: trailerBytes }] : [],
      residual: `BLA structural co_consts weave: ${decoys} decoy \`return None\` code objects remain inside the root object (not reversed with confidence); ${trailerBytes > 0 ? `marshal decoy trailer (${trailerBytes} B) removed; ` : ""}original code object preserved byte-for-byte`,
      confidence: "medium",
      stats,
    };
  }

  // Trailer-only mode: truncating the trailer recovers the original bytes.
  stats.hardened = true;
  stats.trailerBytes = trailerBytes;
  return {
    text: out,
    removed: trailerBytes > 0 ? [{ kind: "marshal-decoy-trailer", count: trailerBytes }] : [],
    residual: undefined,
    confidence: "high",
    stats,
  };
}

export { PYC_TRAILER_MARKERS };