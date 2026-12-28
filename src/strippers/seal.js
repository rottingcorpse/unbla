/**
 * unbla — self-seal / sidecar-entanglement integrity-gate neutralizer (Tier 3).
 *
 * BLA binds an artifact to build-time digests so any byte modification is
 * rejected at runtime:
 *
 *   - sidecar-entanglement preamble: hashes the entry label + sibling bytes +
 *     a salt, compares against the embedded `__expected` hex, and throws
 *     "integrity binding mismatch" (hard mode) or flips the entangled binding
 *     (soft mode);
 *   - Python sidecar-entanglement preamble: the same strip⇒fail binding for
 *     `.py` entries (`_sc_hex_<tag> != _sc_expected_<tag>` → RuntimeError
 *     "integrity binding mismatch"; hard raise or soft fold). The optional
 *     `.pyc` loader-hook family is deliberately NOT flipped: unbla passes
 *     `.pyc` bytes through unchanged, so that binding still measures valid
 *     bytes after stripping;
 *   - self-seal measure helpers: hash the host's own canonical bytes (every
 *     occurrence of the embedded `selfExpected` literal zeroed) and each
 *     sibling against an embedded `expected` map, throwing "integrity check
 *     failed" (hard) or poisoning the digest (soft).
 *
 * After ANY stripping the bytes have necessarily changed, so both gate
 * families reject the artifact. Parity: flip the three gate comparisons to
 * `if (false)` — the gates keep computing their digests (harmless) but no
 * longer reject modified bytes. Only files carrying BLA's own gate markers
 * are touched; everything else passes through byte-identical. Fail-closed
 * behavior for genuinely missing files or broken environments is preserved —
 * that is not tamper rejection.
 *
 * This is enforcement disabling, not byte recovery: the stripped artifact is
 * a new artifact whose integrity gates no longer bind it to the pre-strip
 * build. The strip report says so, honestly.
 */

// BLA's own gate markers — the same strings BLA's detectors match. A file
// without one of these is never patched, no matter what else it contains.
const GATE_MARKER_RE =
  /"integrity binding mismatch"|"integrity check failed"|__blaSidecarDigest|var\s+__expected\s*=\s*"[0-9a-f]{64}"/;
const BROWSER_SEAL_GATE_MARKER = "~browser-seal-0-";
const BROWSER_SEAL_ASYNC_MARKER = "~self-digest-";
// Browser self-seal (3.15+, opt-in): intact/soft-skip binding word — non-zero
// with low byte 0x00, which contributes 0 to the opaque-seed derivation and
// keeps the parity gate open (same value BLA's own soft-skip path returns).
const BROWSER_SEAL_SKIP_WORD = 1073742080; // 0x40000100

function skipQuoted(text, i) {
  const q = text[i];
  i++;
  while (i < text.length) {
    if (text[i] === "\\") { i += 2; continue; }
    if (text[i] === q) return i + 1;
    i++;
  }
  return text.length;
}
function findBalancedBrace(text, openIdx) {
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === "`") { i = skipQuoted(text, i) - 1; continue; }
    if (ch === "/" && text[i + 1] === "/") { while (i < text.length && text[i] !== "\n") i++; continue; }
    if (ch === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i++;
      continue;
    }
    if (ch === "{") depth++;
    else if (ch === "}") { depth--; if (depth === 0) return i; }
  }
  return -1;
}
function findStatementEnd(text, from) {
  let paren = 0, bracket = 0, brace = 0;
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === "`") { i = skipQuoted(text, i) - 1; continue; }
    if (ch === "/" && text[i + 1] === "/") { while (i < text.length && text[i] !== "\n") i++; continue; }
    if (ch === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i++;
      continue;
    }
    if (ch === "(") paren++;
    else if (ch === ")") paren--;
    else if (ch === "[") bracket++;
    else if (ch === "]") bracket--;
    else if (ch === "{") brace++;
    else if (ch === "}") brace--;
    else if (ch === ";" && paren === 0 && bracket === 0 && brace === 0) return i;
  }
  return -1;
}
/**
 * Neutralize BLA browser self-seal bindings (3.15+). The binding variable is
 * computed by a self-checking IIFE (sync `Function.prototype.toString` or
 * async `fetch`+`crypto.subtle`) and folded into the opaque seed; any edit to
 * the sealed bytes flips the parity gate and corrupts masked strings. Parity
 * patch: pin the binding to the intact soft-skip word so the stripped
 * artifact's seed stays valid naturally.
 */
function neutralizeBrowserSeal(text) {
  let patches = 0;
  let out = "";
  let cursor = 0;
  const syncRe = /var\s+([A-Za-z_$][\w$]*)\s*=\s*function\s*\(_v\)\s*\{/g;
  const asyncRe = /var\s+([A-Za-z_$][\w$]*)\s*=\s*await\s+async\s+function\s+[A-Za-z_$][\w$]*\s*\(\)\s*\{/g;
  const hits = [];
  for (const m of text.matchAll(syncRe)) {
    const open = m.index + m[0].length - 1;
    const close = findBalancedBrace(text, open);
    if (close === -1) continue;
    const body = text.slice(open, close + 1);
    if (!body.includes("_v & 0xffffff00") || !body.includes(String(BROWSER_SEAL_SKIP_WORD))) continue;
    const semi = findStatementEnd(text, close + 1);
    if (semi === -1) continue;
    hits.push({ start: m.index, end: semi + 1, name: m[1] });
  }
  for (const m of text.matchAll(asyncRe)) {
    const open = m.index + m[0].length - 1;
    const close = findBalancedBrace(text, open);
    if (close === -1) continue;
    const body = text.slice(open, close + 1);
    if (!body.includes("selfExpected") || !body.includes(BROWSER_SEAL_ASYNC_MARKER)) continue;
    let j = close + 1;
    while (j < text.length && /\s/.test(text[j])) j++;
    if (text[j] !== "(") continue;
    j++;
    while (j < text.length && /\s/.test(text[j])) j++;
    if (text[j] !== ")") continue;
    j++;
    while (j < text.length && /\s/.test(text[j])) j++;
    if (text[j] !== ";") continue;
    hits.push({ start: m.index, end: j + 1, name: m[1] });
  }
  if (hits.length === 0) return { text, patches: 0 };
  hits.sort((a, b) => a.start - b.start);
  for (const h of hits) {
    if (h.start < cursor) continue; // overlapping (never expected)
    out += text.slice(cursor, h.start);
    out += `var ${h.name} = ${BROWSER_SEAL_SKIP_WORD};`;
    cursor = h.end;
    patches++;
  }
  out += text.slice(cursor);
  return { text: out, patches };
}

// 1. Sidecar-entanglement preamble comparison (hard throw and soft binding
//    flip share this exact condition; `hex`/`__expected` are BLA-emitted names).
const SIDECAR_CMP_RE = /if\s*\(\s*hex\s*!==\s*__expected\s*\)/g;

// 2. Self-seal canonical self-digest comparison. Both the legacy
//    `_c.createHash("sha256").update(_canon).digest("hex")` and the current
//    `_mkHash().update(_canon).digest("hex")` shapes end in `.digest("hex")
//    !== selfExpected`. The span allows one level of nested parentheses but no
//    braces, so it cannot reach across the surrounding `if (selfBuf &&
//    /^[0-9a-f]{64}$/.test(selfExpected))` guard, and the placeholder-parity
//    check (`selfExpected !== _ph`, operand order reversed, no `.digest`)
//    never matches.
const SELF_DIGEST_CMP_RE =
  /if\s*\((?:[^{}()]|\((?:[^{}()])*\))*\.digest\("hex"\)\s*!==\s*selfExpected\s*\)/g;

// 3. Sibling expected-hash comparison (hard throw / soft poison share this
//    condition; `spKey`/`sibHex`/`expected` are BLA-emitted names).
const SIBLING_CMP_RE =
  /if\s*\(\s*expected\[\s*spKey\s*\]\s*&&\s*expected\[\s*spKey\s*\]\s*!==\s*sibHex\s*\)/g;

// 4. Python sidecar-entanglement preamble comparison (hard raise / soft fold
//    share this condition; `_sc_hex_`/`_sc_expected_` + tag are BLA-emitted
//    names). `if False:` keeps the indented body as a dead block — valid
//    Python, leading indentation untouched.
const PY_SIDECAR_CMP_RE = /if\s+_sc_hex_\w+\s*!=\s*_sc_expected_\w+\s*:/g;

/**
 * Neutralize BLA integrity gates in JS/HTML source text.
 *
 * @param {string} source file text (JS, CJS, ESM, or HTML with inline scripts)
 * @returns {{ text: string, patches: number, residual: string|null }}
 *   `patches` counts the flipped comparisons; `residual` is null when nothing
 *   was patched (including the no-marker pass-through).
 */
export function neutralizeIntegrityGates(source) {
  if (typeof source !== "string") {
    return { text: source, patches: 0, residual: null };
  }
  const hasLegacyGate = GATE_MARKER_RE.test(source);
  const hasBrowserSeal = source.includes(BROWSER_SEAL_GATE_MARKER) ||
    (source.includes(BROWSER_SEAL_ASYNC_MARKER) && source.includes("selfExpected"));
  if (!hasLegacyGate && !hasBrowserSeal) {
    return { text: source, patches: 0, residual: null };
  }
  let text = source;
  const counts = { sidecar: 0, selfDigest: 0, sibling: 0, python: 0, browserSeal: 0 };
  text = text.replace(SIDECAR_CMP_RE, () => {
    counts.sidecar++;
    return "if (false)";
  });
  text = text.replace(SELF_DIGEST_CMP_RE, () => {
    counts.selfDigest++;
    return "if (false)";
  });
  text = text.replace(SIBLING_CMP_RE, () => {
    counts.sibling++;
    return "if (false)";
  });
  text = text.replace(PY_SIDECAR_CMP_RE, () => {
    counts.python++;
    return "if False:";
  });
  if (hasBrowserSeal) {
    const bs = neutralizeBrowserSeal(text);
    if (bs.patches > 0) {
      text = bs.text;
      counts.browserSeal += bs.patches;
    }
  }
  const total = counts.sidecar + counts.selfDigest + counts.sibling + counts.python + counts.browserSeal;
  if (total === 0) {
    return { text: source, patches: 0, residual: null };
  }
  return {
    text,
    patches: total,
    residual:
      `${total} integrity-gate comparison(s) neutralized — self-seal parity: ` +
      `stripped bytes cannot match build-time digests, so the gates no longer ` +
      `reject the modified artifact (sidecar=${counts.sidecar}, ` +
      `self-digest=${counts.selfDigest}, sibling=${counts.sibling}, ` +
      `python=${counts.python}, browser-seal=${counts.browserSeal})`,
  };
}