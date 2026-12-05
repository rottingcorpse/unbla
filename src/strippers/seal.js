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
  if (typeof source !== "string" || !GATE_MARKER_RE.test(source)) {
    return { text: source, patches: 0, residual: null };
  }
  let text = source;
  const counts = { sidecar: 0, selfDigest: 0, sibling: 0, python: 0 };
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
  const total = counts.sidecar + counts.selfDigest + counts.sibling + counts.python;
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
      `python=${counts.python})`,
  };
}