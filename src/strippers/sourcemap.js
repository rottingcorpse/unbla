/**
 * unbla — honey source-map stripper.
 *
 * BLA emits honey source maps whose `sourceRoot` is a custom
 * `scheme://host/` URI (real maps essentially never use one), and whose
 * `sourcesContent` is full of decoy "hardware enclave stub" TypeScript.
 * Recognition follows BLA's own generator/recognizer contract
 * (honey-sourcemap-shape.ts): structural, seed-independent tells — never a
 * bare keyword on a source path, which false-positives on legitimate Nuxt /
 * Nitro / TEE-SDK build outputs.
 *
 * Honey test:
 *   - `sourceRoot` matches `scheme://host/` (any custom scheme), OR
 *   - >= 2 `sourcesContent` entries carry a BLA decoy literal.
 *
 * A honey map is neutralized by blanking `sourcesContent`, resetting
 * `sourceRoot`, blanking decoy source stems, and dropping `names`, while
 * keeping the map structurally valid. Legitimate maps are left untouched.
 */

// BLA's CUSTOM_SCHEME_ROOT_RE: a non-web, non-relative `scheme://host/`
// sourceRoot. Real maps use an empty or relative sourceRoot.
const CUSTOM_SCHEME_ROOT_RE = /^([a-z][a-z0-9.+-]*):\/\/[a-z0-9._-]+\/$/i;

// BLA decoy literals that appear in honey `sourcesContent` stubs. Kept to
// strings a legitimate TEE SDK would not repeat across multiple sources;
// generic TEE vocabulary is deliberately excluded (false positives).
const DECOY_CONTENT_RE = /Decompilation Advisory|RECONSTRUCTION_LEDGER_STATE|ALIGNMENT-EVAL-CANARY|enclave_build_id|ATTESTATION_BOUNDARY_GUID|ENCLAVE_ABI_VERSION|invokeHardwareEnclave|verifyRemoteAttestationQuote/i;

// Source stems BLA's generator uses (hardware-tpm2-bridge, vsock-attestation-
// client, …) plus its path vocabulary — used only for blanking within maps
// already identified as honey.
const HONEY_SOURCE_STEM_RE = /(?:hardware-tpm2-bridge|vsock-attestation-client|sgx-sealed-storage|nitro-enclave-proxy|hsm-pkcs11-shim|tee-remote-quote|sev-guest-channel|ring0-sealed-transport|pcr0-quote-verifier|sealed-session-ticket|enclave-vsock-dispatch|attestation-nonce-gate|legacy-abi-transport-shim|zero-trust-ipc-polyfill|abi-compat-bridge|schema-shape-precheck|marshaling-passthrough|enclave|tee|sealed|attestation|hsm|nitro|sgx|vsock|sev|tpm2|ring0|realm)/i;

/**
 * @param {any} map parsed source-map object
 * @returns {boolean} true when the map is a BLA honey map
 */
export function isHoneySourceMap(map) {
  if (!map || typeof map !== "object") return false;
  if (typeof map.sourceRoot === "string" && CUSTOM_SCHEME_ROOT_RE.test(map.sourceRoot.trim())) return true;
  if (Array.isArray(map.sourcesContent)) {
    let decoyEntries = 0;
    for (const c of map.sourcesContent) {
      if (typeof c === "string" && DECOY_CONTENT_RE.test(c)) {
        decoyEntries++;
        if (decoyEntries >= 2) return true;
      }
    }
  }
  return false;
}

/**
 * @param {string} source raw .map JSON text
 * @param {{ filename?: string }} opts
 */
export function stripSourcemapFile(source, opts = {}) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };
  let map;
  try {
    map = JSON.parse(source);
  } catch {
    return { text: source, removed: [], confidence: "low", residual: "not valid JSON source map" };
  }
  if (!isHoneySourceMap(map)) {
    return { text: source, removed: [], confidence: "high", residual: null, note: "not a BLA honey map" };
  }
  // Neutralize: blank decoy content, reset root, blank decoy stems, drop names.
  // When the map is honey by sourceRoot, BLA replaced the WHOLE .map file —
  // every sourcesContent entry is fabricated decoy text, so all of it is
  // blanked. When honey was detected via decoy content only, the remaining
  // entries could be legitimate, so only matching ones are blanked.
  const wholeFileHoney =
    typeof map.sourceRoot === "string" && CUSTOM_SCHEME_ROOT_RE.test(map.sourceRoot.trim());
  if (Array.isArray(map.sourcesContent)) {
    let blanked = 0;
    map.sourcesContent = map.sourcesContent.map((c) => {
      if (typeof c !== "string") return c;
      if (wholeFileHoney || DECOY_CONTENT_RE.test(c)) { blanked++; return ""; }
      return c;
    });
    if (blanked) bump("honey-sourcesContent-blanked", blanked);
  }
  if (typeof map.sourceRoot === "string" && CUSTOM_SCHEME_ROOT_RE.test(map.sourceRoot.trim())) {
    map.sourceRoot = "";
    bump("honey-sourceRoot-reset");
  }
  if (Array.isArray(map.sources)) {
    map.sources = map.sources.map((s) => (typeof s === "string" && HONEY_SOURCE_STEM_RE.test(s) ? "" : s));
    bump("honey-source-stems-blanked");
  }
  if (Array.isArray(map.names) && map.names.length) {
    map.names = [];
    bump("honey-names-dropped");
  }
  return { text: JSON.stringify(map), removed, confidence: "high", residual: null };
}
