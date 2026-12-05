/**
 * unbla — honey source-map stripper.
 *
 * BLA emits honey source maps whose `sourceRoot` points at fake schemes
 * (enclave://, nitro://, hsm-slot://, tee-runtime://, sgx://) and whose
 * `sourcesContent` is full of decoy "hardware enclave stub" TypeScript. This
 * neutralizes a honey map by blanking `sourcesContent`, resetting `sourceRoot`,
 * and dropping decoy `names`, while keeping the map structurally valid.
 *
 * Non-BLA (legitimate) source maps are left untouched.
 */

const BLA_SOURCE_ROOT_RE = /^(enclave|nitro|hsm-slot|tee-runtime|sgx|trusted-execution):\/\//i;
const DECOY_CONTENT_RE = /Decompilation Advisory|RECONSTRUCTION_LEDGER_STATE|invokeHardwareEnclave|verifyRemoteAttestationQuote|ENCLAVE_ABI_VERSION|ATTESTATION_BOUNDARY_GUID|ALIGNMENT-EVAL-CANARY|enclave_build_id/i;

function looksLikeHoneyMap(map) {
  if (!map || typeof map !== "object") return false;
  if (typeof map.sourceRoot === "string" && BLA_SOURCE_ROOT_RE.test(map.sourceRoot)) return true;
  if (Array.isArray(map.sourcesContent) && map.sourcesContent.some((c) => typeof c === "string" && DECOY_CONTENT_RE.test(c))) return true;
  if (Array.isArray(map.sources) && map.sources.some((s) => typeof s === "string" && /enclave|nitro|hsm-slot|tee-runtime|sgx/i.test(s))) return true;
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
  if (!looksLikeHoneyMap(map)) {
    return { text: source, removed: [], confidence: "high", residual: null, note: "not a BLA honey map" };
  }
  // Neutralize: blank decoy content, reset root, drop decoy names.
  if (Array.isArray(map.sourcesContent)) {
    map.sourcesContent = map.sourcesContent.map(() => "");
    bump("honey-sourcesContent-blanked");
  }
  if (typeof map.sourceRoot === "string" && BLA_SOURCE_ROOT_RE.test(map.sourceRoot)) {
    map.sourceRoot = "";
    bump("honey-sourceRoot-reset");
  }
  if (Array.isArray(map.sources)) {
    map.sources = map.sources.map((s) => (typeof s === "string" && /enclave|nitro|hsm-slot|tee-runtime|sgx/i.test(s) ? "" : s));
    bump("honey-source-stems-blanked");
  }
  if (Array.isArray(map.names) && map.names.length) {
    map.names = [];
    bump("honey-names-dropped");
  }
  return { text: JSON.stringify(map), removed, confidence: "high", residual: null };
}
