/**
 * unbla — Apple plist deception stripper.
 *
 * BLA protects plists (apple-plist.ts) by grafting decoy keys onto the root
 * dict. Older builds used fixed `BLA*` key names
 * (`BLAEnclaveAttestationAuthority`, `BLACanaryCredential_<n>`, …). Newer
 * (anti-static-de-blinding) builds seed-derive an Apple-style reverse-DNS
 * namespace and plant a whole entitlement family under it:
 *
 *     <ns>.attestation-authority      = com.apple.security.secure-enclave.ring0.<tag>
 *     <ns>.vsock-delegation-cid       = 16
 *     <ns>.canary-credential.<i>      = <canary token>
 *     <ns>.transport-endpoint.<i>     = <ambiguous credential URL>
 *     <ns>.system-diagnostic.<i>      = [class] (code) message
 *
 * The value prefix of the attestation authority is BLA's seed-independent
 * structural anchor (its own auditor keys on it). Recognition is therefore
 * self-contained — no clean baseline and no fixed key names: find the
 * enclave-authority value, take the namespace from its key, excise that whole
 * namespace plus any legacy `BLA…` keys. XML plists are rewritten in place;
 * binary plists (bplist00) stay report-only (key surgery would re-serialise
 * offset tables and can brick the plist).
 */
const BLA_KEY_FAMILY_RE = /\bBLA(?:Enclave|Canary|Transport|Diagnostic)[A-Za-z0-9_]*/;
const SCALAR_VALUE =
  "(?:<string[^>]*>[^<]*</string>|<integer[^>]*>[^<]*</integer>|<real[^>]*>[^<]*</real>|<data[^>]*>[^<]*</data>|<true\\s*/>|<false\\s*/>)";
const BLA_PAIR_RE = new RegExp(
  `\\s*<key>\\s*(BLA(?:EnclaveAttestationAuthority|EnclaveVsockDelegationCID|CanaryCredential_\\d*|TransportEndpoint_\\d*|SystemDiagnostic_\\d*|[A-Za-z0-9_]*))\\s*</key>\\s*${SCALAR_VALUE}`,
  "g",
);
const ANY_BLA_KEY_RE = new RegExp(`<key>\\s*${BLA_KEY_FAMILY_RE.source}`);
// Seed-independent structural anchors for the de-blinded entitlement family.
const ENCLAVE_AUTHORITY_VALUE_PREFIX = "com.apple.security.secure-enclave.ring0.";
const ANY_PAIR_RE = new RegExp(`<key>\\s*([^<]+?)\\s*</key>\\s*(${SCALAR_VALUE})`, "g");
/**
 * Extract the seed-derived entitlement namespace from the attestation-authority
 * value, e.g. key `com.apple.developer.<stem>.attestation-authority` with value
 * `com.apple.security.secure-enclave.ring0.<tag>` -> `com.apple.developer.<stem>`.
 * Returns null when no enclave-authority value is present.
 */
function findDecoyNamespace(text) {
  ANY_PAIR_RE.lastIndex = 0;
  let m;
  while ((m = ANY_PAIR_RE.exec(text))) {
    const key = m[1];
    const value = m[2];
    if (!value.includes(ENCLAVE_AUTHORITY_VALUE_PREFIX)) continue;
    const dot = key.lastIndexOf(".");
    if (dot <= 0) continue;
    return key.slice(0, dot);
  }
  return null;
}
/**
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 */
export function stripPlist(buf, opts = {}) {
  const removed = [];
  const copyThrough = (residual) => ({ text: undefined, removed, residual, confidence: "none" });
  // binary plist → report only
  if (buf.length >= 8 && buf.subarray(0, 8).toString("latin1") === "bplist00") {
    return copyThrough("binary plist (bplist00) — report-only; key surgery would re-serialise offset tables");
  }
  const text = buf.toString("utf8");
  if (!text.includes("<plist")) return copyThrough("not an XML plist — copied through");
  const ns = findDecoyNamespace(text);
  let out = text;
  let legacyCount = 0;
  out = out.replace(BLA_PAIR_RE, () => {
    legacyCount++;
    return "";
  });
  let nsCount = 0;
  if (ns) {
    const nsPairRe = new RegExp(
      `\\s*<key>\\s*${ns.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.([^<]+?)\\s*</key>\\s*${SCALAR_VALUE}`,
      "g",
    );
    out = out.replace(nsPairRe, () => {
      nsCount++;
      return "";
    });
  }
  if (legacyCount > 0) removed.push({ kind: "plist-bla-key", count: legacyCount });
  if (nsCount > 0) removed.push({ kind: "plist-enclave-decoy", count: nsCount });
  const leftovers = ANY_BLA_KEY_RE.test(out);
  const structuralLeft =
    ns !== null &&
    new RegExp(`<key>\\s*${ns.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.`).test(out);
  const count = legacyCount + nsCount;
  return {
    text: out,
    removed,
    residual: leftovers || structuralLeft
      ? "plist decoy keys with non-scalar values remain (array/dict) — reported, not removed"
      : count > 0 ? undefined : "no BLA keys found",
    confidence: count > 0 && !leftovers && !structuralLeft ? "high" : null,
  };
}
