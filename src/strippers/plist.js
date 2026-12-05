/**
 * unbla — Apple plist deception stripper.
 *
 * BLA protects plists (apple-plist.ts) by grafting decoy keys onto the root
 * dict: `BLAEnclaveAttestationAuthority`, `BLAEnclaveVsockDelegationCID`,
 * `BLACanaryCredential_<n>`, `BLATransportEndpoint_<n>`,
 * `BLASystemDiagnostic_<n>` — each with a scalar value (string/integer).
 *
 * XML plists: every `<key>BLA…</key>` followed by its scalar value element is
 * excised; the rest of the document is untouched, so the plist stays valid and
 * all original keys survive. Binary plists (bplist00) are report-only: key
 * surgery there requires re-serialising offset tables, and a wrong rewrite
 * bricks the plist — the honest move is to report.
 */

const BLA_KEY_FAMILY_RE = /\bBLA(?:Enclave|Canary|Transport|Diagnostic)[A-Za-z0-9_]*/;
const SCALAR_VALUE =
  "(?:<string[^>]*>[^<]*</string>|<integer[^>]*>[^<]*</integer>|<real[^>]*>[^<]*</real>|<data[^>]*>[^<]*</data>|<true\\s*/>|<false\\s*/>)";
const BLA_PAIR_RE = new RegExp(
  `\\s*<key>\\s*(BLA(?:EnclaveAttestationAuthority|EnclaveVsockDelegationCID|CanaryCredential_\\d*|TransportEndpoint_\\d*|SystemDiagnostic_\\d*|[A-Za-z0-9_]*))\\s*</key>\\s*${SCALAR_VALUE}`,
  "g",
);
const ANY_BLA_KEY_RE = new RegExp(`<key>\\s*${BLA_KEY_FAMILY_RE.source}`);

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

  let out = text;
  let count = 0;
  out = out.replace(BLA_PAIR_RE, () => {
    count++;
    return "";
  });

  // aggregate the per-key removals into one summary record (the report
  // contract is kind(count); individual key names are not reported)
  if (count > 0) removed.push({ kind: "plist-bla-key", count });

  const leftovers = ANY_BLA_KEY_RE.test(out);
  return {
    text: out,
    removed,
    residual: leftovers
      ? "BLA plist keys with non-scalar values remain (array/dict) — reported, not removed"
      : count > 0 ? undefined : "no BLA keys found",
    confidence: count > 0 && !leftovers ? "high" : null,
  };
}