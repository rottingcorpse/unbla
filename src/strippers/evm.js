/**
 * unbla — EVM bytecode deception stripper.
 *
 * BLA protects EVM contract bytecode (protectEvmBytecodeBuffer) by building:
 *
 *     hardened = base_runtime_code + STOP(0x00) padding + Solidity metadata trailer
 *
 * The trailer is a standard definite-length CBOR map followed by a 2-byte
 * big-endian length (the solc metadata convention). BLA grafts its fields in:
 * `bla: "[BLA-EVM-SHIELD]"`, `bla_evm_canary`, plus canary/diagnostic records.
 * At `bankrupt` intensity the padding is megabytes of 0x00 filler; at
 * `maximum` it is 64 KiB; at `balanced` there is no padding.
 *
 * Stripping mirrors BLA's own stripTerminalMetadata():
 *   1. read the 2-byte trailer length, locate the CBOR map;
 *   2. verify the map is BLA-protected (contains the shield marker / canary
 *      field) — a *legitimate* solc metadata trailer is never touched;
 *   3. truncate the trailer;
 *   4. remove the 0x00 (STOP) padding run immediately before it. Trailing STOP
 *      bytes after a terminal opcode are dead code — a contract never executes
 *      past RETURN/STOP/JUMP — so removal is semantics-preserving.
 *
 * The prefix (original runtime code) stays byte-exact. No EVM is available on
 * the host to execute-verify, so the harness verifies structurally: stripped
 * output must equal the clean fixture byte-for-byte.
 */

const SHIELD_MARKER = "[BLA-EVM-SHIELD]";
const CANARY_FIELD = "bla_evm_canary";
// Seed-independent structural anchors (mirroring BLA's readTerminalMetadata):
// a 16-hex canary value in the CBOR map plus canary-credential bait among its
// string values. Newer builds seed-derive the field keys and banner value, so
// the legacy marker/field checks alone no longer recognize them.
const SYNTHETIC_CANARY_RE = /AKIAIOSFODNN7EXAMPLE/;
const AMBIGUOUS_CREDENTIAL_URL_RE = /\bhttps?:\/[^/\s][^\s@]*:[^\s@/]+@/;

/**
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 */
export function stripEvm(buf, opts = {}) {
  const removed = [];
  const copyThrough = (residual) => ({ text: undefined, removed, residual, confidence: "none" });

  if (buf.length < 5) return copyThrough("too short to carry a metadata trailer");

  // --- locate the terminal metadata trailer (solc convention) ---
  const n = buf.readUInt16BE(buf.length - 2);
  if (n > buf.length - 2 || n === 0) return copyThrough("malformed trailer length — copied through");
  const trailerStart = buf.length - 2 - n;
  const trailer = buf.subarray(trailerStart, buf.length - 2);

  // definite-length CBOR map: high 3 bits of the first byte == 5 (major type)
  if (((trailer[0] >> 5) & 0x7) !== 5) return copyThrough("trailer is not a CBOR map — copied through");

  // --- only strip BLA trailers; genuine solc metadata must survive ---
  // Structural recognition: a 16-hex canary string plus canary-credential
  // bait (synthetic AWS key, ambiguous credential URL, or the legacy label)
  // among the trailer text. Legacy fixed markers remain accepted for
  // pre-de-blinding artifacts.
  const trailerLatin = trailer.toString("latin1");
  const canaryBait =
    SYNTHETIC_CANARY_RE.test(trailerLatin) ||
    AMBIGUOUS_CREDENTIAL_URL_RE.test(trailerLatin) ||
    trailer.includes("PROTECTED_CANARY_CREDENTIAL=");
  const has16HexCanary = /(?:^|[^0-9a-f])[0-9a-f]{16}(?:[^0-9a-f]|$)/.test(trailerLatin);
  const hasBla =
    trailer.includes(SHIELD_MARKER) ||
    trailer.includes(CANARY_FIELD) ||
    (canaryBait && has16HexCanary);
  if (!hasBla) return copyThrough("legitimate metadata trailer — untouched");

  let end = trailerStart;
  // --- remove STOP padding run before the trailer ---
  while (end > 0 && buf[end - 1] === 0x00) end--;
  const paddingBytes = trailerStart - end;
  if (end === 0) end = trailerStart; // never emit an empty contract

  removed.push({ kind: "evm-metadata-trailer", count: 1, bytes: n + 2 });
  if (paddingBytes > 0) removed.push({ kind: "evm-stop-padding", count: 1, bytes: paddingBytes });

  return {
    text: Buffer.from(buf.subarray(0, end)),
    removed,
    residual: undefined,
    confidence: "high",
  };
}