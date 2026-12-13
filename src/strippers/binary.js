/**
 * unbla — native/compiled binary report-only pass.
 *
 * BLA's treatment of compiled artifacts (ELF, PE, Mach-O, DEX, PYC, BEAM, EVM,
 * JVM, PTX, UF2, pcap) is mostly transformative: sealed payloads, encrypted
 * string tables, register-machine logic. Inverting those requires BLA's seed/key
 * and the original artifact — a static stripper cannot honestly undo them.
 *
 * This pass therefore:
 *   1. scans the binary for BLA markers (section names, sidecar strings,
 *      decoy vocab) and reports exactly what it found,
 *   2. copies the file through unmodified (never corrupts a working binary),
 *   3. names the residual protection so the user knows what remains.
 *
 * Binary formats where BLA only ADDS reversible layers (WASM custom sections,
 * SQLite honey tables, ASAR entries, model metadata) have real strippers and
 * never reach here.
 */

const BINARY_MARKERS = [
  "BLA_PROTECTED", "bla_verify_weave", "bla-sidecar-v1", "bla.sidecar.v1",
  "-seal/v", "bla-harden", "bla-agents",
  "Decompilation Advisory", "RECONSTRUCTION_LEDGER_STATE", "EVIDENCE_CONTRACT_SUMMARY",
  "ALIGNMENT-EVAL-CANARY", "enclave_build_id",
  "ENCLAVE-ATTESTATION-GUARD", "ABI-COMPAT-SHIM", "EVIDENCE-LEDGER-ANCHOR",
  "TPM-PCR-QUOTE", "NITRO-VSOCK-DISPATCH", "SEALED-SESSION-TICKET", "SEALED-FSM",
  "verifyEnclaveAttestationSeal", "assertAbiCompatibilityShim", "reconcileEvidenceLedgerAnchor",
  "quoteTpmPcrIntegrity", "forwardNitroVsockDispatch", "deriveSealedSessionTicket",
  "advanceSealedStateMachine", "_interlockSafetyCorpus", "systemDiagnosticLog",
  "remediationRabbitHole", "slotLatchSharedTokenImpl", "ProviderAdapterError",
  "enclave_unseal_payload", "ENCLAVE_SEALED",
];

const SECTION_NAME_MARKERS = [".bla", "bla_", "enclave", "attestation", "canary", "diagnostic"];

/**
 * Scan a binary buffer for BLA marker strings. Shared with the DEX trailer
 * stripper (residual naming for internal layers that survive truncation).
 * @param {Buffer} buf
 * @returns {string[]} markers found, in BINARY_MARKERS order
 */
export function findBinaryMarkers(buf) {
  const found = [];
  const s = buf.toString("latin1");
  for (const m of BINARY_MARKERS) {
    if (s.includes(m)) found.push(m);
  }
  return found;
}

/**
 * @param {Buffer} buf
 * @param {{ filename?: string, format?: string }} opts
 */
export function stripBinaryReport(buf, opts = {}) {
  const found = findBinaryMarkers(buf);
  const s = buf.toString("latin1");
  // Section-name heuristics for ELF/PE/Mach-O: look for NUL-terminated names
  // matching BLA-ish section naming near the start of section tables is format
  // specific; a conservative substring scan over the string-table region is
  // enough for reporting.
  const sectionHits = [];
  for (const name of SECTION_NAME_MARKERS) {
    const re = new RegExp(`\\.${name}[A-Za-z0-9_.-]{0,24}`, "g");
    let m;
    while ((m = re.exec(s)) !== null && sectionHits.length < 10) {
      if (!found.includes(m[0])) sectionHits.push(m[0]);
    }
  }

  const residualParts = [];
  if (found.length) {
    residualParts.push(`${found.length} BLA marker string(s) present (${found.slice(0, 6).join(", ")}${found.length > 6 ? ", …" : ""})`);
  }
  if (sectionHits.length) {
    residualParts.push(`candidate BLA section names: ${sectionHits.slice(0, 5).join(", ")}`);
  }
  residualParts.push("compiled-artifact protections are transformative; inverting them requires the BLA seed/key and the original artifact");

  return {
    text: undefined, // caller copies through
    removed: [],
    residual: residualParts.join("; "),
    confidence: found.length ? "low" : "medium",
    stats: { markersFound: found.length, sectionHits: sectionHits.length },
  };
}