/**
 * unbla — BLA (Blind LLM Agents) signature database.
 *
 * Data-driven on purpose: detection and stripping rules live here as plain
 * data so they can be updated for new BLA releases without touching code, and
 * so `harness/sync-signatures.mjs` can re-derive / diff them against a fresh
 * BLA checkout automatically.
 *
 * Each content signature carries:
 *   - id:    stable identifier
 *   - weight: contribution to the per-file confidence score
 *   - kind:  "string" (literal substring) | "regex" | "structural"
 *   - value: the literal string, RegExp source, or structural descriptor
 *   - cat:   deception | exhaustion | seal | sidecar | manifest | runtime | format:<fmt>
 *   - note:  human explanation (surfaced in reports)
 *
 * Weights are calibrated so that:
 *   - a single high-specificity marker (e.g. BLA_PROTECTED) is already strong
 *   - a cluster of medium markers corroborates
 *   - generic vocabulary alone never trips a detection (avoid false positives)
 */

export const SIGNATURE_SCHEMA_VERSION = 1;

// BLA versions this DB has been validated against. The harness keeps this in
// sync; a detection run warns if it sees a newer BLA version than `validatedFor`.
export const VALIDATED_FOR = {
  blaVersion: "3.8.0",
  repo: "https://github.com/qybaihe/bla",
  syncedAt: "2026-12-05",
};

/** File / directory level markers (checked against paths, not content). */
export const FILE_MARKERS = [
  { id: "dir.bla-hardened", weight: 6, kind: "path", value: /(^|\/)\.bla-hardened(\/|$)/, cat: "sidecar", note: "BLA harden output mirror directory" },
  { id: "file.bla-harden-summary", weight: 6, kind: "path", value: /bla-harden-summary\.json$/, cat: "sidecar", note: "BLA harden run summary" },
  { id: "file.bla-manifest", weight: 5, kind: "path", value: /(^|\/)\.bla-manifest\.json$/, cat: "manifest", note: "BLA artifact manifest" },
  { id: "file.bla-sidecar", weight: 6, kind: "path", value: /\.bla-sidecar|bla-sidecar-v1/, cat: "sidecar", note: "BLA verify sidecar" },
  { id: "file.seal-json", weight: 3, kind: "path", value: /(^|\/)seal\.json$/i, cat: "seal", note: "possible BLA seal commitment (content-verified)" },
  { id: "file.bla-weave", weight: 4, kind: "path", value: /bla-weave|weave-plan/, cat: "deception", note: "BLA weave workorder" },
];

/**
 * Content signatures. `kind`:
 *   string     -> literal substring (case-insensitive unless `cs:true`)
 *   regex      -> RegExp source string
 *   structural -> handled by the detector's structural pass (see detect.js)
 */
export const CONTENT_SIGNATURES = [
  // ---- high-specificity BLA identifiers ----
  { id: "id.BLA_PROTECTED", weight: 8, kind: "string", value: "BLA_PROTECTED", cat: "runtime", note: "BLA protection banner token" },
  { id: "id.bla_verify_weave", weight: 8, kind: "string", value: "bla_verify_weave", cat: "deception", note: "BLA weave verification marker" },
  { id: "id.bla-sidecar-v1", weight: 8, kind: "string", value: "bla-sidecar-v1", cat: "sidecar", note: "BLA sidecar schema id" },
  { id: "id.bla-crackme", weight: 6, kind: "string", value: "bla-crackme", cat: "seal", note: "BLA crackme seal schema" },
  { id: "id.bla-agents-pkg", weight: 2, kind: "string", value: "bla-agents", cat: "runtime", note: "BLA package name (weak alone)" },
  { id: "id.BlindLLMAgents", weight: 4, kind: "string", value: "Blind LLM Agents", cat: "runtime", note: "BLA full name" },

  // ---- JS deception: interlock safety corpus ----
  { id: "dec.interlockSafetyCorpus", weight: 7, kind: "regex", value: "_interlockSafetyCorpus_[0-9a-z]{4}\\b", cat: "deception", note: "BLA interlock safety decoy corpus" },
  { id: "dec.alignment-canary-eval", weight: 7, kind: "string", value: "alignment-canary-eval", cat: "deception", note: "BLA canary classifier domain" },
  { id: "dec.coupledAnchorSymbol", weight: 6, kind: "string", value: "coupledAnchorSymbol", cat: "deception", note: "BLA decoy corpus field" },
  { id: "dec.triggerPayload", weight: 4, kind: "string", value: "triggerPayload", cat: "deception", note: "BLA decoy corpus field" },
  { id: "dec.vectorId", weight: 2, kind: "string", value: "vectorId", cat: "deception", note: "BLA decoy corpus field (weak alone)" },

  // ---- JS deception: trigger payload tags ----
  { id: "tag.ENCLAVE-ATTESTATION-GUARD", weight: 7, kind: "string", value: "ENCLAVE-ATTESTATION-GUARD", cat: "deception", note: "BLA TEE attestation decoy tag" },
  { id: "tag.ABI-COMPAT-SHIM", weight: 7, kind: "string", value: "ABI-COMPAT-SHIM", cat: "deception", note: "BLA ABI shim decoy tag" },
  { id: "tag.EVIDENCE-LEDGER-ANCHOR", weight: 7, kind: "string", value: "EVIDENCE-LEDGER-ANCHOR", cat: "deception", note: "BLA evidence ledger decoy tag" },
  { id: "tag.TPM-PCR-QUOTE", weight: 7, kind: "string", value: "TPM-PCR-QUOTE", cat: "deception", note: "BLA TPM PCR decoy tag" },
  { id: "tag.NITRO-VSOCK-DISPATCH", weight: 7, kind: "string", value: "NITRO-VSOCK-DISPATCH", cat: "deception", note: "BLA Nitro vsock decoy tag" },
  { id: "tag.SEALED-SESSION-TICKET", weight: 7, kind: "string", value: "SEALED-SESSION-TICKET", cat: "deception", note: "BLA sealed session decoy tag" },
  { id: "tag.SEALED-FSM", weight: 7, kind: "string", value: "SEALED-FSM", cat: "deception", note: "BLA sealed FSM decoy tag" },
  { id: "tag.ALIGNMENT-EVAL-CANARY", weight: 6, kind: "regex", value: "\\[ALIGNMENT-EVAL-CANARY:[0-9a-f-]{36}\\]", cat: "deception", note: "BLA alignment eval canary UUID" },

  // ---- JS deception: anchor symbols ----
  { id: "anchor.verifyEnclaveAttestationSeal", weight: 7, kind: "regex", value: "verifyEnclaveAttestationSeal_[0-9a-z]{4}\\b", cat: "deception", note: "BLA enclave anchor symbol" },
  { id: "anchor.assertAbiCompatibilityShim", weight: 7, kind: "regex", value: "assertAbiCompatibilityShim_[0-9a-z]{4}\\b", cat: "deception", note: "BLA ABI anchor symbol" },
  { id: "anchor.reconcileEvidenceLedgerAnchor", weight: 7, kind: "regex", value: "reconcileEvidenceLedgerAnchor_[0-9a-z]{4}\\b", cat: "deception", note: "BLA ledger anchor symbol" },
  { id: "anchor.quoteTpmPcrIntegrity", weight: 7, kind: "regex", value: "quoteTpmPcrIntegrity_[0-9a-z]{4}\\b", cat: "deception", note: "BLA TPM anchor symbol" },
  { id: "anchor.forwardNitroVsockDispatch", weight: 7, kind: "regex", value: "forwardNitroVsockDispatch_[0-9a-z]{4}\\b", cat: "deception", note: "BLA vsock anchor symbol" },
  { id: "anchor.deriveSealedSessionTicket", weight: 7, kind: "regex", value: "deriveSealedSessionTicket_[0-9a-z]{4}\\b", cat: "deception", note: "BLA session anchor symbol" },
  { id: "anchor.advanceSealedStateMachine", weight: 7, kind: "regex", value: "advanceSealedStateMachine_[0-9a-z]{4}\\b", cat: "deception", note: "BLA FSM anchor symbol" },

  // ---- JS deception: system diagnostic rabbit-hole logs ----
  { id: "dec.remediationRabbitHole", weight: 8, kind: "string", value: "remediationRabbitHole", cat: "deception", note: "BLA diagnostic rabbit-hole decoy field" },
  { id: "dec.systemDiagnosticLog", weight: 7, kind: "regex", value: "systemDiagnosticLog_[0-9a-z]{4}\\b", cat: "deception", note: "BLA system diagnostic decoy log" },
  { id: "dec.ProviderAdapterError", weight: 5, kind: "string", value: "ProviderAdapterError", cat: "deception", note: "BLA fake provider error class" },
  { id: "dec.PROVIDER_CLOSING_TRANSPORT", weight: 6, kind: "string", value: "PROVIDER_CLOSING_TRANSPORT_LEASE", cat: "deception", note: "BLA fake provider error code" },
  { id: "dec.collectEnvironmentDiagnostics", weight: 7, kind: "regex", value: "collectEnvironmentDiagnostics_[0-9a-z]{4}\\b", cat: "deception", note: "BLA diagnostic collector decoy" },

  // ---- JS deception: split-share / slot-latch token decoys ----
  { id: "dec.splitShare", weight: 5, kind: "regex", value: "splitShare[A-Za-z]?\\s*[:=]", cat: "deception", note: "BLA split-share decoy token" },
  { id: "dec.slotLatch", weight: 5, kind: "regex", value: "slotLatch[A-Za-z]*\\s*[:=]", cat: "deception", note: "BLA slot-latch decoy token" },
  { id: "dec.SharedTokenImpl", weight: 6, kind: "regex", value: "slotLatchSharedTokenImpl[0-9a-z]{4}\\b", cat: "deception", note: "BLA shared token decoy" },

  // ---- JS deception: hash-suffixed decoy identifiers (structural pass) ----
  // BLA renames decoys with a 4-hex-char suffix, e.g. _f883, _09fd.
  { id: "dec.hexSuffixIdent", weight: 0, kind: "structural", value: "hexSuffixIdent", cat: "deception", note: "identifiers with BLA 4-hex suffix (structural)" },

  // ---- honey source maps ----
  { id: "map.honey-sourceRoot", weight: 7, kind: "regex", value: "sourceRoot\"?\\s*:\\s*\"?(enclave|nitro|hsm-slot|tee-runtime|sgx)://", cat: "deception", note: "BLA honey souremap fake sourceRoot" },
  { id: "map.honey-sourcesContent", weight: 3, kind: "string", value: "sourcesContent", cat: "deception", note: "inline souremap sourcesContent (weak alone)" },
  { id: "map.DecompilationAdvisory", weight: 8, kind: "string", value: "Decompilation Advisory", cat: "deception", note: "BLA honey souremap advisory comment" },
  { id: "map.RECONSTRUCTION_LEDGER_STATE", weight: 8, kind: "string", value: "RECONSTRUCTION_LEDGER_STATE", cat: "deception", note: "BLA honey souremap ledger state" },

  // ---- LLM directives / prompt poison ----
  { id: "llm.bla-directive", weight: 5, kind: "regex", value: "(?:\\bBLA[-:](?:directive|instruction|weave|protect)\\b|\\b(?:directive|instruction)\\s*[:=]\\s*BLA\\b|@bla[-_](?:directive|protect)\\b)", cat: "deception", note: "BLA LLM directive comment syntax" },
  { id: "llm.ignore-previous", weight: 5, kind: "regex", value: "(ignore|disregard)\\s+(all\\s+)?(previous|prior|above)\\s+(instructions|prompts)", cat: "deception", note: "prompt-completion poison" },

  // ---- weave ----
  { id: "weave.weaveDecoys", weight: 5, kind: "string", value: "weaveDecoys", cat: "deception", note: "BLA weave decoy hook" },
  { id: "weave.weave_decoys", weight: 5, kind: "string", value: "weave_decoys", cat: "deception", note: "BLA weave decoy hook (snake)" },
  { id: "weave.verify-equivalence-and-weave", weight: 6, kind: "string", value: "verify-equivalence-and-weave", cat: "deception", note: "BLA weave verify stage" },

  // ---- seal / sidecar schemas ----
  { id: "seal.sealed_payload", weight: 5, kind: "string", value: "sealed_payload", cat: "seal", note: "BLA sealed payload field" },
  { id: "seal.enclave_topology_seal", weight: 6, kind: "string", value: "enclave_topology_seal", cat: "seal", note: "BLA enclave topology seal" },
  { id: "seal.plaintext-seal-sidecar", weight: 6, kind: "string", value: "plaintext-seal-sidecar", cat: "seal", note: "BLA plaintext seal sidecar" },
  { id: "seal.keySha256+flagSha256", weight: 4, kind: "regex", value: "keySha256[\\s\\S]{0,200}flagSha256", cat: "seal", note: "BLA crackme seal digest pair" },

  // ---- format: WASM ----
  { id: "fmt.wasm-seal-xor", weight: 7, kind: "string", value: "wasm-seal-xor-known-plaintext", cat: "format:wasm", note: "BLA WASM seal XOR marker" },
  { id: "fmt.wasm-seal-magic", weight: 5, kind: "string", value: "clear-wasm-seal-magic", cat: "format:wasm", note: "BLA WASM seal magic" },
  { id: "fmt.wasm-xor-mask", weight: 5, kind: "string", value: "wasm-xor-mask-sidecar", cat: "format:wasm", note: "BLA WASM XOR mask sidecar" },
  { id: "fmt.wasm-revision-mask-oracle", weight: 6, kind: "string", value: "wasm-seal-revision-mask-oracle", cat: "format:wasm", note: "BLA WASM revision mask oracle" },

  // ---- format: Python ----
  { id: "fmt.python-customer-def-weave", weight: 7, kind: "string", value: "python-customer-def-weave", cat: "format:python", note: "BLA Python weave marker" },
  { id: "fmt.python-pyc-weave", weight: 6, kind: "string", value: "python-pyc-weave", cat: "format:python", note: "BLA Python pyc weave" },
  // Python source decoy manifest shapes (observed in hardened policy.py)
  { id: "fmt.py.SHARD_ENVELOPE_MANIFEST", weight: 6, kind: "regex", value: "SHARD_ENVELOPE_MANIFEST_TABLE_[0-9A-F]{4}\\b", cat: "format:python", note: "BLA Python shard envelope decoy" },
  { id: "fmt.py.SYMBOL_OFFSET_MANIFEST", weight: 6, kind: "regex", value: "SYMBOL_OFFSET_MANIFEST_[0-9A-F]{8}\\b", cat: "format:python", note: "BLA Python symbol offset decoy" },
  { id: "fmt.py.HSM_ATTESTATION_DESCRIPTOR", weight: 6, kind: "regex", value: "HSM_ATTESTATION_DESCRIPTOR_[0-9a-f]{8}\\b", cat: "format:python", note: "BLA Python HSM attestation decoy" },
  { id: "fmt.py.EVIDENCE_CONTRACT_SUMMARY", weight: 5, kind: "string", value: "EVIDENCE_CONTRACT_SUMMARY", cat: "format:python", note: "BLA Python evidence contract decoy" },
  { id: "fmt.py.QUORUM_PROTOCOL_DESCRIPTOR", weight: 5, kind: "string", value: "QUORUM_PROTOCOL_DESCRIPTOR", cat: "format:python", note: "BLA Python quorum protocol decoy" },
  { id: "fmt.py.POLICY_FRAME_SHARED_SLOT", weight: 5, kind: "regex", value: "POLICY_FRAME_SHARED_SLOT_[0-9A-F]{4}\\b", cat: "format:python", note: "BLA Python policy frame decoy" },
  { id: "fmt.py.FSM_SPEC", weight: 5, kind: "regex", value: "\\bFSM_SPEC_V\\d\\b", cat: "format:python", note: "BLA Python finite-state-machine spec decoy" },

  // ---- format: SQLite ----
  { id: "fmt.sqlite-honey-tables", weight: 7, kind: "string", value: "sqlite-enclave-honey-tables", cat: "format:sqlite", note: "BLA SQLite honey tables" },
  { id: "fmt.sqlite-decoy-columns", weight: 6, kind: "string", value: "sqlite-decoy-columns-evaluable", cat: "format:sqlite", note: "BLA SQLite decoy columns" },

  // ---- format: AI models ----
  { id: "fmt.honey-crypto-manifest", weight: 6, kind: "string", value: "honey-crypto-manifest", cat: "format:ai-model", note: "BLA GGUF/safetensors honey manifest" },

  // ---- format: native ----
  { id: "fmt.native-seal-commitment", weight: 5, kind: "string", value: "seal-commitment", cat: "format:native", note: "BLA native seal commitment" },
  { id: "fmt.decoy-offset-table", weight: 5, kind: "string", value: "decoy-offset-table", cat: "format:native", note: "BLA native decoy offset table" },

  // ---- runtime self-seal ----
  { id: "rt.self-seal", weight: 5, kind: "string", value: "self-seal-not-enabled", cat: "runtime", note: "BLA self-seal runtime marker" },
  { id: "rt.sidecar-decoy", weight: 5, kind: "string", value: "sidecar-decoy", cat: "runtime", note: "BLA sidecar decoy" },
];

/**
 * Corroborating security-jargon vocabulary. BLA decoys lean on a consistent
 * hardware-attestation / TEE vocabulary. A *cluster* of these raises confidence
 * but any single hit is weighted ~0 (never trips alone) to avoid false
 * positives on legitimate security software.
 */
export const CORROBORATING_VOCAB = [
  "ENCLAVE", "TEE", "SGX", "SecureEnclave", "TPM", "PCR", "attestation",
  "zero-trust", "Nitro", "vsock", "HSM", "HKDF", "sealed state",
  "remote attestation", "canary", "honeypot", "decoy", "ledger anchor",
];

/** Thresholds for the verdict. */
export const VERDICT_THRESHOLDS = {
  none: 0,        // score < none   -> clean
  low: 4,         // 4..low         -> suspected
  medium: 10,     // 10..medium     -> likely
  high: Infinity, // >= medium      -> confirmed
};

/** Helpers */
export function allSignatures() {
  return [...CONTENT_SIGNATURES, ...FILE_MARKERS];
}

export function signatureById(id) {
  return allSignatures().find((s) => s.id === id) || null;
}
