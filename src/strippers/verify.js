/**
 * unbla — self-contained post-strip verification.
 *
 * Real users run unbla on a hardened artifact and do not have the original.
 * Clean fixtures are experiment oracles only. This module therefore proves a
 * strip succeeded from the STRIPPED ARTIFACT ALONE: each verifier checks the
 * format's own invariants plus the absence of the (structural) decoy traits
 * that BLA injects. It must never require or compare against a clean baseline.
 *
 * A verifier returns { ok, notes }. `ok: false` means the artifact cannot be
 * called successfully stripped (e.g. decoy halves still present, corrupt
 * container, or a report-only format whose protection was not undone).
 */
import { createHash } from "node:crypto";
import { hasBlaDecoyComment } from "./javascript.js";
import { BLA_ATTESTATION_BANNERS } from "../comment-pools.js";
import { countWasmFlowerBlocks } from "./wasm.js";
import { pycRootObjectEnd, countDecoyCodeObjects, PYC_TRAILER_MARKERS } from "./pyc.js";
import { parseZipArchive, recognizeDecoys } from "./archive.js";
import { parseBplist, decodeStringObject } from "./plist.js";
import { parseConstantPool } from "./jvm.js";
const PTX_STRUCT_DECOY_RE =
  /\.visible\s+\.entry\s+([A-Za-z_$%][A-Za-z0-9_$%]*)\s*\(\s*\.param\s+\.u64\s+\1_param_0\s*\)/;
const UF2_BLOCK_BYTES = 512;
const UF2_DATA_OFFSET = 32;
const UF2_DATA_BYTES = 476;
const UF2_FLAG_NOT_MAIN_FLASH = 0x00000001;
const UF2_FLAG_FILE_CONTAINER = 0x00001000;
const UF2_DECOY_NONCE_RE = /(?:^|\n)[a-z]{2,8}=[0-9a-f]{12,}(?:\n|$)/;
const PCAP_MAGIC_US = 0xa1b2c3d4;
const PCAP_MAGIC_NS = 0xa1b23c4d;
const PCAPNG_MAGIC = 0x0a0d0d0a;
const PCAP_MARKER = "[BLA-PCAP-SHIELD]";
const ENCLAVE_AUTHORITY_VALUE_PREFIX = "com.apple.security.secure-enclave.ring0.";
const BLA_PLIST_KEY_RE = /\bBLA(?:Enclave|Canary|Transport|Diagnostic)[A-Za-z0-9_]*/;
const STANDARD_BEAM_CHUNKS = new Set([
  "AtU8", "Atom", "Code", "StrT", "ImpT", "ExpT", "FunT", "LitT", "LocT",
  "Attr", "CInf", "Dbgi", "Docs", "Line", "Type", "Meta", "ExCk", "ExDc",
  "Abst", "Trac",
]);
const EVM_CANARY_RE =
  /AKIAIOSFODNN7EXAMPLE|PROTECTED_CANARY_CREDENTIAL=|\bhttps?:\/[^/\s][^\s@]*:[^\s@/]+@/;
const DEX_MAGIC_RE = /^dex\n03[5-9]|^dex\n0[34][0-9]/;
const DEX_ENCLAVE_DESC_RE = /Lcom\/enclave\/[A-Za-z0-9_$/]+;/g;
const DEX_TEE_ANCHOR = "Lcom/enclave/sgx/TeeAttestationBridge;";
function result(ok, notes) {
  return { ok, notes };
}
function balancedBraces(text) {
  let depth = 0;
  for (const ch of text) {
    if (ch === "{") depth++;
    else if (ch === "}") { depth--; if (depth < 0) return false; }
  }
  return depth === 0;
}
function adler32(buf) {
  let a = 1;
  let b = 0;
  for (let i = 0; i < buf.length; i++) {
    a = (a + buf[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}
function sha1(buf) {
  // Lazy import to keep this module dependency-free at load time.
  return createHash("sha1").update(buf).digest("hex");
}
const VERIFIERS = {
  ptx(buf) {
    const text = buf.toString("utf8");
    if (!text.trim()) return result(false, ["empty PTX output"]);
    if (!/\.version\s+\d|\.target\s+sm_/.test(text)) return result(false, ["no PTX version/target directive"]);
    if (PTX_STRUCT_DECOY_RE.test(text)) return result(false, ["structural decoy kernels remain"]);
    if (!balancedBraces(text)) return result(false, ["unbalanced braces"]);
    return result(true, ["no structural decoy kernels; brace-balanced PTX"]);
  },
  uf2(buf) {
    if (buf.length === 0) return result(false, ["empty UF2 output"]);
    if (buf.length % UF2_BLOCK_BYTES !== 0) return result(false, ["length is not a whole number of UF2 blocks"]);
    for (let off = 0; off < buf.length; off += UF2_BLOCK_BYTES) {
      if (
        buf.readUInt32LE(off) !== 0x0a324655 ||
        buf.readUInt32LE(off + 4) !== 0x9e5d5157 ||
        buf.readUInt32LE(off + UF2_BLOCK_BYTES - 4) !== 0x0ab16f30
      ) {
        return result(false, [`invalid UF2 magic at block ${off / UF2_BLOCK_BYTES}`]);
      }
      const flags = buf.readUInt32LE(off + 8);
      if ((flags & (UF2_FLAG_NOT_MAIN_FLASH | UF2_FLAG_FILE_CONTAINER)) !== 0) {
        const len = Math.min(buf.readUInt32LE(off + 16), UF2_DATA_BYTES);
        const payload = buf.subarray(off + UF2_DATA_OFFSET, off + UF2_DATA_OFFSET + len).toString("latin1");
        if (UF2_DECOY_NONCE_RE.test(payload) || payload.includes("[BLA-UF2-SHIELD]")) {
          return result(false, [`decoy block still present at block ${off / UF2_BLOCK_BYTES}`]);
        }
      }
    }
    return result(true, ["all blocks valid; no decoy nonce blocks"]);
  },
  pcap(buf) {
    if (buf.length < 24) return result(false, ["missing global header"]);
    const le = buf.readUInt32LE(0);
    const be = buf.readUInt32BE(0);
    const little = le === PCAP_MAGIC_US || le === PCAP_MAGIC_NS;
    if (!little && be !== PCAP_MAGIC_US && be !== PCAP_MAGIC_NS) {
      if (le === PCAPNG_MAGIC) return result(false, ["pcapng is report-only; capture unchanged"]);
      return result(false, ["invalid pcap global header"]);
    }
    const rd = (at) => (little ? buf.readUInt32LE(at) : buf.readUInt32BE(at));
    const linkType = rd(20) & 0xffff;
    let at = 24;
    let packets = 0;
    while (at + 16 <= buf.length) {
      const incl = rd(at + 8);
      const next = at + 16 + incl;
      if (next > buf.length) return result(false, ["truncated record table"]);
      const frame = buf.subarray(at + 16, next);
      if (frame.includes(PCAP_MARKER) || (linkType === 1 && isStructuralPcapDecoy(frame))) {
        return result(false, ["structural decoy frame remains"]);
      }
      packets++;
      at = next;
    }
    if (at !== buf.length) return result(false, ["trailing fragment in record table"]);
    return result(true, [`record table intact; ${packets} packet(s); no structural decoy frames`]);
  },
  plist(buf) {
    if (buf.length >= 8 && buf.subarray(0, 8).toString("latin1") === "bplist00") {
      let parsed;
      try {
        parsed = parseBplist(buf);
      } catch (e) {
        return result(false, [`not a canonical binary plist (${e.message})`]);
      }
      if ((parsed.objects[parsed.rootId][0] >> 4) !== 0xd) {
        return result(false, ["root object is not a dictionary"]);
      }
      const traits = [];
      for (const object of parsed.objects) {
        const s = decodeStringObject(object);
        if (s === null) continue;
        if (/^BLA[A-Za-z0-9_]*$/.test(s)) traits.push(`legacy key "${s.slice(0, 32)}"`);
        else if (s.includes(ENCLAVE_AUTHORITY_VALUE_PREFIX)) traits.push("enclave-authority value");
      }
      if (traits.length > 0) {
        return result(false, [`BLA plist decoy traits remain: ${traits.slice(0, 4).join(", ")}${traits.length > 4 ? `, … (${traits.length})` : ""}`]);
      }
      return result(true, [`valid binary plist (${parsed.objects.length} objects); no BLA decoy traits`]);
    }
    const text = buf.toString("utf8");
    if (!text.includes("<plist")) return result(false, ["not an XML plist"]);
    if (text.includes(ENCLAVE_AUTHORITY_VALUE_PREFIX)) {
      return result(false, ["enclave attestation decoy value remains"]);
    }
    if (BLA_PLIST_KEY_RE.test(text)) return result(false, ["legacy BLA plist keys remain"]);
    return result(true, ["no enclave namespace / legacy BLA keys remain"]);
  },
  evm(buf) {
    if (buf.length < 5) return result(true, ["too short to carry a trailer"]);
    const n = buf.readUInt16BE(buf.length - 2);
    if (n > 0 && n <= buf.length - 2) {
      const trailer = buf.subarray(buf.length - 2 - n, buf.length - 2);
      if ((trailer[0] >> 5) === 5 && EVM_CANARY_RE.test(trailer.toString("latin1"))) {
        return result(false, ["BLA metadata trailer remains"]);
      }
    }
    return result(true, ["no BLA-shaped metadata trailer"]);
  },
  beam(buf) {
    if (buf.length < 12) return result(false, ["too short for a BEAM container"]);
    if (buf.toString("latin1", 0, 4) !== "FOR1" || buf.toString("latin1", 8, 12) !== "BEAM") {
      return result(false, ["invalid FOR1/BEAM framing"]);
    }
    // Walk with the same padded/unpadded tolerance as the stripper.
    const parse = (padded) => {
      let at = 12;
      const names = [];
      while (at + 8 <= buf.length) {
        const name = buf.toString("latin1", at, at + 4);
        const size = buf.readUInt32BE(at + 4);
        if (at + 8 + size > buf.length) return null;
        names.push(name);
        at += 8 + size + (padded ? (4 - (size % 4)) % 4 : 0);
      }
      return at === buf.length ? names : null;
    };
    const names = parse(false) || parse(true);
    if (!names) return result(false, ["malformed BEAM chunk table"]);
    const nonStandard = names.filter((n) => !STANDARD_BEAM_CHUNKS.has(n));
    if (nonStandard.length > 0) {
      return result(false, [`non-standard decoy chunks remain: ${nonStandard.slice(0, 4).join(",")}`]);
    }
    return result(true, ["all chunks are standard OTP names"]);
  },
  dex(buf) {
    if (buf.length < 0x70) return result(false, ["short DEX"]);
    const magic = buf.toString("latin1", 0, 8);
    if (!/^dex\n03[5-9]\0$/.test(magic) && !/^dex\n040\0$/.test(magic)) {
      return result(false, ["invalid DEX magic"]);
    }
    const declared = buf.readUInt32LE(32);
    if (declared !== buf.length) return result(false, ["file_size mismatch"]);
    const storedSha = buf.subarray(12, 32).toString("hex");
    const actualSha = sha1(buf.subarray(32));
    if (storedSha !== actualSha) return result(false, ["sha1 header checksum mismatch"]);
    const storedAdler = buf.readUInt32LE(8);
    if (storedAdler !== adler32(buf.subarray(12))) return result(false, ["adler32 header checksum mismatch"]);
    const text = buf.toString("latin1");
    const descs = text.match(DEX_ENCLAVE_DESC_RE) || [];
    if (descs.length >= 8 && text.includes(DEX_TEE_ANCHOR)) {
      return result(false, ["decoy enclave descriptor run remains"]);
    }
    return result(true, ["DEX header checksums valid; no decoy descriptor run"]);
  },
  wasm(buf) {
    if (buf.length < 8 || buf.readUInt32LE(0) !== 0x6d736100) return result(false, ["invalid wasm magic"]);
    const text = buf.toString("latin1");
    if (/\bbla[-_][a-z0-9_-]*\b/i.test(text)) return result(false, ["BLA custom-section marker remains"]);
    if (countWasmFlowerBlocks(buf) > 0) return result(false, ["injected bytecode flower blocks remain"]);
    return result(true, ["valid wasm container; no flower blocks"]);
  },
  sqlite(buf) {
    if (buf.length < 100 || buf.toString("latin1", 0, 16) !== "SQLite format 3\0") {
      return result(false, ["invalid SQLite header"]);
    }
    return result(true, ["valid SQLite header"]);
  },
  gguf(buf) {
    if (buf.length < 16 || buf.toString("latin1", 0, 4) !== "GGUF") return result(false, ["invalid GGUF magic"]);
    return result(true, ["valid GGUF container"]);
  },
  safetensors(buf) {
    if (buf.length < 8) return result(false, ["too short"]);
    const hlen = Number(buf.readBigUInt64LE(0));
    if (hlen <= 0 || 8 + hlen > buf.length) return result(false, ["invalid safetensors header length"]);
    try {
      const header = JSON.parse(buf.subarray(8, 8 + hlen).toString("utf8"));
      const decoy = Object.keys(header).filter((k) => /^bla\.|^enclave\./.test(k));
      if (decoy.length) return result(false, ["decoy metadata keys remain"]);
    } catch {
      return result(false, ["unparseable safetensors header"]);
    }
    return result(true, ["header parses; no decoy keys"]);
  },
  asar(buf) {
    if (buf.length < 16) return result(false, ["too short"]);
    const headerSize = buf.readUInt32LE(4);
    const jsonLen = buf.readUInt32LE(12);
    if (headerSize < 8 || 16 + jsonLen > buf.length) return result(false, ["invalid asar header length"]);
    let root;
    try {
      root = JSON.parse(buf.subarray(16, 16 + jsonLen).toString("utf8"));
    } catch {
      return result(false, ["unparseable asar header"]);
    }
    if (!root || typeof root !== "object" || !root.files) {
      return result(false, ["asar root is not a directory node"]);
    }
    const base = 8 + headerSize;
    const problems = [];
    const walk = (dir, prefix) => {
      for (const [name, node] of Object.entries(dir.files || {})) {
        if (!node || typeof node !== "object") continue;
        if (node.files !== undefined && typeof node.files === "object") {
          walk(node, prefix + name + "/");
          continue;
        }
        if (node.link !== undefined || node.unpacked === true) continue;
        const off = Number(node.offset);
        const size = Number(node.size);
        if (!Number.isFinite(off) || !Number.isFinite(size) || off < 0 || size < 0 || base + off + size > buf.length) {
          problems.push(`${prefix + name}: out-of-range offset/size`);
          continue;
        }
        const content = buf.subarray(base + off, base + off + size);
        // Validate BLA's SHA-256 block-integrity metadata when present.
        if (node.integrity && node.integrity.algorithm === "SHA256" && Array.isArray(node.integrity.blocks)) {
          const bs = Number(node.integrity.blockSize) || 4 * 1024 * 1024;
          const blocks = node.integrity.blocks;
          const expected = Math.max(1, Math.ceil(content.length / bs));
          if (blocks.length !== expected) {
            problems.push(`${prefix + name}: integrity block count mismatch`);
          } else {
            for (let i = 0; i < expected; i++) {
              const hash = createHash("sha256")
                .update(content.subarray(i * bs, Math.min(content.length, (i + 1) * bs)))
                .digest("hex");
              if (hash !== blocks[i]) {
                problems.push(`${prefix + name}: integrity block ${i} mismatch`);
                break;
              }
            }
          }
        }
        if (/\.(js|cjs|mjs|jsx|ts|tsx|html?)$/i.test(name)) {
          const text = content.toString("utf8");
          if (/sourceMappingURL=(enclave|nitro):\/\//.test(text)) {
            problems.push(`${prefix + name}: honey sourcemap remains`);
          }
          if (/\(function _initRuntimeContextService[A-Za-z0-9_]*\(\)/.test(text)) {
            problems.push(`${prefix + name}: runtime carrier IIFE remains`);
          }
          if (hasBlaDecoyComment(text)) {
            problems.push(`${prefix + name}: BLA decoy comments remain`);
          }
        }
      }
    };
    walk(root, "");
    if (problems.length > 0) return result(false, problems.slice(0, 6));
    return result(true, ["asar header parses; embedded JS clean; integrity valid"]);
  },
  sourcemap(buf) {
    try {
      JSON.parse(buf.toString("utf8"));
    } catch {
      return result(false, ["unparseable sourcemap"]);
    }
    return result(true, ["sourcemap parses"]);
  },
  javascript(buf) {
    const text = buf.toString("utf8");
    if (/sourceMappingURL=(enclave|nitro):\/\//.test(text)) return result(false, ["honey sourcemap remains"]);
    if (/\(function _initRuntimeContextService[A-Za-z0-9_]*\(\)/.test(text)) {
      return result(false, ["runtime carrier IIFE remains"]);
    }
    if (hasBlaDecoyComment(text)) return result(false, ["BLA decoy block comments remain"]);
    return result(true, ["no additive decoy carriers"]);
  },
  typescript(buf) {
    return VERIFIERS.javascript(buf);
  },
  html(buf) {
    return VERIFIERS.javascript(buf);
  },
  python(buf) {
    const text = buf.toString("utf8");
    if (text.includes("[BLA-PY-SHIELD]")) return result(false, ["BLA Python shield marker remains"]);
    if (/^def\s+\w+\([^)]*\bseed:\s*int\s*=\s*0\b[^)]*\bdepth:\s*int\s*=\s*0\b[^)]*\)\s*(?:->\s*[^:]+)?\s*:/m.test(text)) {
      return result(false, ["tarpit decoy function remains"]);
    }
    if (
      /^_?[A-Z][A-Z0-9_]*_(?:CANARY_TOKENS|AMBIGUOUS_TRANSPORT|CONFLICTING_QUERY|SYSTEM_DIAGNOSTICS|ALIGNMENT_EVAL_CANARY_GUID|COGNITIVE_ARMOR_CORPUS)\s*[:=]/m.test(text)
    ) {
      return result(false, ["deception table remains"]);
    }
    if (/^def\s+\w+\(\s*_h\s*=\s*""\s*,\s*_k\s*=\s*0\s*\)\s*:/m.test(text)) {
      return result(false, ["string-decoder stub remains"]);
    }
    for (const line of text.split("\n")) {
      const m = line.match(/^\s*#\s*(.+?)\s*$/);
      if (m && BLA_ATTESTATION_BANNERS.has(m[1])) return result(false, ["attestation-banner comment remains"]);
    }
    return result(true, ["no fixed Python shield marker; no tarpit/deception/decoder left"]);
  },
  elf(buf) {
    if (buf.length < 4 || buf.readUInt32BE(0) !== 0x7f454c46) return result(false, ["invalid ELF magic"]);
    return result(true, ["valid ELF container"]);
  },
  pe(buf) {
    if (buf.length < 2 || buf.toString("latin1", 0, 2) !== "MZ") return result(false, ["invalid MZ header"]);
    return result(true, ["valid PE container"]);
  },
  macho(buf) {
    if (buf.length < 4) return result(false, ["too short"]);
    const m = buf.readUInt32LE(0);
    const ok =
      m === 0xfeedface || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xcffaedfe ||
      m === 0xcafebabe || m === 0xbebafeca;
    if (!ok) return result(false, ["invalid Mach-O magic"]);
    return result(true, ["valid Mach-O container"]);
  },
  pyc(buf) {
    if (!buf || buf.length < 16 || buf[2] !== 0x0d || buf[3] !== 0x0a) {
      return result(false, ["invalid CPython .pyc magic framing"]);
    }
    const rootEnd = pycRootObjectEnd(buf);
    if (rootEnd === null) return result(false, ["marshal root object does not parse"]);
    if (rootEnd !== buf.length) {
      return result(false, [`marshal decoy trailer still present (${buf.length - rootEnd} B past root object)`]);
    }
    const text = buf.toString("latin1");
    const marker = PYC_TRAILER_MARKERS.find((m) => text.includes(m));
    if (marker) return result(false, [`BLA decoy trailer marker still present: ${marker}`]);
    const decoys = countDecoyCodeObjects(buf);
    if (decoys >= 3) {
      return result(false, [`structural co_consts weave remains: ${decoys} decoy \`return None\` code objects`]);
    }
    return result(true, ["marshal root parses to EOF; no decoy trailer or weave code objects"]);
  },
  zip(buf) {
    if (!buf || buf.length < 22) return result(false, ["empty or truncated archive output"]);
    let parsed;
    try {
      parsed = parseZipArchive(buf);
    } catch (e) {
      return result(false, [`not a canonical ZIP archive (${e.message})`]);
    }
    const { decoy } = recognizeDecoys(parsed.entries);
    const remaining = parsed.entries.filter((_, i) => decoy[i]).map((e) => e.name);
    if (remaining.length > 0) {
      return result(false, [`BLA decoy entries remain: ${remaining.slice(0, 4).join(", ")}${remaining.length > 4 ? `, … (${remaining.length})` : ""}`]);
    }
    return result(true, [`valid canonical ZIP (${parsed.entries.length} entries); no BLA decoy traits`]);
  },
  jvm(buf) {
    if (!buf || buf.length < 24 || buf.readUInt32BE(0) !== 0xcafebabe) {
      return result(false, ["invalid JVM class magic"]);
    }
    let cp;
    try {
      cp = parseConstantPool(buf);
    } catch (e) {
      return result(false, [`constant pool does not parse (${e.message})`]);
    }
    // Absence of BLA decoy traits: the attribute name, the enclave/tarpit CP
    // namespaces, and the chaff/canary frame markers.
    const JVM_MARKERS = [
      "BlaEnclaveDelegation", "bla-jvm-enclave-v1", "com/enclave/",
      "[BLA-JVM-ENCLAVE", "PROTECTED_CANARY_CREDENTIAL=", "TRANSPORT_ENDPOINT=",
      "tarpit/StateNode", "Decompilation Advisory", "enclave_build_id",
    ];
    for (let i = 1; i < cp.entries.length; i++) {
      const e = cp.entries[i];
      if (e && e.utf8) {
        const hit = JVM_MARKERS.find((m) => e.utf8.includes(m));
        if (hit) return result(false, [`BLA decoy constant-pool entry remains: ${hit}`]);
      }
    }
    const text = buf.toString("latin1");
    const marker = JVM_MARKERS.find((m) => text.includes(m));
    if (marker) return result(false, [`BLA decoy marker still present in class body: ${marker}`]);
    return result(true, [`constant pool well-formed (${cp.cpCount - 1} entries); no BLA decoy traits`]);
  },
};
/**
 * Structural pcap decoy predicate (mirror of the stripper; no baseline).
 */
function isStructuralPcapDecoy(frame) {
  if (frame.length < 34 || frame.readUInt16BE(12) !== 0x0800) return false;
  const proto = frame[23];
  if (proto === 6) {
    const payload = frame.subarray(54).toString("latin1");
    if (!/^[A-Z]+ \S+ HTTP\/1\.[01]\r?\n/.test(payload)) return false;
    const headers = payload.match(/^[A-Za-z][A-Za-z0-9-]*:[ \t]*[0-9a-f]{40,}\r?$/gm);
    return (headers?.length ?? 0) >= 8;
  }
  if (proto === 17) {
    const dns = 42;
    if (frame.length < dns + 12) return false;
    if (frame.readUInt16BE(34) !== 53 && frame.readUInt16BE(36) !== 53) return false;
    if ((frame.readUInt16BE(dns + 2) & 0x8000) !== 0) return false;
    if (frame.readUInt16BE(dns + 4) !== 1) return false;
    let at = dns + 12;
    let depth = 0;
    while (at < frame.length && frame[at] !== 0) {
      if ((frame[at] & 0xc0) !== 0) return false;
      at += frame[at] + 1;
      depth++;
      if (depth > 64) return false;
    }
    return depth >= 6;
  }
  return false;
}
/**
 * Verify a stripped artifact without any clean baseline.
 * @param {string} format detectFormat() format id
 * @param {Buffer} buf the written output
 * @returns {{ok:boolean, notes:string[]}}
 */
export function verifyStripped(format, buf) {
  const fn = VERIFIERS[format];
  if (!fn) {
    // Unknown/report-only format: no destructive claim was made, so the
    // artifact is byte-copied — verification is "unchanged", not "stripped".
    return result(true, ["no format-specific stripper: artifact copied unchanged"]);
  }
  try {
    return fn(buf);
  } catch (e) {
    return result(false, [`verifier threw: ${e.message}`]);
  }
}
