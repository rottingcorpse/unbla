/**
 * unbla — artifact format detection.
 *
 * Routes a target to the right detection/stripping pass using magic bytes first
 * (authoritative) then file extension (fallback). Mirrors the set of formats
 * BLA claims to protect so detection coverage matches the threat model.
 */

import { openSync, readSync, closeSync } from "node:fs";
import { extname } from "node:path";

const HEAD_BYTES = 16;

function readHead(path) {
  // Read only the first HEAD_BYTES — never the whole file (targets can be
  // tens of MiB and this runs per candidate file).
  let fd;
  try {
    fd = openSync(path, "r");
    const buf = Buffer.alloc(HEAD_BYTES);
    const n = readSync(fd, buf, 0, HEAD_BYTES, 0);
    return buf.subarray(0, n);
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function startsWith(buf, ...bytes) {
  if (!buf || buf.length < bytes.length) return false;
  return bytes.every((b, i) => buf[i] === b);
}

/** ASAR: Chromium Pickle header — u32@0==4, plausible headerSize/jsonStringSize. */
function looksAsar(buf) {
  if (!buf || buf.length < 16) return false;
  if (buf.readUInt32LE(0) !== 4) return false;
  const headerSize = buf.readUInt32LE(4);
  const jsonStringSize = buf.readUInt32LE(12);
  return headerSize >= 8 && headerSize < buf.length && 16 + jsonStringSize <= buf.length;
}

/** Python bytecode: 4-byte magic whose last two bytes are 0x0d 0x0a. */
function looksPyc(buf) {
  if (!buf || buf.length < 16) return false; // pyc header is exactly 16 bytes
  if (buf[2] !== 0x0d || buf[3] !== 0x0a) return false;
  // Bytes 2-3 alone false-positive on CRLF text files whose first line is two
  // characters (e.g. "//\r\n" → 2f 2f 0d 0a). CPython's header is magic(2) +
  // \r\n + flags(u32 LE, 0-3) → bytes 5-7 are always zero.
  return buf[5] === 0 && buf[6] === 0 && buf[7] === 0;
}

/**
 * @returns {{ format: string, via: "magic"|"ext"|"sniff", ext: string }}
 */
export function detectFormat(path, buf) {
  const ext = extname(path).toLowerCase();
  buf = buf ?? readHead(path);

  // --- magic-byte checks (authoritative) ---
  if (startsWith(buf, 0x7f, 0x45, 0x4c, 0x46)) return { format: "elf", via: "magic", ext };
  if (startsWith(buf, 0xcf, 0xfa, 0xed, 0xfe) || startsWith(buf, 0xce, 0xfa, 0xed, 0xfe))
    return { format: "macho", via: "magic", ext };
  if (startsWith(buf, 0xfe, 0xed, 0xfa, 0xce) || startsWith(buf, 0xfe, 0xed, 0xfa, 0xcf))
    return { format: "macho", via: "magic", ext };
  if (startsWith(buf, 0x4d, 0x5a)) return { format: "pe", via: "magic", ext };
  if (startsWith(buf, 0x00, 0x61, 0x73, 0x6d)) return { format: "wasm", via: "magic", ext };
  if (startsWith(buf, 0x53, 0x51, 0x4c, 0x69)) return { format: "sqlite", via: "magic", ext }; // "SQLite format 3\0"
  if (startsWith(buf, 0x64, 0x65, 0x78, 0x0a)) return { format: "dex", via: "magic", ext }; // "dex\n"
  // Unity IL2CPP global-metadata.dat: magic 0xFAB11BAF (LE bytes AF 1B B1 FA).
  if (startsWith(buf, 0xaf, 0x1b, 0xb1, 0xfa)) return { format: "il2cpp", via: "magic", ext };
  if (startsWith(buf, 0x47, 0x47, 0x55, 0x46)) return { format: "gguf", via: "magic", ext }; // "GGUF"
  if (looksAsar(buf)) return { format: "asar", via: "magic", ext };
  if (looksPyc(buf)) return { format: "pyc", via: "magic", ext };
  if (startsWith(buf, 0x50, 0x4b, 0x03, 0x04)) {
    // ZIP container: APK / JAR / generic zip. (ASAR is NOT a zip — pickle framing.)
    return { format: "zip", via: "magic", ext };
  }
  // Erlang BEAM module: for(ATOM1)
  if (startsWith(buf, 0x46, 0x6f, 0x72, 0x41)) return { format: "beam", via: "magic", ext };
  // JVM class: CAFEBABE
  if (startsWith(buf, 0xca, 0xfe, 0xba, 0xbe)) return { format: "jvm", via: "magic", ext };

  // --- extension fallback ---
  const extMap = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".html": "html", ".htm": "html",
    ".wasm": "wasm",
    ".py": "python", ".pyi": "python",
    ".pyc": "pyc",
    ".so": "elf", ".dll": "pe", ".exe": "pe", ".dylib": "macho",
    ".dex": "dex",
    ".evm": "evm", ".bin-evm": "evm", ".solidity-bin": "evm",
    ".sqlite": "sqlite", ".db": "sqlite", ".sqlite3": "sqlite",
    ".gguf": "gguf",
    ".safetensors": "safetensors",
    ".asar": "asar",
    ".apk": "apk", ".jar": "jvm", ".class": "jvm",
    ".beam": "beam",
    ".plist": "plist",
    ".ptx": "ptx",
    ".uf2": "uf2",
    ".pcap": "pcap", ".pcapng": "pcap",
    ".json": "json",
    ".map": "sourcemap",
  };
  if (extMap[ext]) return { format: extMap[ext], via: "ext", ext };

  // Unknown: sniff as text vs binary.
  if (buf) {
    let textish = 0;
    const n = Math.min(buf.length, 512);
    for (let i = 0; i < n; i++) if (buf[i] === 0) break; else if (buf[i] >= 9) textish++;
    if (textish >= n * 0.9) return { format: "text", via: "sniff", ext };
  }
  return { format: "binary", via: "sniff", ext };
}

/** Text-like formats we scan as content (UTF-8 / latin1). */
export const TEXT_FORMATS = new Set([
  "javascript", "typescript", "html", "json", "sourcemap", "python", "text",
  "plist", "ptx",
]);

/** Binary formats scanned via byte-string search. */
export const BINARY_FORMATS = new Set([
  "wasm", "elf", "pe", "macho", "dex", "il2cpp", "sqlite", "gguf", "pyc", "asar",
  "zip", "apk", "beam", "jvm", "uf2", "pcap", "safetensors", "evm", "binary",
]);

export function isTextFormat(fmt) {
  return TEXT_FORMATS.has(fmt);
}