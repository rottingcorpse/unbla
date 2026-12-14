/**
 * unbla — libpcap capture stripper.
 *
 * BLA's pcap-capture shield is purely additive (bla-src/src/shields/formats/
 * pcap-capture.ts):
 *   - the 24-byte global header and every original packet record are preserved
 *     BYTE-EXACT,
 *   - decoy records are APPENDED at the end of the capture (the capture's own
 *     byte order / timestamp resolution): HTTP-like TCP packets and DNS query
 *     packets whose payload carries the "[BLA-PCAP-SHIELD]" marker, plus — at
 *     `bankrupt` intensity only — DNS answer-flood responses (251-character
 *     question name, >=1000 A answers, no marker).
 *
 * Removal drops every appended record whose frame carries the shield marker,
 * plus answer-flood frames matched by BLA's own decoy predicate (Ethernet +
 * IPv4/UDP port 53, standard DNS response, >=1000 answers, first answer
 * naming its owner through a compression pointer to the question). Original
 * packets are never touched; anything unexpected (bad magic, truncated record
 * table, an image left with no packets) bails to a verbatim copy with a
 * residual note. pcapng is out of scope — BLA's shield only appends to classic
 * libpcap captures, so those are copied verbatim with a note.
 */

const PCAP_MAGIC_US = 0xa1b2c3d4;
const PCAP_MAGIC_NS = 0xa1b23c4d;
const PCAPNG_MAGIC = 0x0a0d0d0a; // section header block — not classic libpcap
const GLOBAL_HEADER_BYTES = 24;
const RECORD_HEADER_BYTES = 16;

const SHIELD_MARKER = "[BLA-PCAP-SHIELD]";
const MARKER_BUF = Buffer.from(SHIELD_MARKER, "utf8");
// Anti-static-de-blinding builds seed-derive the request line/host/headers.
// The seed-independent tells (mirroring BLA's own isDecoyFrame) are:
//   - an HTTP request carrying a dense run (>=8) of long-hex custom headers;
//   - a DNS query whose QNAME has an abnormally deep label chain (>=6).
const HTTP_HEX_HEADER_RE = /^[A-Za-z][A-Za-z0-9-]*:[ \t]*[0-9a-f]{40,}\r?$/gm;
const HTTP_REQUEST_LINE_RE = /^[A-Z]+ \S+ HTTP\/1\.[01]\r?\n/;
function looksLikeDecoyHttp(payloadText) {
  if (!HTTP_REQUEST_LINE_RE.test(payloadText)) return false;
  const matches = payloadText.match(HTTP_HEX_HEADER_RE);
  return (matches?.length ?? 0) >= 8;
}
function isDeepDnsQuery(frame) {
  const dns = ETHERNET_IPV4_UDP_HEADER_BYTES;
  if (frame.length < dns + DNS_HEADER_BYTES) return false;
  if (frame.readUInt16BE(34) !== 53 && frame.readUInt16BE(36) !== 53) return false;
  if ((frame.readUInt16BE(dns + 2) & 0x8000) !== 0) return false; // must be a query
  if (frame.readUInt16BE(dns + 4) !== 1) return false; // qdcount == 1
  let at = dns + DNS_HEADER_BYTES;
  let depth = 0;
  while (at < frame.length && frame[at] !== 0) {
    if ((frame[at] & 0xc0) !== 0) return false; // no compression pointer
    at += frame[at] + 1;
    depth++;
    if (depth > 64) return false;
  }
  return depth >= 6;
}
/** Structural (seed-independent) decoy-frame predicate — no clean baseline. */
function isStructuralDecoyFrame(frame) {
  if (frame.length < 34 || frame.readUInt16BE(12) !== 0x0800) return false;
  const proto = frame[23];
  if (proto === 6) {
    const payloadOffset = 14 + 20 + 20; // eth + ipv4 + tcp
    if (frame.length <= payloadOffset) return false;
    return looksLikeDecoyHttp(frame.subarray(payloadOffset).toString("latin1"));
  }
  if (proto === 17) return isDeepDnsQuery(frame);
  return false;
}

const LINKTYPE_ETHERNET = 1;

// Answer-flood constants — mirrors bla-src pcap-capture.ts exactly.
const FLOOD_MIN_ANSWERS = 1_000;
const ETHERNET_IPV4_UDP_HEADER_BYTES = 14 + 20 + 8;
const DNS_HEADER_BYTES = 12;
const DNS_QUESTION_NAME_POINTER = 0xc000 | DNS_HEADER_BYTES;

function readPcapHeader(bytes) {
  if (bytes.length < GLOBAL_HEADER_BYTES) return null;
  const leMagic = bytes.readUInt32LE(0);
  const littleEndian = leMagic === PCAP_MAGIC_US || leMagic === PCAP_MAGIC_NS;
  if (!littleEndian) {
    const beMagic = bytes.readUInt32BE(0);
    if (beMagic !== PCAP_MAGIC_US && beMagic !== PCAP_MAGIC_NS) return null;
    return {
      littleEndian: false,
      timestampScale: beMagic === PCAP_MAGIC_NS ? 1000 : 1,
      snaplen: bytes.readUInt32BE(16),
      linkType: bytes.readUInt32BE(20) & 0xffff,
    };
  }
  return {
    littleEndian: true,
    timestampScale: leMagic === PCAP_MAGIC_NS ? 1000 : 1,
    snaplen: bytes.readUInt32LE(16),
    linkType: bytes.readUInt32LE(20) & 0xffff,
  };
}

/**
 * BLA's own decoy predicate for answer-flood frames (bankrupt intensity):
 * Ethernet + IPv4 + UDP from port 53, a standard DNS response (0x8180) with at
 * least FLOOD_MIN_ANSWERS answers, one question label sequence without
 * compression pointers, and the first answer naming its owner through a
 * pointer to the question name. A genuine capture cannot present this shape
 * for a 62-char-per-label question; BLA's auditor uses the same check.
 */
function isAnswerFloodFrame(frame) {
  const dns = ETHERNET_IPV4_UDP_HEADER_BYTES;
  if (frame.length < dns + DNS_HEADER_BYTES) return false;
  if (frame.readUInt16BE(12) !== 0x0800 || frame[23] !== 17) return false;
  if (frame.readUInt16BE(34) !== 53 || frame.readUInt16BE(dns + 2) !== 0x8180) return false;
  if (frame.readUInt16BE(dns + 4) !== 1) return false;
  if (frame.readUInt16BE(dns + 6) < FLOOD_MIN_ANSWERS) return false;
  let at = dns + DNS_HEADER_BYTES;
  while (at < frame.length && frame[at] !== 0) {
    if ((frame[at] & 0xc0) !== 0) return false;
    at += frame[at] + 1;
  }
  at += 1 + 4; // root label, type, class
  return at + 2 <= frame.length && frame.readUInt16BE(at) === DNS_QUESTION_NAME_POINTER;
}

/**
 * Strip BLA additive decoy packets from a classic libpcap capture.
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual?: string, confidence: string }}
 */
export function stripPcap(buf, opts = {}) {
  const removed = [];

  const header = readPcapHeader(buf);
  if (!header) {
    const isPcapng =
      buf.length >= 4 && buf.readUInt32LE(0) === PCAPNG_MAGIC;
    return {
      text: undefined,
      removed: [],
      residual: isPcapng
        ? "pcapng container — BLA's pcap shield only appends to classic libpcap captures; copied verbatim"
        : "not a classic libpcap capture (missing 24-byte global header / magic) — copied verbatim",
      confidence: "high",
    };
  }

  const le = header.littleEndian;
  const readU32 = (at) => (le ? buf.readUInt32LE(at) : buf.readUInt32BE(at));

  // Walk the record table. A record whose incl_len runs past EOF, or a
  // trailing fragment too short for a record header, means the capture is
  // damaged — refuse rather than rewrite it (mirrors BLA's own guard).
  const keptRecords = [];
  let at = GLOBAL_HEADER_BYTES;
  let markerPackets = 0;
  let floodPackets = 0;
  let damaged = false;
  while (at + RECORD_HEADER_BYTES <= buf.length) {
    const incl = readU32(at + 8);
    const dataStart = at + RECORD_HEADER_BYTES;
    const nextAt = dataStart + incl;
    if (nextAt > buf.length) {
      damaged = true;
      break;
    }
    const record = buf.subarray(at, nextAt);
    const frame = buf.subarray(dataStart, nextAt);
    if (
      frame.includes(MARKER_BUF) ||
      (header.linkType === LINKTYPE_ETHERNET && isStructuralDecoyFrame(frame))
    ) {
      markerPackets++;
    } else if (header.linkType === LINKTYPE_ETHERNET && isAnswerFloodFrame(frame)) {
      floodPackets++;
    } else {
      keptRecords.push(record);
    }
    at = nextAt;
  }
  if (damaged || at !== buf.length) {
    return {
      text: undefined,
      removed: [],
      residual: "damaged or truncated record table — copied verbatim",
      confidence: "high",
    };
  }

  const dropped = markerPackets + floodPackets;
  if (dropped === 0) {
    return { text: undefined, removed: [], confidence: "high" }; // clean capture
  }
  if (keptRecords.length === 0) {
    return {
      text: undefined,
      removed: [],
      residual: `capture consists only of ${dropped} BLA decoy packet(s) — copied verbatim (refusing to emit an empty capture)`,
      confidence: "high",
    };
  }

  if (markerPackets) removed.push({ kind: "pcap-decoy-packet", count: markerPackets });
  if (floodPackets) removed.push({ kind: "pcap-answer-flood-packet", count: floodPackets });

  // Rebuild: global header verbatim + kept records verbatim (record headers
  // included — frame bytes and lengths are untouched, so the original record
  // framing is preserved byte-for-byte).
  const out = Buffer.concat([
    buf.subarray(0, GLOBAL_HEADER_BYTES),
    ...keptRecords,
  ]);

  const residualParts = [];
  if (markerPackets) residualParts.push(`removed ${markerPackets} marker-carrying decoy packet(s)`);
  if (floodPackets) residualParts.push(`removed ${floodPackets} answer-flood packet(s)`);
  residualParts.push(`${keptRecords.length} original packet(s) preserved byte-exact`);
  return { text: out, removed, residual: residualParts.join("; "), confidence: "high" };
}
