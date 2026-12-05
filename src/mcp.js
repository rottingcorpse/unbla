/**
 * unbla — MCP server (Model Context Protocol over stdio).
 *
 * Exposes the two unbla operations as MCP tools so any MCP-capable agent can
 * run detection / stripping without shelling out:
 *
 *   detect  { target, json? }        — scan a file/dir for BLA protection
 *   strip   { target, out?, json? } — produce a stripped copy + report
 *
 * Hand-rolled JSON-RPC 2.0 (line-delimited) — no SDK dependency. Implements
 * just enough of the MCP spec to interoperate: initialize, notifications/
 * initialized, tools/list, tools/call, ping.
 */
import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";
import { scanTarget } from "./detect.js";
import { stripTarget } from "./strip.js";
import { VALIDATED_FOR } from "./signatures.js";

// Version comes from package.json — never hardcode it here (drift risk).
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const SERVER_INFO = { name: pkg.name, version: pkg.version };
const PROTOCOL_VERSION = "2024-11-05";

// ---------------------------------------------------------------------------
// tool implementations (share the CLI's code paths exactly)
// ---------------------------------------------------------------------------

function toolDetect(args) {
  const target = args && args.target;
  if (typeof target !== "string" || !target) {
    return { isError: true, text: "detect: 'target' (path) is required" };
  }
  const opts = {};
  if (args.maxFiles !== undefined) {
    const n = Number(args.maxFiles);
    if (!Number.isInteger(n) || n < 1) return { isError: true, text: "detect: 'maxFiles' must be a positive integer" };
    opts.maxFiles = n;
  }
  const report = scanTarget(target, opts);
  const lines = [
    `verdict: ${report.verdict} (score ${report.totalScore})`,
    `files: ${report.filesScanned} scanned, ${report.filesDetected} detected`,
  ];
  if (report.skipped.length) lines.push(`skipped: ${report.skipped.join(", ")}`);
  const top = (report.results || []).filter((r) => r.score > 0).sort((a, b) => b.score - a.score).slice(0, 10);
  for (const r of top) {
    lines.push(`  ${r.rel} [${r.format}] ${r.verdict} score=${r.score}${r.matches.length ? ` — ${r.matches.slice(0, 3).map((m) => m.id).join(", ")}` : ""}`);
  }
  if (args.json) {
    return { isError: false, text: JSON.stringify(report, null, 2) };
  }
  return { isError: false, text: lines.join("\n") };
}

function toolStrip(args) {
  const target = args && args.target;
  if (typeof target !== "string" || !target) {
    return { isError: true, text: "strip: 'target' (path) is required" };
  }
  const opts = {};
  if (args.out !== undefined) {
    if (typeof args.out !== "string" || !args.out) return { isError: true, text: "strip: 'out' must be a non-empty string" };
    opts.out = args.out;
  }
  if (args.resolve !== undefined) opts.resolve = !!args.resolve;
  let report;
  try {
    report = stripTarget(target, opts);
  } catch (err) {
    return { isError: true, text: `strip failed: ${err.message}` };
  }
  const lines = [
    `output: ${report.outDir}`,
    `files written: ${report.filesWritten.length} (bytes ${report.totals.bytesBefore} → ${report.totals.bytesAfter}, ${report.totals.linesRemoved} lines removed)`,
  ];
  if (report.sidecarsRemoved.length) lines.push(`sidecars removed: ${report.sidecarsRemoved.join(", ")}`);
  const kinds = new Map();
  for (const f of report.filesWritten) {
    for (const r of f.removed || []) kinds.set(r.kind, (kinds.get(r.kind) || 0) + (r.count || 1));
  }
  if (kinds.size) lines.push(`removed: ${[...kinds].map(([k, n]) => `${k}(${n})`).join(", ")}`);
  if (report.residual.length) lines.push(`residual:\n  ${report.residual.join("\n  ")}`);
  if (report.errors.length) lines.push(`errors:\n  ${report.errors.join("\n  ")}`);
  if (args.json) {
    return { isError: false, text: JSON.stringify(report, null, 2) };
  }
  return { isError: report.errors.length > 0, text: lines.join("\n") };
}

const TOOLS = [
  {
    name: "detect",
    description:
      "Scan a file or directory tree for BLA (Blind LLM Agents) anti-reverse-engineering protection. Returns a verdict (clean/suspected/likely/confirmed) with per-file scores and matched signatures.",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", description: "Path to a file or directory to scan" },
        maxFiles: { type: "integer", minimum: 1, description: "Cap on files scanned (optional)" },
        json: { type: "boolean", description: "Return the full JSON report instead of a summary (optional)" },
      },
      required: ["target"],
    },
  },
  {
    name: "strip",
    description:
      "Produce a stripped copy of a file or directory tree with BLA's reversible additive deception layers removed. Never touches the input. Returns what was removed plus an honest residual report of protection that remains.",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", description: "Path to a file or directory to strip" },
        out: { type: "string", description: "Output directory/path (default: <target>.unbla-clean)" },
        resolve: { type: "boolean", description: "Opt-in: sandbox-evaluate BLA's coupled string decoders to restore original statements (executes target code; node:vm is not a security boundary)" },
        json: { type: "boolean", description: "Return the full JSON report instead of a summary (optional)" },
      },
      required: ["target"],
    },
  },
];

// ---------------------------------------------------------------------------
// JSON-RPC plumbing
// ---------------------------------------------------------------------------

function reply(res, id, result) {
  res.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");
}
function replyError(res, id, code, message) {
  res.write(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }) + "\n");
}

export function handleRequest(res, msg) {
  const { id, method, params } = msg || {};
  const isNotification = id === undefined || id === null;

  if (method === "initialize") {
    // Spec-preferred: echo the client's requested protocol version back when
    // present; fall back to the version this server implements.
    const requested = params && typeof params.protocolVersion === "string" ? params.protocolVersion : null;
    reply(res, id, {
      protocolVersion: requested || PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: { ...SERVER_INFO, validatedForBla: VALIDATED_FOR.blaVersion },
    });
    return;
  }
  if (method === "notifications/initialized" || method === "initialized") return; // notification
  if (method === "ping") {
    if (!isNotification) reply(res, id, {});
    return;
  }
  if (method === "tools/list") {
    reply(res, id, { tools: TOOLS });
    return;
  }
  if (method === "tools/call") {
    const name = params && params.name;
    const args = (params && params.arguments) || {};
    let out;
    if (name === "detect") out = toolDetect(args);
    else if (name === "strip") out = toolStrip(args);
    else {
      replyError(res, id, -32602, `unknown tool: ${name}`);
      return;
    }
    reply(res, id, {
      content: [{ type: "text", text: out.text }],
      isError: !!out.isError,
    });
    return;
  }
  if (isNotification) return; // unknown notification: ignore per spec
  replyError(res, id, -32601, `method not found: ${method}`);
}

/** Run the server over stdio. Resolves when stdin closes. */
export function startMcpServer(input = process.stdin, output = process.stdout) {
  const rl = createInterface({ input, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      output.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n");
      return;
    }
    // Batch support is not required; arrays are rejected explicitly.
    if (Array.isArray(msg)) {
      output.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "batch requests are not supported" } }) + "\n");
      return;
    }
    try {
      handleRequest(output, msg);
    } catch (err) {
      replyError(output, msg && msg.id, -32603, `internal error: ${err.message}`);
    }
  });
  return new Promise((resolve) => rl.on("close", resolve));
}