/**
 * unbla — MCP server smoke test.
 *
 * Spawns bin/unbla-mcp.js and drives a real stdio session: initialize →
 * tools/list → tools/call(detect) → tools/call(strip), against the
 * js-toyapp fixture when present.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, readdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const serverBin = join(repoRoot, "bin", "unbla-mcp.js");
const fixturesRoot = join(repoRoot, "harness", "fixtures");
const hasFixtures = existsSync(fixturesRoot) && readdirSync(fixturesRoot).some((n) => !n.startsWith("."));

/** Minimal JSON-RPC client over a spawned server's stdio. */
function startClient() {
  const child = spawn(process.execPath, [serverBin], { stdio: ["pipe", "pipe", "pipe"] });
  const pending = new Map();
  let buf = "";
  child.stdout.on("data", (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    }
  });
  let nextId = 1;
  const call = (method, params) =>
    new Promise((res, rej) => {
      const id = nextId++;
      pending.set(id, res);
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      setTimeout(() => rej(new Error(`timeout waiting for ${method}`)), 30_000).unref?.();
    });
  const notify = (method, params) => {
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  };
  return { child, call, notify, done: () => new Promise((res) => child.on("close", res)) };
}

test("MCP server: initialize + tools/list + tools/call", { skip: !hasFixtures }, async () => {
  const client = startClient();
  try {
    const init = await client.call("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "unbla-test", version: "0.0.0" },
    });
    assert.equal(init.result.protocolVersion, "2024-11-05");
    assert.equal(init.result.serverInfo.name, "unbla");
    assert.ok(init.result.capabilities.tools);
    client.notify("notifications/initialized");

    const list = await client.call("tools/list");
    const names = list.result.tools.map((t) => t.name).sort();
    assert.deepEqual(names, ["detect", "strip"]);
    for (const t of list.result.tools) {
      assert.ok(t.description.length > 20);
      assert.equal(t.inputSchema.required[0], "target");
    }

    const hardened = join(fixturesRoot, "js-toyapp", "hardened");
    const det = await client.call("tools/call", { name: "detect", arguments: { target: hardened } });
    assert.notEqual(det.result.isError, true, det.result.content[0].text);
    assert.match(det.result.content[0].text, /verdict: (confirmed|likely)/);

    const outDir = mkdtempSync(join(tmpdir(), "unbla-mcp-strip-"));
    rmSync(outDir, { recursive: true, force: true });
    const strip = await client.call("tools/call", { name: "strip", arguments: { target: hardened, out: outDir } });
    assert.notEqual(strip.result.isError, true, strip.result.content[0].text);
    assert.match(strip.result.content[0].text, /output: /);
    assert.ok(existsSync(join(outDir, "dist", "app.js")), "stripped tree written");

    // error paths: missing target, unknown tool
    const bad = await client.call("tools/call", { name: "detect", arguments: {} });
    assert.equal(bad.result.isError, true);
    const unknown = await client.call("tools/call", { name: "nope", arguments: {} });
    assert.ok(unknown.error, "unknown tool must be a JSON-RPC error");
  } finally {
    client.child.stdin.end();
    client.child.kill("SIGKILL");
  }
});

test("MCP server: unknown method is a JSON-RPC error", async () => {
  const client = startClient();
  try {
    const res = await client.call("bogus/method");
    assert.equal(res.error.code, -32601);
  } finally {
    client.child.stdin.end();
    client.child.kill("SIGKILL");
  }
});