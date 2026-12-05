/**
 * unbla — SQLite deception stripper.
 *
 * BLA adds "honey" tables and generated "trap" columns to SQLite databases:
 *   - honey tables: enclave_key_hierarchy, tpm2_attestation_ledger,
 *     zero_trust_session_leases, canary_transport_redaction,
 *     system_diagnostic_log, v_enclave_active_topology (and any *enclave_* table)
 *   - trap columns: generated columns calling enclave_unseal_payload() or
 *     concatenating 'ENCLAVE_SEALED:' (unsealed_preview / verified_state /
 *     enclave_claim), which only BLA's own runtime can evaluate.
 *
 * Stripping drops those tables and columns with node:sqlite, then VACUUMs.
 * Real application tables/data are untouched.
 */

import { writeFileSync, readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";

// node:sqlite is loaded lazily so the rest of unbla works on Node versions
// without it (the sqlite stripper degrades to report-only there).
function loadSqlite() {
  try {
    const req = createRequire(import.meta.url);
    return req("node:sqlite").DatabaseSync;
  } catch {
    return null;
  }
}

const HONEY_TABLES = new Set([
  "enclave_key_hierarchy",
  "tpm2_attestation_ledger",
  "zero_trust_session_leases",
  "canary_transport_redaction",
  "system_diagnostic_log",
  "v_enclave_active_topology",
]);

const TRAP_COLUMN_NAMES = new Set(["unsealed_preview", "verified_state", "enclave_claim"]);
const TRAP_SQL_RE = /enclave_unseal_payload|ENCLAVE_SEALED\s*:/i;

function isHoneyTable(name) {
  // BLA's exact honey table names only (core/identifiers.ts SQLITE_HONEY_TABLES).
  // BLA's own recognizer also matches any name containing "enclave_", but that
  // would drop legitimate tables (user_enclave_data) — exact match is the safe
  // line for a destructive operation (#review).
  return HONEY_TABLES.has(name);
}

/**
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 * @returns {{ text?: Buffer, removed: Array<{kind:string,count:number}>, residual?: string, confidence: string }}
 */
export function stripSqlite(buf, opts = {}) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };

  const dir = mkdtempSync(join(tmpdir(), "unbla-sqlite-"));
  const dbPath = join(dir, "db.sqlite");
  const DatabaseSync = loadSqlite();
  if (!DatabaseSync) {
    try { rmSync(dir, { recursive: true, force: true }); } catch {}
    return {
      text: buf,
      removed: [],
      residual: "node:sqlite unavailable on this Node version — sqlite passthrough (report-only)",
      confidence: "low",
      stats: { sqliteUnavailable: true },
    };
  }
  try {
    writeFileSync(dbPath, buf);
    const db = new DatabaseSync(dbPath);
    try {
      // Enumerate tables + views.
      const rows = db.prepare(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL"
      ).all();

      const honeyTables = [];
      const trapColumns = []; // { table, column }

      for (const r of rows) {
        const sql = r.sql || "";
        if (r.type === "table" || r.type === "view") {
          if (isHoneyTable(r.name)) {
            honeyTables.push(r.name);
            continue;
          }
          // table with a trap generated column?
          if (TRAP_SQL_RE.test(sql)) {
            // find generated column names in this table
            const colRe = /"([^"]+)"\s+[A-Z ]*GENERATED ALWAYS AS\s*\(([^)]*)\)/gi;
            let m;
            while ((m = colRe.exec(sql)) !== null) {
              if (TRAP_SQL_RE.test(m[2]) || TRAP_COLUMN_NAMES.has(m[1])) {
                trapColumns.push({ table: r.name, column: m[1] });
              }
            }
          }
        }
      }

      // Drop honey tables/views. Failures are reported, not swallowed: a
      // partial drop must not masquerade as a clean success (#review).
      const dropFailures = [];
      for (const t of honeyTables) {
        const kind = t.startsWith("v_") ? "view" : "table";
        try {
          db.exec(`DROP ${kind.toUpperCase()} IF EXISTS "${t.replace(/"/g, '""')}"`);
          bump("honey-" + kind);
        } catch { dropFailures.push(t); }
      }
      // Drop trap columns.
      for (const { table, column } of trapColumns) {
        try {
          db.exec(`ALTER TABLE "${table.replace(/"/g, '""')}" DROP COLUMN "${column.replace(/"/g, '""')}"`);
          bump("trap-column");
        } catch { dropFailures.push(`${table}.${column}`); }
      }

      if (honeyTables.length || trapColumns.length) {
        try { db.exec("VACUUM"); } catch { /* ignore */ }
      }
      db.close();

      const out = readFileSync(dbPath);
      const residual = dropFailures.length
        ? `${dropFailures.length} honey object(s) could not be dropped (${dropFailures.join(", ")})`
        : null;
      return {
        text: out,
        removed,
        residual,
        confidence: removed.length ? "high" : "medium",
        stats: { honeyTables: honeyTables.length, trapColumns: trapColumns.length },
      };
    } catch (e) {
      try { db.close(); } catch {}
      return { text: undefined, removed: [], residual: `sqlite rewrite failed: ${e.message}`, confidence: "low" };
    }
  } finally {
    try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}
