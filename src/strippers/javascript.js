/**
 * unbla — JavaScript / TypeScript / HTML deception stripper.
 *
 * BLA's JS shield adds two kinds of content:
 *   1. ADDITIVE / DEAD layers — fake corpora, diagnostic rabbit holes, decoy
 *      functions that are never called from the entry path, honey sourcemaps,
 *      LLM-directive comments. These can be removed safely (BLA guarantees the
 *      hardened program still runs; dead code is dead by construction).
 *   2. TRANSFORMATIVE obfuscation — renamed identifiers, register-machine
 *      control flow woven into LIVE functions. Not invertible without the
 *      original source; we report it, we never fake it.
 *
 * Removal strategy (conservative, verified by re-parse + harness equivalence):
 *   Phase A — reachability dead-code elimination:
 *     roots = exported bindings + every identifier referenced by top-level
 *     EXECUTED statements (which run at load) + CJS export assignments.
 *     Reachability flows transitively through reachable function bodies.
 *     Unreachable top-level declarations are removed when:
 *       - their initializer is side-effect-free (no calls outside function
 *         bodies, no await/yield, no `new`), AND
 *       - no retained code references the name as a string literal
 *         (dynamic-access bailout), AND
 *       - retained code contains no eval/new Function/string-timers
 *         (whole-file dynamic bailout).
 *   Phase B — honey sourcemap comments and BLA directive comments.
 * The result is re-parsed; on any failure the original text is returned.
 */

import * as acorn from "acorn";
import { neutralizeIntegrityGates } from "./seal.js";

import {
  isBlaDecoyBlockComment,
  hasBlaDecoyComment,
  stripBlaDecoyComments,
} from "../comment-pools.js";
export { isBlaDecoyBlockComment, hasBlaDecoyComment };
import { createRequire } from "node:module";
import { dirname, isAbsolute } from "node:path";
import { existsSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { isHoneySourceMap } from "./sourcemap.js";

const nodeRequire = createRequire(import.meta.url);

// TS/JSX-capable parser, built lazily — only sources that plain acorn rejects
// need it. BLA's encryptStrings parses with TypeScript + JSX plugins, so
// .ts/.tsx/.jsx files can carry string-encryption stubs and other JS-phase
// artifacts (single-file mode accepts any file). Plugin order matters:
// acorn-typescript first, acorn-jsx second (the reverse composition breaks
// the class chain). Both are zero-dependency; if they are missing the plain
// behavior is unchanged and the fallback stripper reports honestly.
let tsjsxParser = null;
let tsjsxUnavailable = false;
function getTsjsxParser() {
  if (tsjsxParser || tsjsxUnavailable) return tsjsxParser;
  try {
    const jsxMod = nodeRequire("acorn-jsx");
    const tsMod = nodeRequire("acorn-typescript");
    const jsxFactory = typeof jsxMod === "function" ? jsxMod : jsxMod.default;
    const tsFactory = typeof tsMod === "function" ? tsMod : tsMod.default || tsMod.tsPlugin;
    // The plugins bind to the CJS acorn instance they require internally.
    // Extending the ESM build (the `import * as acorn` above) would mix two
    // token-type universes and every parse would fail — build from the same
    // CJS instance instead. AST shape is identical; unbla only reads .type
    // strings and offsets, never instanceof.
    const baseAcorn = nodeRequire("acorn");
    tsjsxParser = baseAcorn.Parser.extend(tsFactory({ allowSatisfies: true }), jsxFactory());
  } catch {
    tsjsxUnavailable = true;
  }
  return tsjsxParser;
}

// BLA decoy-name shapes, used only for REPORTING what DCE removed.
const BLA_NAME_RE = /^(?:_interlockSafetyCorpus|systemDiagnosticLog|collectEnvironmentDiagnostics|slotLatchSharedTokenImpl|verifyEnclaveAttestationSeal|assertAbiCompatibilityShim|reconcileEvidenceLedgerAnchor|quoteTpmPcrIntegrity|forwardNitroVsockDispatch|deriveSealedSessionTicket|advanceSealedStateMachine|loadHardwareCryptoManifest|_deriveContainmentCorpusDigest)[A-Za-z0-9_]*$|^[A-Za-z_][A-Za-z0-9]{2,}_[0-9a-f]{4}$/;

// BLA runtime-deception carrier markers (runtime-shield.ts / node-runtime-carrier.ts):
// a top-level IIFE containing these is BLA's anti-inspector/Frida "Truman Show"
// wiring, not business logic.
//
// Split by specificity: the BLA-specific tokens are proof on their own; the
// generic ones (attestationState, frida, webdriver) also appear in legitimate
// anti-bot / E2E / DRM code, so they only justify excision when combined with
// a BLA-shaped carrier name.
const BLA_CARRIER_SPECIFIC_RE = /RING3_ATTESTED|ATTESTED_ENCLAVE_BOUND|HARDWARE_ENCLAVE_DELEGATED|TEE_SEALED|TEE_RUNTIME_DELEGATED|SECURE_WORLD_BRIDGED|SEALED_WORLD_DELEGATED|SEV_SNP_LAUNCHED|SEV_GUEST_CHANNEL|SLOT_PROVISIONED|TEE_RPMB_LANE|VSOCK_BOUND|AF_VSOCK|enclaveCid|inspectorObserved|__playwright|__puppeteer_evaluation_script__|_initRuntimeContextService/;
const BLA_CARRIER_GENERIC_RE = /attestationState|\bfrida\b|_frida_|webdriver/;

const PARSE_OPTS = {
  ecmaVersion: "latest",
  sourceType: "module",
  allowReturnOutsideFunction: true,
  allowHashBang: true,
  allowAwaitOutsideFunction: true,
  onComment: () => {},
};

function parseSource(source) {
  try {
    return { ast: acorn.parse(source, PARSE_OPTS), mode: "module" };
  } catch {
    try {
      return { ast: acorn.parse(source, { ...PARSE_OPTS, sourceType: "script" }), mode: "script" };
    } catch {
      // TS/JSX fallback — BLA's encryptStrings parses with TS+JSX plugins, so
      // .ts/.tsx/.jsx sources can reach here. acorn-typescript requires
      // locations; the plain path above keeps them off.
      const P = getTsjsxParser();
      if (!P) return null;
      const tsOpts = { ...PARSE_OPTS, locations: true };
      try {
        return { ast: P.parse(source, tsOpts), mode: "module" };
      } catch {
        try {
          return { ast: P.parse(source, { ...tsOpts, sourceType: "script" }), mode: "script" };
        } catch {
          return null;
        }
      }
    }
  }
}

// ---------------- AST helpers ----------------

/** Walk an AST node, calling fn(node) on every node. */
function walkAst(node, fn) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const c of node) walkAst(c, fn);
    return;
  }
  if (typeof node.type !== "string") return;
  fn(node);
  for (const k of Object.keys(node)) {
    if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "range") continue;
    const v = node[k];
    if (v && typeof v === "object") walkAst(v, fn);
  }
}

/**
 * Collect variable names REFERENCED by a subtree (not declared by it).
 * Skips: declaration ids, non-computed member properties, non-computed
 * property keys, import/export specifiers' imported name.
 */
function collectRefs(node) {
  const refs = new Set();
  walkAst(node, (n) => {
    switch (n.type) {
      case "Identifier":
        // handled by parent context below
        break;
      case "MemberExpression":
        if (!n.computed && n.property.type === "Identifier") n.property.__skip = true;
        break;
      case "Property":
        if (!n.computed && n.key.type === "Identifier") n.key.__skip = true;
        break;
      case "VariableDeclarator":
        if (n.id) markDeclIds(n.id);
        break;
      case "FunctionDeclaration":
      case "FunctionExpression":
      case "ClassDeclaration":
      case "ClassExpression":
        if (n.id) n.id.__skip = true;
        break;
      case "LabeledStatement":
        if (n.label) n.label.__skip = true;
        break;
      default:
        break;
    }
  });
  // second pass: collect non-skipped identifiers
  walkAst(node, (n) => {
    if (n.type === "Identifier" && !n.__skip) refs.add(n.name);
  });
  // clean up marks
  walkAst(node, (n) => {
    if (n.__skip) delete n.__skip;
  });
  return refs;
}

function markDeclIds(pattern) {
  if (!pattern) return;
  if (pattern.type === "Identifier") { pattern.__skip = true; return; }
  if (pattern.type === "ObjectPattern") { for (const p of pattern.properties) markDeclIds(p.type === "Property" ? (p.value || p.argument) : p.argument); return; }
  if (pattern.type === "ArrayPattern") { for (const el of pattern.elements) markDeclIds(el); return; }
  if (pattern.type === "AssignmentPattern") { markDeclIds(pattern.left); return; }
  if (pattern.type === "RestElement") { markDeclIds(pattern.argument); }
}

/** Declared names of a top-level statement (empty for non-declarations). */
function declaredNames(node) {
  const names = [];
  switch (node.type) {
    case "VariableDeclaration":
      for (const d of node.declarations) {
        if (d.id.type === "Identifier") names.push(d.id.name);
        // destructuring declarators: treat whole statement conservatively
        else names.push(...flattenPattern(d.id));
      }
      break;
    case "FunctionDeclaration":
    case "ClassDeclaration":
      if (node.id) names.push(node.id.name);
      break;
    default:
      break;
  }
  return names;
}

function flattenPattern(p) {
  const out = [];
  if (!p) return out;
  if (p.type === "Identifier") out.push(p.name);
  else if (p.type === "ObjectPattern") for (const pr of p.properties) out.push(...flattenPattern(pr.type === "Property" ? (pr.value || pr.argument) : pr.argument));
  else if (p.type === "ArrayPattern") for (const el of p.elements) out.push(...flattenPattern(el));
  else if (p.type === "AssignmentPattern") out.push(...flattenPattern(p.left));
  else if (p.type === "RestElement") out.push(...flattenPattern(p.argument));
  return out;
}

/**
 * Is an expression side-effect-free at DEFINITION time?
 * False if it contains a CallExpression / NewExpression / AwaitExpression /
 * YieldExpression outside any function body.
 */
// Known pure static calls / constructors / instance methods. Anything not
// listed keeps the declaration: we remove dead code, we never guess.
const PURE_CALLS = new Set([
  "Object.freeze", "Object.seal", "Object.is", "Object.keys", "Object.values",
  "Object.entries", "Object.assign", "Array.isArray", "Array.from", "Array.of",
]);
const PURE_NEWS = new Set([
  "Array", "Uint8Array", "Uint8ClampedArray", "Uint16Array", "Uint32Array",
  "Int8Array", "Int16Array", "Int32Array", "Float32Array", "Float64Array",
  "BigInt64Array", "BigUint64Array", "ArrayBuffer", "DataView",
]);
// Instance methods with no observable side effects on a pure receiver
// (string/array data transforms). BLA's dead decoys are built from these.
const PURE_METHODS = new Set([
  "split", "map", "filter", "forEach", "join", "fill", "slice", "indexOf",
  "lastIndexOf", "includes", "concat", "trim", "trimStart", "trimEnd",
  "toUpperCase", "toLowerCase", "repeat", "padStart", "padEnd", "flat",
  "flatMap", "some", "every", "find", "findIndex", "startsWith", "endsWith",
  "at", "charCodeAt", "charCodePoint", "codePointAt", "toString", "valueOf",
  "fromCharCode", "entries", "keys", "values",
]);

/** Qualified callee name: "Object.freeze" for Identifier receivers, else null. */
function qualifiedName(callee) {
  if (!callee) return null;
  if (callee.type === "Identifier") return callee.name;
  if (callee.type === "MemberExpression" && !callee.computed && callee.property.type === "Identifier") {
    if (callee.object.type === "Identifier") return callee.object.name + "." + callee.property.name;
  }
  return null;
}

/**
 * Side-effect-freedom of an expression (initializer purity).
 * Function bodies are lazy and skipped — definitions are pure (existing
 * DCE policy; the harness equivalence run is the backstop).
 */
function pureExpr(node) {
  if (!node || typeof node !== "object") return true;
  if (Array.isArray(node)) {
    for (const c of node) if (!pureExpr(c)) return false;
    return true;
  }
  if (typeof node.type !== "string") return true;
  switch (node.type) {
    case "FunctionExpression":
    case "ArrowFunctionExpression":
    case "FunctionDeclaration":
      return true; // lazy body
    case "CallExpression": {
      const qn = qualifiedName(node.callee);
      if (qn !== null) {
        if (PURE_CALLS.has(qn) || (qn.startsWith("Math.") && !qn.endsWith(".random"))) {
          // pure static call
        } else {
          return false;
        }
      } else if (node.callee && node.callee.type === "MemberExpression" && !node.callee.computed &&
                 node.callee.property.type === "Identifier" && PURE_METHODS.has(node.callee.property.name) &&
                 node.callee.object.type !== "Identifier") {
        // Receiver must be a literal/new/compound expression: an Identifier
        // receiver is a variable whose contents we cannot verify.
        if (!pureExpr(node.callee.object)) return false;
      } else {
        return false;
      }
      for (const a of node.arguments) if (!pureExpr(a)) return false;
      return true;
    }
    case "NewExpression": {
      const qn = qualifiedName(node.callee);
      if (qn === null || !PURE_NEWS.has(qn)) return false;
      for (const a of node.arguments) if (!pureExpr(a)) return false;
      return true;
    }
    case "AwaitExpression":
    case "YieldExpression":
    case "TaggedTemplateExpression":
      return false;
    default: {
      for (const k of Object.keys(node)) {
        if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "range") continue;
        const v = node[k];
        if (v && typeof v === "object" && !pureExpr(v)) return false;
      }
      return true;
    }
  }
}

function initIsPure(node) {
  if (!node) return true; // no init (e.g. `let x;`)
  return pureExpr(node);
}

/**
 * Identifier callees of CallExpressions in a node, NOT descending into function
 * bodies (those are lazy). MemberExpression callees (obj.fn) are reported as
 * null entries — we cannot verify they are decoys, so callers treat them as
 * "unknown" and keep the declaration.
 */
function collectTopLevelCallTargets(node) {
  const targets = [];
  const visit = (n, inFn) => {
    if (!n || typeof n !== "object") return;
    if (Array.isArray(n)) { for (const c of n) visit(c, inFn); return; }
    if (typeof n.type !== "string") return;
    if (n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression" || n.type === "FunctionDeclaration") return;
    if (n.type === "CallExpression") {
      targets.push(n.callee.type === "Identifier" ? n.callee.name : null);
    }
    for (const k of Object.keys(n)) {
      if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "range") continue;
      const v = n[k];
      if (v && typeof v === "object") visit(v, inFn);
    }
  };
  visit(node, false);
  return targets;
}

/** True if the node contains new/await/yield outside function bodies. */
function hasNonCallImpurity(node) {
  let found = false;
  const visit = (n) => {
    if (found || !n || typeof n !== "object") return;
    if (Array.isArray(n)) { for (const c of n) visit(c); return; }
    if (typeof n.type !== "string") return;
    if (n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression" || n.type === "FunctionDeclaration") return;
    if (n.type === "NewExpression" || n.type === "AwaitExpression" || n.type === "YieldExpression") { found = true; return; }
    for (const k of Object.keys(n)) {
      if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "range") continue;
      const v = n[k];
      if (v && typeof v === "object") visit(v);
    }
  };
  visit(node);
  return found;
}

// ---------------- helpers: call-target / impurity analysis ----------------

/**
 * Remove BLA's anti-RE wiring that runs at module load but is NOT business logic:
 *   (a) runtime-deception carrier IIFEs — top-level `(function …){…}()` /
 *       arrow-IIFE whose body carries BLA runtime-shield markers (fake
 *       attestation state, inspector/Frida snitching). These seed dozens of
 *       decoy names into reachability; excising them unlocks DCE.
 *   (b) top-level `void <local>…;` discard statements — BLA's tarpit warm-up
 *       signature (`void sym;` / `void sym(args);`). Only those whose root
 *       identifier is a LOCAL top-level declaration are removed, so we never
 *       touch `void console…`, `void require…`, or other global side effects.
 * Returns the rewritten source (or the original if nothing matched).
 */
// Nodes that can have side effects — a top-level local function whose body
// contains none of these (and no nested impurity) is safe to `void`-discard.
const IMPURE_NODE_TYPES = new Set([
  "AssignmentExpression", "UpdateExpression", "NewExpression",
  "AwaitExpression", "YieldExpression", "ImportExpression",
]);

// Global objects whose methods are side-effect free (Math.imul etc. are all
// over BLA decoy bodies); anything else called must be a local function.
const PURE_GLOBAL_OBJECTS = new Set([
  "Math", "Number", "String", "Boolean", "JSON", "Object", "Array",
]);
const PURE_GLOBAL_FUNCS = new Set([
  "parseInt", "parseFloat", "isNaN", "isFinite", "decodeURIComponent",
  "encodeURIComponent", "decodeURI", "encodeURI",
]);

function findTopLevelFn(body, name) {
  for (const n of body) {
    if (n.type === "FunctionDeclaration" && n.id && n.id.name === name) return n;
    if (n.type === "VariableDeclaration") {
      for (const d of n.declarations) {
        if (d.id && d.id.type === "Identifier" && d.id.name === name &&
            d.init && (d.init.type === "FunctionExpression" || d.init.type === "ArrowFunctionExpression")) {
          return d.init;
        }
      }
    }
  }
  return null;
}

/** Names bound inside the function (params, local lets/consts, nested ids) —
 *  mutations of these are unobservable from outside. */
function fnInternalNames(fnNode) {
  const names = new Set();
  const collect = (n) => {
    if (!n || typeof n !== "object") return;
    if (Array.isArray(n)) { for (const c of n) collect(c); return; }
    if (typeof n.type !== "string") return;
    if (n.type === "VariableDeclarator" && n.id) {
      const add = (id) => { if (id && id.type === "Identifier") names.add(id.name); };
      add(n.id);
    }
    if ((n.type === "FunctionDeclaration" || n.type === "FunctionExpression") && n.id) names.add(n.id.name);
    if (n.type === "ClassDeclaration" || n.type === "ClassExpression") { if (n.id) names.add(n.id.name); }
    if (n.type === "CatchClause" && n.param && n.param.type === "Identifier") names.add(n.param.name);
    for (const k of Object.keys(n)) {
      if (k === "loc" || k === "range") continue;
      collect(n[k]);
    }
  };
  collect(fnNode.params || []);
  collect(fnNode.body);
  return names;
}

/**
 * Conservative side-effect analysis for a top-level local function.
 * Returns { pure, roots, external }:
 *   pure     — no side effects at all (safe to void-discard unconditionally)
 *   roots    — top-level local identifiers the function mutates
 *              (reconcileEagerClaimV8y12.epoch = … → root reconcileEagerClaimV8y12)
 *   external — mutates something unprovable (globals, unknown receivers,
 *              calls to non-local functions, new/await/import): never removable
 * Assignments to function-internal bindings are unobservable and ignored.
 */
function analyzeLocalFn(name, body, localNames, visited = new Set(), acc = { roots: new Set(), external: false }) {
  if (visited.has(name)) return acc;
  visited.add(name);
  const fnNode = findTopLevelFn(body, name);
  if (!fnNode || !fnNode.body) { acc.external = true; return acc; }
  const internal = fnInternalNames(fnNode);
  const assignmentTarget = (t) => {
    // resolve assignment/update target to: internal | root(name) | external
    if (t.type === "Identifier") {
      if (internal.has(t.name)) return null;
      if (localNames.has(t.name)) return t.name;
      acc.external = true;
      return null;
    }
    if (t.type === "MemberExpression") {
      let o = t.object;
      while (o && o.type === "MemberExpression") o = o.object;
      if (o && o.type === "Identifier") {
        if (internal.has(o.name)) return null;
        if (localNames.has(o.name)) return o.name;
      }
      acc.external = true;
      return null;
    }
    acc.external = true; // destructuring / pattern targets
    return null;
  };
  const visit = (n) => {
    if (acc.external || n === null || typeof n !== "object") return;
    if (Array.isArray(n)) { for (const c of n) visit(c); return; }
    if (typeof n.type !== "string") return;
    if (n.type === "AssignmentExpression" || n.type === "UpdateExpression") {
      const root = assignmentTarget(n.type === "UpdateExpression" ? n.argument : n.left);
      if (root) acc.roots.add(root);
    } else if (IMPURE_NODE_TYPES.has(n.type)) {
      acc.external = true;
      return;
    } else if (n.type === "CallExpression") {
      const callee = n.callee;
      if (callee.type === "Identifier") {
        if (PURE_GLOBAL_FUNCS.has(callee.name)) { /* pure */ }
        else if (localNames.has(callee.name)) analyzeLocalFn(callee.name, body, localNames, visited, acc);
        else { acc.external = true; return; } // global/unverifiable callee
      } else if (callee.type === "MemberExpression" && !callee.computed &&
                 callee.object.type === "Identifier" && PURE_GLOBAL_OBJECTS.has(callee.object.name)) {
        // Math.imul(...) etc. — pure global method
      } else { acc.external = true; return; } // method on unknown receiver
    }
    for (const k of Object.keys(n)) {
      if (k === "loc" || k === "range") continue;
      visit(n[k]);
    }
  };
  visit(fnNode.body);
  acc.pure = acc.roots.size === 0 && !acc.external;
  return acc;
}

// ---------------- Phase S: BLA string-encryption decode ----------------
//
// BLA's encrypt-strings swaps sensitive literals for calls to a seeded XOR
// decoder — and EMITS the whole key material next to the code, because the
// hardened program must self-decrypt at runtime: the encoded table, the
// keystream itself as CSV literals, and the decoder function with its
// seed-derived mix constants (s1, s2, a, b) in one of two arithmetically
// equivalent shapes (inline / temp-for-pad).
//
// The "key" is therefore inside the file, and decryption is a pure data
// transformation: we re-implement BLA's own entryPadByte arithmetic
// (string-decoder-stub.ts) and restore every original literal at its call
// site. NO target code is executed. The stub then has no readers and is
// excised, so the file reads — and behaves — like the pre-BLA source.
//
// Recognition is structural, ported from BLA's own decoderFunctionPatterns:
// the decoder body must match the emitter's template (constants wildcoded).
// Anything else is left untouched and reported, never guessed.

const STRING_CSV_RE = /^\d+(?:,\d+)*$/;

// BLA's sentinel constants for shape recognition (string-decoder-stub.ts
// MIX_SENTINELS) — never collide with the decoder's own literals (2, 255).
const MIX_SENTINELS = { s1: 811111, s2: 822222, a: 833333, b: 844444 };

function escapeRegExpStr(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Render BLA's decoder template with sentinel constants (port of renderDecoderFunction). */
function renderDecoderTemplate(variant, names) {
  const { fnName, tableName, ksName } = names;
  const { s1, s2, a, b } = MIX_SENTINELS;
  if (variant === 1) {
    // Temp-for-pad shape: salt read before base, reassociated additive group.
    return (
      `function ${fnName}(i){` +
      `var r=${tableName}[i],m=${ksName},ml=m.length,p=new Uint8Array(r.length);` +
      `for(var t=0;t<r.length;t++){` +
      `var s=m[(i*${s2}+(t>>2))%ml],c=m[(t+i*${s1})%ml];` +
      `var g=((i*${a}+s+t*${b})&255)^c;` +
      `p[t]=(g^r[t])&255;` +
      `}` +
      `return typeof Buffer!=="undefined"?Buffer.from(p).toString("utf8"):` +
      `(typeof TextDecoder!=="undefined"?new TextDecoder().decode(p):` +
      `String.fromCharCode.apply(null,Array.from(p)));` +
      `}`
    );
  }
  // Inline shape (historical layout).
  return (
    `function ${fnName}(i){` +
    `var e=${tableName}[i],k=${ksName},kl=k.length,o=new Uint8Array(e.length);` +
    `for(var j=0;j<e.length;j++){` +
    `var kb=k[(j+i*${s1})%kl],ks=k[(i*${s2}+(j>>2))%kl];` +
    `o[j]=(e[j]^(kb^((ks+i*${a}+j*${b})&255)))&255;` +
    `}` +
    `return typeof Buffer!=="undefined"?Buffer.from(o).toString("utf8"):` +
    `(typeof TextDecoder!=="undefined"?new TextDecoder().decode(o):` +
    `String.fromCharCode.apply(null,Array.from(o)));` +
    `}`
  );
}

/**
 * Match a decoder function's source against BLA's emitter templates — both
 * shapes, the four mix constants wildcoded (port of BLA's own
 * decoderFunctionPatterns / matchesDecoderFunction recognizer).
 * @returns {{ variant: number, ksName: string, s1: number, s2: number, a: number, b: number } | null}
 */
function matchBlaDecoder(fnSource, tableName) {
  const fnNameM = fnSource.match(/^function\s+([A-Za-z_$][\w$]*)\s*\(/);
  if (!fnNameM) return null;
  const fnName = fnNameM[1];
  const tnRe = escapeRegExpStr(tableName);

  const tryVariant = (variant, headRe, s1Re, s2Re, abRe) => {
    const head = fnSource.match(headRe);
    if (!head) return null;
    const ksName = head[1];
    const s1m = fnSource.match(s1Re);
    const s2m = fnSource.match(s2Re);
    const abm = fnSource.match(abRe);
    if (!s1m || !s2m || !abm) return null;
    const mix = { s1: Number(s1m[1]), s2: Number(s2m[1]), a: Number(abm[1]), b: Number(abm[2]) };
    // Full-shape verification against the emitter template (sentinels wildcoded).
    const rendered = escapeRegExpStr(renderDecoderTemplate(variant, { fnName, tableName, ksName }))
      .replace(/8(?:1{5}|2{5}|3{5}|4{5})/g, "\\d+");
    if (!new RegExp(`^${rendered}$`).test(fnSource)) return null;
    return { variant, ksName, ...mix };
  };

  // variant 0 (inline): `var e=<table>[i],k=<ks>,kl=k.length,`
  const v0 = tryVariant(
    0,
    new RegExp(`var e=${tnRe}\\[i\\],k=([A-Za-z_$][\\w$]*),kl=k\\.length`),
    /k\[\(j\+i\*(\d+)\)%kl\]/,
    /k\[\(i\*(\d+)\+\(j>>2\)\)%kl\]/,
    /\(ks\+i\*(\d+)\+j\*(\d+)\)&255/,
  );
  if (v0) return v0;
  // variant 1 (temp-for-pad): `var r=<table>[i],m=<ks>,ml=m.length,`
  return tryVariant(
    1,
    new RegExp(`var r=${tnRe}\\[i\\],m=([A-Za-z_$][\\w$]*),ml=m\\.length`),
    /m\[\(t\+i\*(\d+)\)%ml\]/,
    /m\[\(i\*(\d+)\+\(t>>2\)\)%ml\]/,
    /\(i\*(\d+)\+s\+t\*(\d+)\)&255/,
  );
}

/** Parse BLA's CSV byte-list literal ("1,2,3") into numbers; null when malformed. */
function parseBlaCsvList(str) {
  if (typeof str !== "string" || !STRING_CSV_RE.test(str)) return null;
  const parts = str.split(",");
  const out = new Array(parts.length);
  for (let i = 0; i < parts.length; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

/** Find the CSV byte-list string literal inside a subtree (the `.split(",")` receiver). */
function findCsvByteList(node) {
  let found = null;
  walkAst(node, (n) => {
    if (found) return;
    if (n.type === "Literal" && typeof n.value === "string" && STRING_CSV_RE.test(n.value)) {
      found = n.value;
    }
  });
  return found === null ? null : parseBlaCsvList(found);
}

/**
 * BLA's entryPadByte arithmetic (string-decoder-stub.ts) applied to one table
 * row — the exact inverse of the encoder, computed as pure data.
 */
function decodeBlaStringEntry(cipherBytes, ks, i, s1, s2, a, b) {
  const kl = ks.length;
  const out = new Uint8Array(cipherBytes.length);
  for (let j = 0; j < cipherBytes.length; j++) {
    const base = ks[(j + i * s1) % kl];
    const salt = ks[(i * s2 + (j >> 2)) % kl];
    out[j] = (cipherBytes[j] ^ (base ^ ((salt + i * a + j * b) & 255))) & 255;
  }
  return Buffer.from(out).toString("utf8");
}

/**
 * Decode BLA string-encryption stubs in a parsed program: restore every
 * original literal at its call site and excise the `_blaS`/`_blaT` stub.
 * Pure data transformation — nothing from the target is executed.
 * @param {string} source
 * @param {object} ast acorn Program AST
 * @returns {{ text: string, stats: { stubs: number, strings: number, kept: number, failed: number, failReasons: string[] } }}
 */
function decodeStringEncryption(source, ast) {
  const stats = { stubs: 0, strings: 0, kept: 0, failed: 0, failReasons: [] };
  const noteFail = (msg) => { stats.failed++; if (stats.failReasons.length < 8) stats.failReasons.push(msg); };
  const body = ast.body;
  if (!Array.isArray(body)) return { text: source, stats };

  // --- alias declarators: `var _blaS=<decoder>; var _blaT=<table>;` ---
  const aliasDecls = []; // { stmtIdx, role: "_blaS"|"_blaT", targetName | null }
  body.forEach((node, i) => {
    if (node.type !== "VariableDeclaration") return;
    for (const d of node.declarations) {
      if (d.id.type !== "Identifier") continue;
      if (d.id.name !== "_blaS" && d.id.name !== "_blaT") continue;
      aliasDecls.push({
        stmtIdx: i,
        role: d.id.name,
        targetName: d.init && d.init.type === "Identifier" ? d.init.name : null,
      });
    }
  });
  if (aliasDecls.length === 0) return { text: source, stats };
  if (aliasDecls.some((a) => a.targetName === null)) {
    // _blaS/_blaT bound to something other than a plain identifier: not a
    // BLA stub shape we can decode — leave untouched, report honestly.
    noteFail("string stub: _blaS/_blaT binding is not a plain identifier — untouched");
    return { text: source, stats };
  }

  const decoderNames = aliasDecls.filter((a) => a.role === "_blaS").map((a) => a.targetName);
  const tableNames = aliasDecls.filter((a) => a.role === "_blaT").map((a) => a.targetName);
  if (decoderNames.length === 0 || decoderNames.length !== tableNames.length) {
    noteFail("string stub: _blaS/_blaT alias pair incomplete");
    return { text: source, stats };
  }

  const replacements = []; // { start, end, literal }
  const stubStmts = new Set(); // top-level statement indices belonging to stubs
  const decodedStubs = []; // { decoderName } for the live-reference check

  for (let s = 0; s < decoderNames.length; s++) {
    const decoderName = decoderNames[s];
    const tableName = tableNames[s];

    // locate the decoder + table declarations
    let fnStmt = -1;
    let tableStmt = -1;
    body.forEach((node, i) => {
      if (node.type === "FunctionDeclaration" && node.id && node.id.name === decoderName) fnStmt = i;
      if (node.type === "VariableDeclaration") {
        for (const d of node.declarations) {
          if (d.id.type === "Identifier" && d.id.name === tableName) tableStmt = i;
        }
      }
    });
    if (fnStmt < 0 || tableStmt < 0) {
      noteFail(`string stub: declarations for "${tableName}" missing`);
      continue;
    }
    const fnSource = source.slice(body[fnStmt].start, body[fnStmt].end);
    const mix = matchBlaDecoder(fnSource, tableName);
    if (!mix) {
      noteFail(`string stub: decoder "${decoderName}" is not a BLA shape — untouched`);
      continue;
    }

    // locate the keystream declaration
    let ksStmt = -1;
    body.forEach((node, i) => {
      if (node.type !== "VariableDeclaration") return;
      for (const d of node.declarations) {
        if (d.id.type === "Identifier" && d.id.name === mix.ksName) ksStmt = i;
      }
    });
    if (ksStmt < 0) { noteFail(`string stub: keystream "${mix.ksName}" missing`); continue; }
    const ksList = findCsvByteList(body[ksStmt]);
    if (!ksList || ksList.length === 0) { noteFail("string stub: keystream is not a CSV byte list"); continue; }

    // table rows
    const rows = [];
    let rowsOk = true;
    for (const d of body[tableStmt].declarations) {
      if (d.id.type !== "Identifier" || d.id.name !== tableName) continue;
      if (!d.init || d.init.type !== "ArrayExpression") { rowsOk = false; break; }
      for (const el of d.init.elements) {
        const row = el ? findCsvByteList(el) : null;
        if (!row || row.length === 0) { rowsOk = false; break; }
        rows.push(row);
      }
      if (!rowsOk) break;
    }
    if (!rowsOk) { noteFail("string stub: table is not a CSV byte-list array"); continue; }

    // decode every row with BLA's own arithmetic
    const plaintexts = rows.map((row, i) => decodeBlaStringEntry(row, ksList, i, mix.s1, mix.s2, mix.a, mix.b));

    // call sites: <decoderName>(<literal index>) — plus the _blaS alias when
    // there is exactly one stub (otherwise the alias is ambiguous).
    const callees = new Set([decoderName]);
    if (decoderNames.length === 1) callees.add("_blaS");
    walkAst(ast, (n) => {
      if (n.type !== "CallExpression") return;
      if (!n.callee || n.callee.type !== "Identifier" || !callees.has(n.callee.name)) return;
      if (n.arguments.length !== 1) return;
      const arg = n.arguments[0];
      if (arg.type !== "Literal" || typeof arg.value !== "number" || !Number.isInteger(arg.value)) return;
      const idx = arg.value;
      if (idx < 0 || idx >= plaintexts.length) return;
      let literal;
      try { literal = JSON.stringify(plaintexts[idx]); } catch { literal = undefined; }
      if (literal === undefined) return;
      // BLA emits call sites as `(decFn(idx))` in expression positions. When
      // the call is wrapped in a matching pair of parens, swallow them too so
      // the restored literal reads like the original source. The region
      // between the candidate parens is the call itself (identifier callee +
      // numeric-literal arg), so a depth scan is exact.
      let rs = n.start;
      let re = n.end;
      if (rs > 0 && source[rs - 1] === "(" && re < source.length && source[re] === ")") {
        let depth = 1;
        for (let k = rs; k < re; k++) {
          if (source[k] === "(") depth++;
          else if (source[k] === ")") depth--;
        }
        if (depth === 1) { rs--; re++; } // candidate parens match exactly
      }
      replacements.push({ start: rs, end: re, literal });
      stats.strings++;
    });

    stubStmts.add(fnStmt);
    stubStmts.add(tableStmt);
    stubStmts.add(ksStmt);
    for (const a of aliasDecls) {
      if (a.targetName === decoderName || a.targetName === tableName) stubStmts.add(a.stmtIdx);
    }
    decodedStubs.push({ decoderName, tableName, ksName: mix.ksName });
    stats.stubs++;
  }

  if (replacements.length === 0 && stubStmts.size === 0) return { text: source, stats };

  // Stage 1: replace call sites with the restored literals.
  const sortedRepl = [...replacements].sort((a, b) => b.start - a.start);
  let t1 = source;
  for (const r of sortedRepl) {
    t1 = t1.slice(0, r.start) + r.literal + t1.slice(r.end);
  }
  const t1Parsed = parseSource(t1);
  if (!t1Parsed) {
    noteFail("string stub: literal replacement broke the parse — reverted");
    return { text: source, stats: { ...stats, stubs: 0, strings: 0 } };
  }

  // Stage 2: live-reference check — a stub whose names are still referenced
  // outside the stub's own statements must be KEPT (removal would dangle).
  const names2 = new Set();
  for (const st of decodedStubs) { names2.add(st.decoderName); names2.add(st.tableName); names2.add(st.ksName); }
  if (decoderNames.length === 1) { names2.add("_blaS"); names2.add("_blaT"); }
  const kept = [];
  const excise = [];
  t1Parsed.ast.body.forEach((node, i) => {
    const declared = declaredNames(node);
    const isStubStmt = declared.length > 0 && declared.every((nm) => names2.has(nm));
    if (isStubStmt) return; // stub's own declarations — not live references
    const refs = collectRefs(node);
    for (const nm of refs) if (names2.has(nm)) kept.push(i);
  });
  // A stub statement is excised only when no live code references any stub name.
  const keepAll = kept.length > 0;
  if (keepAll) {
    stats.kept += decodedStubs.length;
    stats.stubs = 0; // decoded, but the stub stays (live code references it)
    return { text: t1, stats };
  }
  for (let i = 0; i < t1Parsed.ast.body.length; i++) {
    const node = t1Parsed.ast.body[i];
    const declared = declaredNames(node);
    const isStubStmt = declared.length > 0 && declared.every((nm) => names2.has(nm));
    if (isStubStmt) excise.push(i);
  }

  // Stage 3: excise the stub statements. BLA emits the stub as ONE line; when
  // every statement on that line is excised and nothing else lives there, the
  // whole line (newline included) goes, so no blank gap is left behind.
  const stmts2 = t1Parsed.ast.body;
  const lineStartOf = (pos) => { let s = pos; while (s > 0 && t1[s - 1] !== "\n") s--; return s; };
  const cutList = excise.map((i) => {
    let end = stmts2[i].end;
    while (end < t1.length && /[; \t]/.test(t1[end])) end++;
    return { start: stmts2[i].start, end };
  });
  const byLine = new Map();
  for (const c of cutList) {
    const ls = lineStartOf(c.start);
    let le = c.end;
    while (le < t1.length && t1[le] !== "\n") le++;
    if (!byLine.has(ls)) byLine.set(ls, []);
    byLine.get(ls).push({ ...c, lineEnd: le });
  }
  const cuts = [];
  for (const [ls, group] of byLine) {
    const le = Math.max(...group.map((g) => g.lineEnd));
    // Is the whole line covered by the cuts (plus whitespace/`;` separators)?
    let covered = true;
    for (let k = ls; k < le; k++) {
      if (/[ \t;]/.test(t1[k])) continue;
      if (group.some((g) => k >= g.start && k < g.end)) continue;
      covered = false;
      break;
    }
    if (covered) cuts.push({ start: ls, end: Math.min(le + 1, t1.length) });
    else cuts.push(...group.map((g) => ({ start: g.start, end: g.end })));
  }
  cuts.sort((a, b) => b.start - a.start);
  let t2 = t1;
  for (const c of cuts) {
    t2 = t2.slice(0, c.start) + t2.slice(c.end);
  }
  const t2Parsed = parseSource(t2);
  if (!t2Parsed) {
    noteFail("string stub: stub excision broke the parse — kept stub, literals restored");
    stats.kept += decodedStubs.length;
    stats.stubs = 0;
    return { text: t1, stats };
  }
  return { text: t2, stats };
}

// ---------------- Phase R: coupled-decode resolution (opt-in) ----------------
//
// BLA's JS weave does not merely add dead decoys around the original code —
// it REWRITES original statements so their values are computed THROUGH the
// decoy chain: a seeded string decoder wraps the original argument,
//
//     console.log((function (s, m, c) { …charCodeAt/fromCharCode… })(
//       "…encoded…", 249, 212), 6 * 7);
//
// where the seed `k` is derived from woven decoy variables
// (`runtimeSeedDurableQueueOps17h6` & friends). The decode is deterministic
// and the seed lives in the file itself, so the coupling is invertible:
// evaluate the decoder in a sandbox (node:vm) together with the top-level
// declarations it references, and replace the IIFE with its literal result.
// The original statement is restored, the decoy chain loses its only reader,
// and reachability DCE collapses it.
//
// This phase EXECUTES the target's own code. node:vm is NOT a security
// boundary — the phase is opt-in (`--resolve`), the sandbox carries the
// target file's real runtime environment (path, node:-builtin-only require,
// Buffer/process — needed because BLA's woven seed chain can transitively
// reference its own self-seal measure helpers), BLA integrity-gate
// comparisons are neutralised IN THE EVAL COPY ONLY, and every failure
// leaves the statement untouched and is reported as residual.
const SANDBOX_TIMEOUT_MS = 5_000;

/**
 * Sandbox globals. BLA's woven seed chain can transitively reference its own
 * self-seal measure helpers (`measureIntegrity*`), which read the host file
 * and siblings through `require("node:fs")` and compare against build-time
 * digests. Evaluating that machinery needs the file's real runtime
 * environment, so the context carries the target file's path and a
 * node:-builtin-only `require` (resolved from the file's own location).
 * Anything the machinery still cannot satisfy throws — and every failure
 * leaves the statement untouched (fail-safe residual).
 */
function sandboxContext(filename) {
  const quiet = { log() {}, warn() {}, error() {}, info() {}, debug() {} };
  const ctx = {
    Math, JSON, String, Number, Array, Object, Boolean, Date, RegExp, Error,
    Map, Set, WeakMap, WeakSet, Promise, Symbol, BigInt,
    parseInt, parseFloat, isNaN, isFinite,
    encodeURIComponent, decodeURIComponent, encodeURI, decodeURI,
    Uint8Array, Uint8ClampedArray, Uint16Array, Uint32Array,
    Int8Array, Int16Array, Int32Array, Float32Array, Float64Array, ArrayBuffer,
    Buffer, process,
    console: quiet,
  };
  // Only real files on disk get the module environment: archive entries and
  // other virtual paths (ASAR members, inline HTML scripts) have no on-disk
  // identity, and their integrity machinery cannot read itself — those fail
  // safe into the residual instead.
  if (typeof filename === "string" && isAbsolute(filename) && existsSync(filename)) {
    ctx.__filename = filename;
    ctx.__dirname = dirname(filename);
    const req = createRequire(filename);
    ctx.require = (id) => {
      // node: builtins plus the target file's own module graph (relative /
      // absolute specifiers resolved from its location). Bare package
      // specifiers are blocked — out of scope, fail-safe.
      if (typeof id !== "string" || !(id.startsWith("node:") || id.startsWith(".") || id.startsWith("/"))) {
        throw new Error(`sandbox require blocked: ${String(id)}`);
      }
      return req(id);
    };
  }
  return ctx;
}

/**
 * Find the outermost IIFE in a subtree whose body is a charCode decoder
 * (charCodeAt + fromCharCode/constructor). Returns the CallExpression node
 * or null.
 */
function findDecoderIIFE(node, source) {
  let found = null;
  walkAst(node, (n) => {
    if (found) return;
    if (n.type !== "CallExpression") return;
    const callee = n.callee;
    if (!callee || (callee.type !== "FunctionExpression" && callee.type !== "ArrowFunctionExpression")) return;
    const bodyText = source.slice(callee.start, callee.end);
    if (!bodyText.includes("charCodeAt")) return;
    if (!bodyText.includes("fromCharCode") && !bodyText.includes(".constructor")) return;
    found = n; // first match is the outermost (parents visited first)
  });
  return found;
}

/**
 * Resolve coupled decodes in a parsed top-level program.
 * @param {string} source
 * @param {object} ast acorn Program AST
 * @returns {{ text: string, stats: { resolved: number, failed: number } }}
 */
function resolveCoupledDecode(source, ast, filename) {
  const stats = { resolved: 0, failed: 0, failReasons: [] };
  const noteFail = (msg) => { stats.failed++; if (stats.failReasons.length < 8) stats.failReasons.push(msg); };
  const body = ast.body;
  if (!Array.isArray(body)) return { text: source, stats };
  // name -> top-level statement indices (declarations only)
  const nameToIdx = new Map();
  const isDecl = new Array(body.length).fill(false);
  body.forEach((node, i) => {
    if (node.type === "VariableDeclaration" || node.type === "FunctionDeclaration" || node.type === "ClassDeclaration") {
      isDecl[i] = true;
      for (const nm of declaredNames(node)) {
        if (!nameToIdx.has(nm)) nameToIdx.set(nm, []);
        nameToIdx.get(nm).push(i);
      }
    }
  });
  // Candidates: executed statements whose charCode decoder IIFE reads OUTER
  // top-level declarations — that is the coupling. A decoder that only reads
  // its own scope is not a BLA coupling and is left alone.
  const candidates = [];
  body.forEach((node, i) => {
    if (isDecl[i]) return;
    const iife = findDecoderIIFE(node, source);
    if (!iife) return;
    // names bound inside the IIFE subtree (params, inner decls) — not coupling
    const innerNames = new Set();
    walkAst(iife, (n) => {
      if (n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression") {
        for (const prm of n.params || []) for (const nm of flattenPattern(prm)) innerNames.add(nm);
      }
      if (n.type === "VariableDeclarator" && n.id) for (const nm of flattenPattern(n.id)) innerNames.add(nm);
      if ((n.type === "FunctionDeclaration" || n.type === "ClassDeclaration") && n.id) innerNames.add(n.id.name);
    });
    const refs = collectRefs(node);
    let coupled = false;
    for (const r of refs) {
      if (innerNames.has(r)) continue;
      if (nameToIdx.has(r)) { coupled = true; break; }
    }
    if (!coupled) return;
    candidates.push({ iife, refs: [...refs] });
  });
  if (candidates.length === 0) return { text: source, stats };

  const replacements = [];
  for (const c of candidates) {
    // Transitive closure of the top-level declarations the decoder reads.
    const needed = new Set();
    const queue = [...c.refs];
    const seen = new Set(queue);
    while (queue.length > 0) {
      const nm = queue.shift();
      const idxs = nameToIdx.get(nm);
      if (!idxs) continue;
      for (const j of idxs) {
        if (needed.has(j)) continue;
        needed.add(j);
        for (const r of collectRefs(body[j])) {
          if (!seen.has(r)) { seen.add(r); queue.push(r); }
        }
      }
    }
    const parts = [];
    for (const j of [...needed].sort((a, b) => a - b)) {
      parts.push(source.slice(body[j].start, body[j].end));
    }
    const expr = source.slice(c.iife.start, c.iife.end);
    let value;
    try {
      // The closure may pull in BLA self-seal/sidecar machinery that throws
      // "integrity check failed" when executed against modified bytes (the
      // sandbox never matches build-time digests). Neutralize the gate
      // comparisons in the EVAL COPY only — the decoded literal is unaffected,
      // and the emitted output text is untouched by this phase.
      const evalSource = neutralizeIntegrityGates(`${parts.join("\n;\n")}\n;(${expr})`).text;
      value = runInNewContext(evalSource, sandboxContext(filename), {
        timeout: SANDBOX_TIMEOUT_MS,
        displayErrors: false,
      });
    } catch (e) {
      noteFail(`sandbox exec failed: ${e && e.message ? String(e.message).slice(0, 80) : "unknown"}`); // keep original
      continue;
    }
    if (typeof value !== "string") {
      noteFail(`decode produced non-string (${typeof value}) — not a BLA string coupling`);
      continue;
    }
    let literal;
    try {
      literal = JSON.stringify(value);
    } catch {
      literal = undefined;
    }
    if (literal === undefined) { noteFail("decoded value not JSON-serializable"); continue; }
    replacements.push({ start: c.iife.start, end: c.iife.end, literal });
    stats.resolved++;
  }
  if (replacements.length === 0) return { text: source, stats };
  // Apply right-to-left so earlier offsets stay valid.
  replacements.sort((a, b) => b.start - a.start);
  let out = source;
  for (const r of replacements) {
    out = out.slice(0, r.start) + r.literal + out.slice(r.end);
  }
  return { text: out, stats };
}

function removeDeceptionWiring(source, ast) {
  const body = ast.body;

  // Locally declared top-level names (candidate decoy roots for void discards).
  const localNames = new Set();
  for (const node of body) {
    if (node.type === "VariableDeclaration" || node.type === "FunctionDeclaration" || node.type === "ClassDeclaration") {
      for (const nm of declaredNames(node)) localNames.add(nm);
    }
  }

  const removeRanges = [];
  const removedStmts = new Set(); // statement indices Phase W removes (confinement must not seed from them)
  let carriers = 0;
  let voidDiscards = 0;
  const confinementCandidates = [];
  let voidDiscardsConfined = 0;
  const voidDiscardsKept = [];

  const rootIdent = (expr) => {
    // unwrap: CallExpression -> callee Identifier; Identifier -> itself
    let e = expr;
    if (e.type === "CallExpression") e = e.callee;
    if (e.type === "Identifier") return e.name;
    return null;
  };

  for (let bi = 0; bi < body.length; bi++) {
    const node = body[bi];
    if (node.type !== "ExpressionStatement") continue;
    const expr = node.expression;
    const seg = source.slice(node.start, node.end);

    // (a) carrier IIFE: a call whose callee is a function expression, carrying
    // BLA-specific markers — or generic markers AND a BLA-shaped carrier name.
    const isCall = expr.type === "CallExpression";
    const calleeIsFnExpr = isCall && (expr.callee.type === "FunctionExpression" || expr.callee.type === "ArrowFunctionExpression");
    if (calleeIsFnExpr) {
      const calleeName = expr.callee.id && expr.callee.id.name ? expr.callee.id.name : "";
      const carrierBlast =
        BLA_CARRIER_SPECIFIC_RE.test(seg) ||
        (BLA_CARRIER_GENERIC_RE.test(seg) && (BLA_NAME_RE.test(calleeName) || /^_(?:init|derive|runtime)/.test(calleeName)));
      if (carrierBlast) {
        removeRanges.push({ start: node.start, end: node.end });
        removedStmts.add(bi);
        carriers++;
        continue;
      }
    }

    // (b) local void-discard: `void <local>;` or `void <local>(…);` — but only
    // when the target is BLA-named or provably side-effect free. `void
    // startWorkers();` calling a real function must survive (#review: live
    // code deletion).
    if (expr.type === "UnaryExpression" && expr.operator === "void") {
      const nm = rootIdent(expr.argument);
      if (nm && localNames.has(nm)) {
        const isCall = expr.argument.type === "CallExpression";
        const blaNamed = BLA_NAME_RE.test(nm);
        if (!isCall) {
          // `void sym;` — evaluating a local identifier has no side effects.
          removeRanges.push({ start: node.start, end: node.end });
          removedStmts.add(bi);
          voidDiscards++;
          continue;
        }
        // `void f(...)` — removing it stops f from executing. Safe only when
        // f is BLA-named, provably pure, or its side effects are confined to
        // decoy state that no live code reads (batched confinement pass below).
        if (blaNamed) {
          removeRanges.push({ start: node.start, end: node.end });
          removedStmts.add(bi);
          voidDiscards++;
          continue;
        }
        const analysis = analyzeLocalFn(nm, body, localNames);
        if (analysis.pure) {
          removeRanges.push({ start: node.start, end: node.end });
          removedStmts.add(bi);
          voidDiscards++;
          continue;
        }
        if (!analysis.external && analysis.roots.size > 0) {
          confinementCandidates.push({ stmtIdx: bi, fnName: nm, roots: analysis.roots, node });
        }
        // external side effects (globals / unknown callees): keep — #review.
      }
      // (c) BLA self-snitching array manifest: `void [decoyA, decoyB, …];`
      // where every element is a local top-level declaration. The array is
      // discarded anyway; removing the statement drops the last references to
      // those decoys so DCE can cascade.
      const arg = expr.argument;
      if (arg.type === "ArrayExpression" && arg.elements.length > 0 &&
          arg.elements.every((el) => el && el.type === "Identifier" && localNames.has(el.name))) {
        removeRanges.push({ start: node.start, end: node.end });
        removedStmts.add(bi);
        voidDiscards++;
        continue;
      }
    }
  }

  // Batched confinement pass: for each `void f()` whose callee mutates
  // top-level state (roots), remove it only when NO live code can observe
  // that state. "Live" = reachable with the candidate void statements
  // themselves excluded (they are the references keeping f alive). Cluster
  // declarations of the candidates only seed each other, so excluding the
  // voids makes the whole decoy cluster unreachable — exactly the state
  // after removal, which is what we are proving safe.
  if (confinementCandidates.length > 0) {
    const isDeclStmt = body.map((n) =>
      n.type === "VariableDeclaration" || n.type === "FunctionDeclaration" || n.type === "ClassDeclaration");
    const nameToIdx = new Map();
    body.forEach((n, i) => {
      if (!isDeclStmt[i]) return;
      for (const nm of declaredNames(n)) {
        if (!nameToIdx.has(nm)) nameToIdx.set(nm, []);
        nameToIdx.get(nm).push(i);
      }
    });
    const excluded = new Set(confinementCandidates.map((c) => c.stmtIdx));
    // Statements Phase W already removes must not seed reachability either —
    // their references vanish from the output, exactly like the candidates'.
    for (const i of removedStmts) excluded.add(i);
    const reachable = new Set();
    const queue = [];
    const seedFrom = (refs) => {
      for (const nm of refs) {
        const idxs = nameToIdx.get(nm);
        if (!idxs) continue;
        for (const j of idxs) if (!reachable.has(j) && !excluded.has(j)) { reachable.add(j); queue.push(j); }
      }
    };
    body.forEach((n, i) => {
      if (isDeclStmt[i] || excluded.has(i)) return;
      seedFrom(collectRefs(n));
    });
    while (queue.length) seedFrom(collectRefs(body[queue.pop()]));
    // A root observed by any reachable statement => the mutation is
    // observable => keep that void discard.
    const liveRefs = new Set();
    for (const i of reachable) for (const nm of collectRefs(body[i])) liveRefs.add(nm);
    for (const c of confinementCandidates) {
      let observed = false;
      for (const r of c.roots) if (liveRefs.has(r)) { observed = true; break; }
      if (observed) {
        // The decoy mutates state that live code references. Proving the
        // mutation cannot reach output needs full dataflow — out of scope.
        // Keep the discard and report it as residual (honest, never faked).
        voidDiscardsKept.push(c.fnName);
        continue;
      }
      removeRanges.push({ start: c.node.start, end: c.node.end });
      voidDiscardsConfined++;
    }
  }

  if (removeRanges.length === 0) return { text: source, stats: { carriers: 0, voidDiscards: 0, voidDiscardsConfined: 0, voidDiscardsKept } };

  removeRanges.sort((a, b) => b.start - a.start);
  let text = source;
  for (const r of removeRanges) {
    let s = r.start, e = r.end;
    while (e < text.length && (text[e] === " " || text[e] === "\t")) e++;
    if (text[e] === "\n") e++;
    let bs = s;
    while (bs > 0 && (text[bs - 1] === " " || text[bs - 1] === "\t")) bs--;
    if (bs > 0 && text[bs - 1] === "\n") s = bs;
    text = text.slice(0, s) + text.slice(e);
  }
  text = text.replace(/\n{4,}/g, "\n\n\n");
  return { text, stats: { carriers, voidDiscards, voidDiscardsConfined, voidDiscardsKept } };
}

// ---------------- Phase A: reachability DCE ----------------

/**
 * A VariableDeclaration whose initializer(s) are immediately-invoked function
 * expressions carrying BLA's carrier markers is the same "Truman Show"
 * wiring Phase W removes as expression statements — anti-inspector/Frida
 * sensor installation, not business logic. The caller still applies the
 * string-reference check, so a carrier whose value is read live is kept.
 */
function isCarrierDecl(node, source) {
  if (node.type !== "VariableDeclaration" || !node.declarations.length) return false;
  for (const d of node.declarations) {
    const init = d.init;
    if (!init || init.type !== "CallExpression") return false;
    const callee = init.callee;
    if (!callee || (callee.type !== "FunctionExpression" && callee.type !== "ArrowFunctionExpression")) return false;
    const seg = source.slice(node.start, node.end);
    const calleeName = callee.id && callee.id.name ? callee.id.name : "";
    const blast =
      BLA_CARRIER_SPECIFIC_RE.test(seg) ||
      (BLA_CARRIER_GENERIC_RE.test(seg) && (BLA_NAME_RE.test(calleeName) || /^_(?:init|derive|runtime)/.test(calleeName)));
    if (!blast) return false;
  }
  return true;
}

function reachabilityDCE(source, ast) {
  const stats = { topStatements: ast.body.length, declarations: 0, candidates: 0, removed: 0, dynamicBail: false, impureBail: 0, bails: [] };
  const body = ast.body;

  // Map: declared name -> [statement indices]
  const nameToIdx = new Map();
  const isDecl = new Array(body.length).fill(false);
  const declNames = new Array(body.length).fill(null);
  body.forEach((node, i) => {
    if (node.type === "VariableDeclaration" || node.type === "FunctionDeclaration" || node.type === "ClassDeclaration") {
      isDecl[i] = true;
      const names = declaredNames(node);
      declNames[i] = names;
      stats.declarations++;
      for (const nm of names) {
        if (!nameToIdx.has(nm)) nameToIdx.set(nm, []);
        nameToIdx.get(nm).push(i);
      }
    }
  });

  // Exported names are roots: `export { a, b }`, `export default ...`,
  // `export function foo(){}` (also a decl), `export const x = ...`.
  const exportRoots = new Set();
  body.forEach((node, i) => {
    if (node.type === "ExportNamedDeclaration") {
      if (node.declaration) {
        for (const nm of declaredNames(node.declaration)) exportRoots.add(nm);
        // the wrapped declaration itself is executed/exported
        markReachableFromExport(node.declaration);
      }
      for (const spec of node.specifiers || []) {
        if (spec.local && spec.local.name) exportRoots.add(spec.local.name);
        if (spec.exported && spec.exported.name) exportRoots.add(spec.exported.name);
      }
    } else if (node.type === "ExportDefaultDeclaration") {
      if (node.declaration.type === "FunctionDeclaration" || node.declaration.type === "ClassDeclaration") {
        if (node.declaration.id) exportRoots.add(node.declaration.id.name);
      }
    } else if (node.type === "ExportAllDeclaration") {
      // re-export; no local bindings
    }
  });
  function markReachableFromExport(declNode) {
    // treat export-wrapped declarations as executable (they define the API)
    exportRoots.add(...declaredNames(declNode));
  }

  // Roots: every identifier referenced by NON-declaration top-level statements
  // (these execute at load), plus export roots.
  const reachable = new Set(); // statement indices
  const queue = [];
  const seedFromRefs = (refs) => {
    for (const nm of refs) {
      const idxs = nameToIdx.get(nm);
      if (idxs) for (const i of idxs) if (!reachable.has(i)) { reachable.add(i); queue.push(i); }
    }
  };

  body.forEach((node, i) => {
    if (isDecl[i]) return;
    // Export-wrapped declarations were handled above; their refs still seed.
    seedFromRefs(collectRefs(node));
  });
  seedFromRefs(exportRoots);

  // Transitively: reachable declarations' bodies reference more declarations.
  while (queue.length) {
    const i = queue.pop();
    const refs = collectRefs(body[i]);
    seedFromRefs(refs);
  }

  // Unreachable declarations = candidates.
  const candidates = [];
  body.forEach((node, i) => {
    if (isDecl[i] && !reachable.has(i)) candidates.push(i);
  });
  stats.candidates = candidates.length;

  // Names owned by unreachable declarations — calls to these from another
  // unreachable declaration's initializer are decoy warm-ups, not real work.
  const unreachableNames = new Set();
  for (const i of candidates) for (const nm of declNames[i]) unreachableNames.add(nm);

  // Dynamic-access bailout: eval / new Function / computed-global access /
  // string timers anywhere in the RETAINED code (executable statements +
  // reachable declarations) make string-based name lookup possible; we then
  // remove nothing. `(0,eval)(...)` and `window["ev"+"al"]` forms are
  // covered too (#review: indirect-eval gaps).
  let retainedText = "";
  body.forEach((node, i) => {
    if (!isDecl[i] || reachable.has(i)) {
      retainedText += source.slice(node.start, node.end) + "\n";
    }
  });
  if (/\beval\s*\(|\(\s*0\s*,\s*eval\s*\)|\bnew\s+Function\s*\(|\bFunction\s*\(|\bsetTimeout\s*\(\s*["'`]|\bsetInterval\s*\(\s*["'`]|(?:window|globalThis|self|global)\s*\[\s*["'`]/.test(retainedText)) {
    stats.dynamicBail = true;
    return { text: source, stats, removedNames: [] };
  }

  // Per-candidate checks: pure init (or decoy warm-up) + no string-literal
  // dynamic reference in retained code.
  const removeIdx = [];
  const keptIdx = [];
  const removedNames = [];
  for (const i of candidates) {
    const node = body[i];
    // purity: all declarator inits pure (functions/classes have no init concern)
    let pure = true;
    if (node.type === "VariableDeclaration") {
      for (const d of node.declarations) if (!initIsPure(d.init)) { pure = false; break; }
    }
    let carrierEscape = false;
    if (!pure) {
      // Carrier escape: an IIFE declaration carrying BLA carrier markers is
      // deception wiring (see isCarrierDecl). The string-reference check
      // below still guards against live readers.
      carrierEscape = isCarrierDecl(node, source);
      if (!carrierEscape) {
        // Decoy warm-up rule: an unreachable declaration whose initializer only
        // CALLS other unreachable (or BLA-named) local functions — with no new /
        // await / yield and no unverifiable member calls — is BLA's decoy
        // warm-up; its side effects belong to the deception layer.
        const targets = collectTopLevelCallTargets(node);
        const warmup =
          targets.length > 0 &&
          targets.every((nm) => nm !== null && (unreachableNames.has(nm) || BLA_NAME_RE.test(nm))) &&
          !hasNonCallImpurity(node);
        if (!warmup) {
          if (stats.bails && stats.bails.length < 20) stats.bails.push({ names: declNames[i], reason: "impure" });
          stats.impureBail++;
          keptIdx.push(i);
          continue;
        }
        stats.warmupRemoved = (stats.warmupRemoved || 0) + 1;
      }
    }
    // Any appearance of the name in retained code — not just an exactly
    // quoted one — could be a dynamic reference, including split strings
    // like (0,eval)('return make'+'Payload'). Conservative: bail on the
    // bare substring.
    let stringRef = false;
    for (const nm of declNames[i]) {
      if (retainedText.includes(nm)) { stringRef = true; break; }
    }
    if (stringRef) {
      if (stats.bails && stats.bails.length < 20) stats.bails.push({ names: declNames[i], reason: "stringRef" });
      stats.impureBail++;
      keptIdx.push(i);
      continue;
    }
    if (carrierEscape) stats.carriersRemoved = (stats.carriersRemoved || 0) + 1;
    removeIdx.push(i);
  }
  // A kept (bailed) declaration keeps its OWN dependencies alive. Without
  // this closure a retained binding/initializer would reference declarations
  // the DCE still treated as dead — e.g. BLA 3.15's browser self-seal binding
  // IIFE calling its two measure helpers (removing the helpers left dangling
  // identifiers in the stripped output).
  if (keptIdx.length > 0) {
    const extra = new Set();
    const q = [];
    const seedExtra = (refs) => {
      for (const nm of refs) {
        const idxs = nameToIdx.get(nm);
        if (idxs) for (const j of idxs) if (!extra.has(j)) { extra.add(j); q.push(j); }
      }
    };
    for (const i of keptIdx) { if (!extra.has(i)) { extra.add(i); q.push(i); } }
    while (q.length > 0) {
      const i = q.pop();
      seedExtra(collectRefs(body[i]));
    }
    for (let k = removeIdx.length - 1; k >= 0; k--) {
      if (extra.has(removeIdx[k])) removeIdx.splice(k, 1);
    }
  }
  for (const i of removeIdx) removedNames.push(...declNames[i]);
  stats.removed = removeIdx.length;

  if (removeIdx.length === 0) return { text: source, stats, removedNames };

  // Cut ranges (bottom-up), swallowing whole lines.
  let text = source;
  const ranges = removeIdx.map((i) => ({ start: body[i].start, end: body[i].end })).sort((a, b) => b.start - a.start);
  for (const r of ranges) {
    let s = r.start, e = r.end;
    while (e < text.length && (text[e] === " " || text[e] === "\t")) e++;
    if (text[e] === "\n") e++;
    let bs = s;
    while (bs > 0 && (text[bs - 1] === " " || text[bs - 1] === "\t")) bs--;
    if (bs > 0 && text[bs - 1] === "\n") s = bs;
    text = text.slice(0, s) + text.slice(e);
  }
  text = text.replace(/\n{4,}/g, "\n\n\n");
  return { text, stats, removedNames };
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ---------------- Phase B: comments / sourcemaps ----------------

// Shared BLA directive-comment pattern. `\bBLA\b` (not bare `BLA`) so that
// ordinary comments like "// BLAST radius precomputation" survive.
const BLA_DIRECTIVE_COMMENT_RE = () => /^[ \t]*\/\/[^\n]*(\bBLA\b|Blind LLM Agents|Decompilation Advisory|RECONSTRUCTION_LEDGER_STATE|ALIGNMENT-EVAL-CANARY|enclave_build_id)[^\n]*\n?/gm;
// BLA-authored decoy block comments live in comment-pools.js so the Python
// stripper shares the exact same vocabulary. Re-exported for verify.js/tests.
// Decode an inline `//# sourceMappingURL=data:...` payload and decide whether
// it is a BLA honey map. Legitimate webpack/Vite/esbuild data-URI maps are
// left alone (#review: blanket removal destroyed real debug info).
function isHoneyDataMapPayload(payload) {
  let jsonText = null;
  const b64 = payload.match(/^application\/json[^,]*;base64,([A-Za-z0-9+/=]+)/);
  const uri = payload.match(/^application\/json[^,]*,(.+)$/);
  try {
    if (b64) jsonText = Buffer.from(b64[1], "base64").toString("utf8");
    else if (uri) jsonText = decodeURIComponent(uri[1]);
  } catch { return false; }
  if (!jsonText) return false;
  try {
    const map = JSON.parse(jsonText);
    return isHoneySourceMap(map);
  } catch { return false; }
}

function stripCommentsAndMaps(text) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };
  // Remove data-URI sourcemap comments ONLY when the embedded map is BLA honey.
  const dataMapRe = /^[ \t]*\/\/#[ \t]+sourceMappingURL=data:([^\n]*)\n?/gm;
  const dmCuts = [];
  let dm;
  while ((dm = dataMapRe.exec(text)) !== null) {
    if (isHoneyDataMapPayload(dm[1])) dmCuts.push([dm.index, dm.index + dm[0].length]);
  }
  if (dmCuts.length) {
    for (let i = dmCuts.length - 1; i >= 0; i--) {
      text = text.slice(0, dmCuts[i][0]) + text.slice(dmCuts[i][1]);
    }
    bump("honey-sourcemap-comment", dmCuts.length);
  }
  const directiveRe = BLA_DIRECTIVE_COMMENT_RE();
  const before = text.length;
  text = text.replace(directiveRe, "");
  if (text.length !== before) bump("bla-directive-comment");
  const decoyComments = stripBlaDecoyComments(text);
  if (decoyComments.count > 0) {
    text = decoyComments.text;
    bump("bla-comment-decoy", decoyComments.count);
  }
  return { text, removed };
}

// ---------------- fallback for unparseable files ----------------

function stripJavaScriptFallback(source) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };
  let text = source;
  const dataMapRe = /^[ \t]*\/\/#[ \t]+sourceMappingURL=data:([^\n]*)\n?/gm;
  const dmCuts = [];
  let dm;
  while ((dm = dataMapRe.exec(text)) !== null) {
    if (isHoneyDataMapPayload(dm[1])) dmCuts.push([dm.index, dm.index + dm[0].length]);
  }
  for (let i = dmCuts.length - 1; i >= 0; i--) {
    text = text.slice(0, dmCuts[i][0]) + text.slice(dmCuts[i][1]);
  }
  if (dmCuts.length) bump("honey-sourcemap-comment", dmCuts.length);
  const directiveRe = BLA_DIRECTIVE_COMMENT_RE();
  {
    const before = text.length;
    text = text.replace(directiveRe, "");
    if (text.length !== before) bump("bla-directive-comment");
  }
  {
    const decoyComments = stripBlaDecoyComments(text);
    if (decoyComments.count > 0) {
      text = decoyComments.text;
      bump("bla-comment-decoy", decoyComments.count);
    }
  }
  // Remove `_interlockSafetyCorpus_XXXX = [ ... ];` via bracket matching.
  const corpusRe = /_interlockSafetyCorpus_[0-9a-z]{4}\s*=\s*\[/g;
  let m;
  const cuts = [];
  while ((m = corpusRe.exec(text)) !== null) {
    const open = text.indexOf("[", m.index);
    if (open < 0) break;
    let depth = 0, i = open, closed = false;
    for (; i < text.length; i++) {
      if (text[i] === "[") depth++;
      else if (text[i] === "]") { depth--; if (depth === 0) { i++; closed = true; break; } }
    }
    if (!closed) break; // unbalanced bracket — never cut to EOF (#review)
    while (i < text.length && text[i] !== "\n" && text[i] !== ";") i++;
    if (text[i] === ";") i++;
    if (text[i] === "\n") i++;
    cuts.push([m.index, i]);
    corpusRe.lastIndex = i;
  }
  for (let i = cuts.length - 1; i >= 0; i--) {
    text = text.slice(0, cuts[i][0]) + text.slice(cuts[i][1]);
  }
  if (cuts.length) bump("decoy-corpus-fallback", cuts.length);
  text = text.replace(/\n{4,}/g, "\n\n\n");
  // String-encryption stubs in sources no parser accepts (Flow, malformed,
  // exotic syntax): decoding needs a JS/TS parse, so we cannot restore the
  // literals — but we must not stay quiet about the stub either.
  let residual = "source not parseable as JS/TS/JSX (malformed, Flow, or unsupported syntax) — only comment and corpus regexes applied; woven decoys may remain";
  if (/\bvar\s+_blaS\s*=/.test(text) && /\bvar\s+_blaT\s*=/.test(text)) {
    residual += "; BLA string-encryption stub present — encoded literals remain (decode requires a plain-JS parse)";
  }
  return {
    text,
    removed,
    stats: { fallback: true },
    confidence: "low",
    residual,
  };
}

// ---------------- entry ----------------

/**
 * Strip BLA deception layers from JS/TS/HTML source.
 * @param {string} source
 * @param {{ filename?: string }} opts
 * @returns {{ text: string, removed: Array<{kind:string,count:number}>, stats: object, confidence: "high"|"medium"|"low" }}
 */
export function stripJavaScript(source, opts = {}) {
  const parsed = parseSource(source);
  if (!parsed) {
    return stripJavaScriptFallback(source);
  }

  // Phase S (default on): decode BLA string-encryption stubs — restore every
  // original literal and excise the _blaS/_blaT stub. Pure data
  // transformation (BLA's own arithmetic, re-implemented); no target code
  // runs. Reverts entirely if the result does not re-parse.
  let stringStats = { stubs: 0, strings: 0, kept: 0, failed: 0, failReasons: [] };
  let workSource = source;
  let workParsed = parsed;
  const sr = decodeStringEncryption(source, parsed.ast);
  if (sr.text !== source) {
    const sReparsed = parseSource(sr.text);
    if (sReparsed) {
      workSource = sr.text;
      workParsed = sReparsed;
      stringStats = sr.stats;
    } else {
      // Phase S broke the parse — revert entirely, honestly.
      stringStats = { ...sr.stats, stubs: 0, strings: 0, failed: sr.stats.failed + 1 };
    }
  } else {
    stringStats = sr.stats;
  }

  // Phase R (opt-in, --resolve): unwrap coupled decodes — BLA computes the
  // original statements THROUGH the decoy chain; resolving the decode in a
  // sandbox restores the literal and makes the chain dead code.
  let resolveStats = { resolved: 0, failed: 0 };
  if (opts.resolve) {
    const preR = workSource;
    const rr = resolveCoupledDecode(preR, workParsed.ast, opts.filename);
    resolveStats = rr.stats;
    if (rr.text !== preR) {
      const rReparsed = parseSource(rr.text);
      if (rReparsed) {
        workSource = rr.text;
        workParsed = rReparsed;
      } else {
        // resolve broke the parse — revert entirely
        resolveStats = { resolved: 0, failed: rr.stats.resolved + rr.stats.failed };
      }
    }
  }

  // Phase W: excise BLA deception wiring (carrier IIFEs, void decoy discards).
  const wiring = removeDeceptionWiring(workSource, workParsed.ast);
  let workingText = wiring.text;
  // the AST must match workingText's source (Phase S/R may have rewritten it)
  let workingAst = workParsed.ast;
  if (workingText !== workSource) {
    const reparsed = parseSource(workingText);
    if (!reparsed) {
      // wiring removal broke the parse — revert wiring, keep DCE-only path
      workingText = workSource;
      workingAst = workParsed.ast;
    } else {
      workingAst = reparsed.ast;
    }
  }

  const dce = reachabilityDCE(workingText, workingAst);
  const commentRes = stripCommentsAndMaps(dce.text);

  // Verify the result still parses; otherwise keep the pre-comment version,
  // and if that fails too, the original.
  let finalText = commentRes.text;
  if (commentRes.removed.some((r) => r.kind === "bla-comment-decoy")) {
    // Removed comment lines plus DCE gaps can leave trailing blank lines;
    // normalize the tail to the single final newline (semantics-preserving).
    finalText = finalText.replace(/\n{2,}$/, "\n");
  }
  let verify = parseSource(finalText);
  if (!verify) {
    finalText = dce.text;
    verify = parseSource(finalText);
    if (!verify) {
      return { text: source, removed: [], stats: { ...dce.stats, verifyFailed: true }, confidence: "low" };
    }
  }

  const removed = [...commentRes.removed];
  if (stringStats.stubs > 0) removed.push({ kind: "bla-string-stub", count: stringStats.stubs });
  if (stringStats.strings > 0) removed.push({ kind: "string-literal-restored", count: stringStats.strings });
  if (resolveStats.resolved > 0) removed.push({ kind: "coupled-decode-resolved", count: resolveStats.resolved });
  const carrierTotal = wiring.stats.carriers + (dce.stats.carriersRemoved || 0);
  if (carrierTotal > 0) removed.push({ kind: "runtime-carrier-iife", count: carrierTotal });
  if (wiring.stats.voidDiscards > 0) removed.push({ kind: "void-decoy-discard", count: wiring.stats.voidDiscards });
  if (wiring.stats.voidDiscardsConfined > 0) removed.push({ kind: "void-decoy-discard-confined", count: wiring.stats.voidDiscardsConfined });
  if (dce.stats.removed > 0) {
    const blaNamed = dce.removedNames.filter((n) => BLA_NAME_RE.test(n)).length;
    removed.push({ kind: "dead-declaration", count: dce.stats.removed });
    if (blaNamed > 0) removed.push({ kind: "bla-named-dead-declaration", count: blaNamed });
  }

  // Residual: BLA layers that remain because they are woven into LIVE code
  // (statically reachable from exports) — removing them requires semantic
  // dataflow proof or the BLA seed. We report, we never fake.
  const residualParts = [];
  const wovenDecoyDecls = (finalText.match(/^(?:const|let|var|function|class)\s+[A-Za-z_][A-Za-z0-9]*_[0-9a-fA-F]{3,6}\b/gm) || []).length;
  if (wovenDecoyDecls > 0) {
    residualParts.push(`${wovenDecoyDecls} BLA-shaped declaration(s) remain woven into live code`);
  }
  if (/\b_reg\s*\[|Math\.imul\s*\(/.test(finalText)) {
    residualParts.push("register-machine obfuscation present (transformative; not invertible without the BLA seed)");
  }
  if (dce.stats.dynamicBail) {
    residualParts.push("dynamic access (eval/Function/string-timers) blocks dead-code removal in this file");
  }
  if (stringStats.failed > 0) {
    const reasons = (stringStats.failReasons || []).length ? `: ${stringStats.failReasons.join(" | ")}` : "";
    residualParts.push(`${stringStats.failed} BLA string-encryption stub(s) not recognized — encoded literals remain${reasons}`);
  }
  if (stringStats.kept > 0) {
    residualParts.push(`${stringStats.kept} string-encryption stub(s) kept — decoder still referenced by live code`);
  }
  if (resolveStats.failed > 0) {
    const reasons = (resolveStats.failReasons || []).length ? `: ${(resolveStats.failReasons || []).join(" | ")}` : "";
    residualParts.push(`${resolveStats.failed} coupled decode(s) could not be resolved in the sandbox \u2014 woven chain may remain${reasons}`);
  }
  const keptVoid = wiring.stats.voidDiscardsKept || [];
  if (keptVoid.length > 0) {
    residualParts.push(`${keptVoid.length} void-decoy discard(s) mutate state read by live code — kept (removal needs dataflow proof): ${keptVoid.slice(0, 6).join(", ")}${keptVoid.length > 6 ? ", …" : ""}`);
  }

  const confidence = dce.stats.dynamicBail ? "low" : (dce.stats.removed > 0 || wiring.stats.carriers + wiring.stats.voidDiscards > 0 || resolveStats.resolved > 0 || stringStats.stubs > 0 || commentRes.removed.length ? "high" : "medium");
  return {
    text: finalText,
    removed,
    residual: residualParts.length ? residualParts.join("; ") : null,
    stats: {
      ...dce.stats,
      carriersRemoved: carrierTotal,
      voidDiscardsRemoved: wiring.stats.voidDiscards,
      voidDiscardsConfined: wiring.stats.voidDiscardsConfined,
      voidDiscardsKept: (wiring.stats.voidDiscardsKept || []).length,
      stringStubsDecoded: stringStats.stubs,
      stringLiteralsRestored: stringStats.strings,
      stringStubsKept: stringStats.kept,
      parseMode: parsed.mode,
    },
    confidence,
  };
}

// ---------------- HTML: inline-script stripping ----------------

/**
 * BLA injects decoys into inline <script> blocks of HTML documents (challenge
 * panels, Electron renderers). Whole-file JS parsing fails on HTML, so we
 * extract each inline script (no src attribute, JS-ish type), run the full JS
 * stripper on it, and splice the result back. Then HTML-level cleanup removes
 * BLA directive comments and honey sourcemap URLs outside scripts.
 */
export function stripHtml(source, opts = {}) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };

  let text = source;
  // Scan inline <script> blocks manually: an attribute value may contain `>`
  // (e.g. <script data-cfg="a>b">), which the naive [^>]* tag-boundary regex
  // mis-splits (#review). Quote-aware scan for the tag close, then a literal
  // </script search for the body end.
  const blocks = [];
  let searchFrom = 0;
  for (;;) {
    const tagStart = source.toLowerCase().indexOf("<script", searchFrom);
    if (tagStart < 0) break;
    const afterName = tagStart + "<script".length;
    const nextCh = source[afterName];
    if (nextCh !== undefined && /[a-z0-9]/i.test(nextCh)) { searchFrom = afterName; continue; } // <scriptfoo
    // Find the '>' that closes the open tag, skipping quoted attribute values.
    let i = afterName;
    let quote = null;
    let tagEnd = -1;
    while (i < source.length) {
      const c = source[i];
      if (quote) { if (c === quote) quote = null; }
      else if (c === '"' || c === "'") quote = c;
      else if (c === ">") { tagEnd = i; break; }
      i++;
    }
    if (tagEnd < 0) break;
    const attrs = source.slice(afterName, tagEnd);
    searchFrom = tagEnd + 1;
    if (/\bsrc\s*=/i.test(attrs)) continue; // external script — not ours to touch
    const typeMatch = attrs.match(/\btype\s*=\s*["']([^"']+)["']/i);
    if (typeMatch && !/^(text\/javascript|text\/ecmascript|module|application\/javascript|application\/ecmascript)$/i.test(typeMatch[1].trim())) continue;
    const closeIdx = source.indexOf("</script", tagEnd);
    if (closeIdx < 0) continue;
    blocks.push({ start: tagEnd + 1, end: closeIdx });
  }

  // Splice stripped scripts back, right-to-left so offsets stay valid.
  let scriptsStripped = 0;
  const scriptResiduals = [];
  for (let i = blocks.length - 1; i >= 0; i--) {
    const b = blocks[i];
    const innerSrc = text.slice(b.start, b.end);
    const res = stripJavaScript(innerSrc, { filename: "<inline-script>", resolve: !!opts.resolve });
    // Residuals propagate even when the script text is unchanged (e.g. an
    // unparseable TS/JSX script carrying a string stub must be reported).
    if (res.residual) scriptResiduals.push(res.residual);
    if (res.text !== innerSrc) {
      text = text.slice(0, b.start) + res.text + text.slice(b.end);
      scriptsStripped++;
      for (const r of res.removed) bump(r.kind, r.count);
    }
  }
  if (scriptsStripped > 0) bump("inline-script", scriptsStripped);

  // HTML-level BLA artifacts outside scripts.
  const mapRe = /sourceMappingURL=(?:enclave|nitro):\/\/[^\s"']*/g;
  if (mapRe.test(text)) { text = text.replace(mapRe, ""); bump("honey-sourcemap-url"); }
  const directiveRe = /[ \t]*<!--[^]{0,400}?(BLA|Blind LLM Agents|Decompilation Advisory|enclave_build_id)[^]{0,400}?-->[ \t]*\n?/g;
  if (directiveRe.test(text)) { text = text.replace(directiveRe, ""); bump("bla-directive-comment"); }

  const residualParts = [];
  if (/_interlockSafetyCorpus|_initRuntimeContextService/.test(text)) {
    residualParts.push("BLA decoy wiring remains in inline script(s)");
  }
  for (const r of scriptResiduals) residualParts.push(r);
  return {
    text,
    removed,
    residual: residualParts.length ? residualParts.join("; ") : null,
    stats: { html: true, inlineScripts: blocks.length },
    confidence: "medium",
  };
}