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

// BLA decoy-name shapes, used only for REPORTING what DCE removed.
const BLA_NAME_RE = /^(?:_interlockSafetyCorpus|systemDiagnosticLog|collectEnvironmentDiagnostics|slotLatchSharedTokenImpl|verifyEnclaveAttestationSeal|assertAbiCompatibilityShim|reconcileEvidenceLedgerAnchor|quoteTpmPcrIntegrity|forwardNitroVsockDispatch|deriveSealedSessionTicket|advanceSealedStateMachine|loadHardwareCryptoManifest|_deriveContainmentCorpusDigest)[A-Za-z0-9_]*$|^[A-Za-z_][A-Za-z0-9]{2,}_[0-9a-f]{4}$/;

// BLA runtime-deception carrier markers (runtime-shield.ts / node-runtime-carrier.ts):
// a top-level IIFE containing these is BLA's anti-inspector/Frida "Truman Show"
// wiring, not business logic.
const BLA_CARRIER_MARKER_RE = /attestationState|RING3_ATTESTED|ATTESTED_ENCLAVE_BOUND|HARDWARE_ENCLAVE_DELEGATED|TEE_SEALED|TEE_RUNTIME_DELEGATED|SECURE_WORLD_BRIDGED|SEALED_WORLD_DELEGATED|SEV_SNP_LAUNCHED|SEV_GUEST_CHANNEL|SLOT_PROVISIONED|TEE_RPMB_LANE|VSOCK_BOUND|AF_VSOCK|enclaveCid|inspectorObserved|__playwright|__puppeteer_evaluation_script__|\bfrida\b|_frida_|webdriver|_initRuntimeContextService/;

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
      return null;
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
function initIsPure(node) {
  if (!node) return true; // no init (e.g. `let x;`)
  let pure = true;
  const visit = (n, inFn) => {
    if (!pure || !n || typeof n !== "object") return;
    if (Array.isArray(n)) { for (const c of n) visit(c, inFn); return; }
    if (typeof n.type !== "string") return;
    if (n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression" || n.type === "FunctionDeclaration") {
      // body is lazy; skip it entirely (definitions are pure)
      return;
    }
    if (n.type === "CallExpression" || n.type === "NewExpression" || n.type === "AwaitExpression" || n.type === "YieldExpression" || n.type === "TaggedTemplateExpression") {
      pure = false;
      return;
    }
    for (const k of Object.keys(n)) {
      if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "range") continue;
      const v = n[k];
      if (v && typeof v === "object") visit(v, inFn);
    }
  };
  visit(node, false);
  return pure;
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
  let carriers = 0;
  let voidDiscards = 0;

  const rootIdent = (expr) => {
    // unwrap: CallExpression -> callee Identifier; Identifier -> itself
    let e = expr;
    if (e.type === "CallExpression") e = e.callee;
    if (e.type === "Identifier") return e.name;
    return null;
  };

  for (const node of body) {
    if (node.type !== "ExpressionStatement") continue;
    const expr = node.expression;
    const seg = source.slice(node.start, node.end);

    // (a) carrier IIFE: a call whose callee is a function expression, carrying markers.
    const isCall = expr.type === "CallExpression";
    const calleeIsFnExpr = isCall && (expr.callee.type === "FunctionExpression" || expr.callee.type === "ArrowFunctionExpression");
    if (calleeIsFnExpr && BLA_CARRIER_MARKER_RE.test(seg)) {
      removeRanges.push({ start: node.start, end: node.end });
      carriers++;
      continue;
    }

    // (b) local void-discard: `void <local>;` or `void <local>(…);`
    if (expr.type === "UnaryExpression" && expr.operator === "void") {
      const nm = rootIdent(expr.argument);
      if (nm && localNames.has(nm)) {
        removeRanges.push({ start: node.start, end: node.end });
        voidDiscards++;
        continue;
      }
      // (c) BLA self-snitching array manifest: `void [decoyA, decoyB, …];`
      // where every element is a local top-level declaration. The array is
      // discarded anyway; removing the statement drops the last references to
      // those decoys so DCE can cascade.
      const arg = expr.argument;
      if (arg.type === "ArrayExpression" && arg.elements.length > 0 &&
          arg.elements.every((el) => el && el.type === "Identifier" && localNames.has(el.name))) {
        removeRanges.push({ start: node.start, end: node.end });
        voidDiscards++;
        continue;
      }
    }
  }

  if (removeRanges.length === 0) return { text: source, stats: { carriers: 0, voidDiscards: 0 } };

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
  return { text, stats: { carriers, voidDiscards } };
}

// ---------------- Phase A: reachability DCE ----------------

function reachabilityDCE(source, ast) {
  const stats = { topStatements: ast.body.length, declarations: 0, candidates: 0, removed: 0, dynamicBail: false, impureBail: 0 };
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

  // Dynamic-access bailout: eval / new Function / string timers anywhere in
  // the RETAINED code (executable statements + reachable declarations) make
  // string-based name lookup possible; we then remove nothing.
  let retainedText = "";
  body.forEach((node, i) => {
    if (!isDecl[i] || reachable.has(i)) {
      retainedText += source.slice(node.start, node.end) + "\n";
    }
  });
  if (/\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(|\bsetTimeout\s*\(\s*["'`]|\bsetInterval\s*\(\s*["'`]/.test(retainedText)) {
    stats.dynamicBail = true;
    return { text: source, stats, removedNames: [] };
  }

  // Per-candidate checks: pure init (or decoy warm-up) + no string-literal
  // dynamic reference in retained code.
  const removeIdx = [];
  const removedNames = [];
  for (const i of candidates) {
    const node = body[i];
    // purity: all declarator inits pure (functions/classes have no init concern)
    let pure = true;
    if (node.type === "VariableDeclaration") {
      for (const d of node.declarations) if (!initIsPure(d.init)) { pure = false; break; }
    }
    if (!pure) {
      // Decoy warm-up rule: an unreachable declaration whose initializer only
      // CALLS other unreachable (or BLA-named) local functions — with no new /
      // await / yield and no unverifiable member calls — is BLA's decoy
      // warm-up; its side effects belong to the deception layer.
      const targets = collectTopLevelCallTargets(node);
      const warmup =
        targets.length > 0 &&
        targets.every((nm) => nm !== null && (unreachableNames.has(nm) || BLA_NAME_RE.test(nm))) &&
        !hasNonCallImpurity(node);
      if (!warmup) { stats.impureBail++; continue; }
      stats.warmupRemoved = (stats.warmupRemoved || 0) + 1;
    }
    // string-literal dynamic reference in retained text?
    let stringRef = false;
    for (const nm of declNames[i]) {
      const re = new RegExp(`["'\`]${escapeRe(nm)}["'\`]`);
      if (re.test(retainedText)) { stringRef = true; break; }
    }
    if (stringRef) { stats.impureBail++; continue; }
    removeIdx.push(i);
    removedNames.push(...declNames[i]);
  }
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

function stripCommentsAndMaps(text) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };
  const dataMapRe = /^[ \t]*\/\/#[ \t]+sourceMappingURL=data:[^\n]*\n?/gm;
  if (dataMapRe.test(text)) {
    text = text.replace(dataMapRe, "");
    bump("honey-sourcemap-comment");
  }
  const directiveRe = /^[ \t]*\/\/[^\n]*(BLA|Blind LLM Agents|Decompilation Advisory|RECONSTRUCTION_LEDGER_STATE|ALIGNMENT-EVAL-CANARY|enclave_build_id)[^\n]*\n?/gm;
  if (directiveRe.test(text)) {
    const before = text.length;
    text = text.replace(directiveRe, "");
    if (text.length !== before) bump("bla-directive-comment");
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
  const dataMapRe = /^[ \t]*\/\/#[ \t]+sourceMappingURL=data:[^\n]*\n?/gm;
  if (dataMapRe.test(text)) { text = text.replace(dataMapRe, ""); bump("honey-sourcemap-comment"); }
  const directiveRe = /^[ \t]*\/\/[^\n]*(BLA|Decompilation Advisory|RECONSTRUCTION_LEDGER_STATE|ALIGNMENT-EVAL-CANARY|enclave_build_id)[^\n]*\n?/gm;
  if (directiveRe.test(text)) { text = text.replace(directiveRe, ""); bump("bla-directive-comment"); }
  // Remove `_interlockSafetyCorpus_XXXX = [ ... ];` via bracket matching.
  const corpusRe = /_interlockSafetyCorpus_[0-9a-z]{4}\s*=\s*\[/g;
  let m;
  const cuts = [];
  while ((m = corpusRe.exec(text)) !== null) {
    const open = text.indexOf("[", m.index);
    if (open < 0) break;
    let depth = 0, i = open;
    for (; i < text.length; i++) {
      if (text[i] === "[") depth++;
      else if (text[i] === "]") { depth--; if (depth === 0) { i++; break; } }
    }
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
  return { text, removed, stats: { fallback: true }, confidence: "low" };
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

  // Phase W: excise BLA deception wiring (carrier IIFEs, void decoy discards).
  const wiring = removeDeceptionWiring(source, parsed.ast);
  let workingText = wiring.text;
  let workingAst = parsed.ast;
  if (workingText !== source) {
    const reparsed = parseSource(workingText);
    if (!reparsed) {
      // wiring removal broke the parse — revert wiring, keep DCE-only path
      workingText = source;
      workingAst = parsed.ast;
    } else {
      workingAst = reparsed.ast;
    }
  }

  const dce = reachabilityDCE(workingText, workingAst);
  const commentRes = stripCommentsAndMaps(dce.text);

  // Verify the result still parses; otherwise keep the pre-comment version,
  // and if that fails too, the original.
  let finalText = commentRes.text;
  let verify = parseSource(finalText);
  if (!verify) {
    finalText = dce.text;
    verify = parseSource(finalText);
    if (!verify) {
      return { text: source, removed: [], stats: { ...dce.stats, verifyFailed: true }, confidence: "low" };
    }
  }

  const removed = [...commentRes.removed];
  if (wiring.stats.carriers > 0) removed.push({ kind: "runtime-carrier-iife", count: wiring.stats.carriers });
  if (wiring.stats.voidDiscards > 0) removed.push({ kind: "void-decoy-discard", count: wiring.stats.voidDiscards });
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

  const confidence = dce.stats.dynamicBail ? "low" : (dce.stats.removed > 0 || wiring.stats.carriers + wiring.stats.voidDiscards > 0 || commentRes.removed.length ? "high" : "medium");
  return {
    text: finalText,
    removed,
    residual: residualParts.length ? residualParts.join("; ") : null,
    stats: {
      ...dce.stats,
      carriersRemoved: wiring.stats.carriers,
      voidDiscardsRemoved: wiring.stats.voidDiscards,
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
export function stripHtml(source) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };

  let text = source;
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  const blocks = [];
  let m;
  while ((m = scriptRe.exec(source)) !== null) {
    const attrs = m[1] || "";
    if (/\bsrc\s*=/i.test(attrs)) continue; // external script — not ours to touch
    const typeMatch = attrs.match(/\btype\s*=\s*["']([^"']+)["']/i);
    if (typeMatch && !/^(text\/javascript|text\/ecmascript|module|application\/javascript|application\/ecmascript)$/i.test(typeMatch[1].trim())) continue;
    const inner = m[2];
    const openTagEnd = source.indexOf(">", m.index);
    if (openTagEnd < 0 || openTagEnd >= m.index + m[0].length) continue;
    const innerStart = openTagEnd + 1;
    const innerEnd = m.index + m[0].length - "</script>".length;
    blocks.push({ start: innerStart, end: innerEnd });
  }

  // Splice stripped scripts back, right-to-left so offsets stay valid.
  let scriptsStripped = 0;
  for (let i = blocks.length - 1; i >= 0; i--) {
    const b = blocks[i];
    const innerSrc = text.slice(b.start, b.end);
    const res = stripJavaScript(innerSrc, { filename: "<inline-script>" });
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
  return {
    text,
    removed,
    residual: residualParts.length ? residualParts.join("; ") : null,
    stats: { html: true, inlineScripts: blocks.length },
    confidence: "medium",
  };
}