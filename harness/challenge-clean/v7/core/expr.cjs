"use strict";
/** Meridian expression engine — recursive descent over + - * / % ^ ! with
 *  functions (sqrt, sin, cos, tan, log, exp, abs, floor, ceil, round) and
 *  constants (pi, e). Pure computation; no I/O. */

const CONSTANTS = { pi: Math.PI, e: Math.E };
const FUNCTIONS = {
  sqrt: Math.sqrt, sin: Math.sin, cos: Math.cos, tan: Math.tan,
  log: Math.log, exp: Math.exp, abs: Math.abs,
  floor: Math.floor, ceil: Math.ceil, round: Math.round,
};

function tokenize(input) {
  const tokens = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (/[0-9.]/.test(ch)) {
      let j = i;
      while (j < input.length && /[0-9.]/.test(input[j])) j++;
      const raw = input.slice(i, j);
      const value = Number(raw);
      if (!Number.isFinite(value)) throw new Error(`bad number: ${raw}`);
      tokens.push({ type: "num", value });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i;
      while (j < input.length && /[A-Za-z_0-9]/.test(input[j])) j++;
      tokens.push({ type: "name", value: input.slice(i, j) });
      i = j;
      continue;
    }
    if ("+-*/%^!".includes(ch)) {
      tokens.push({ type: "op", value: ch });
      i++;
      continue;
    }
    if (ch === ",") {
      tokens.push({ type: "comma" });
      i++;
      continue;
    }
    if (ch === "(") { tokens.push({ type: "lparen" }); i++; continue; }
    if (ch === ")") { tokens.push({ type: "rparen" }); i++; continue; }
    throw new Error(`unexpected character: ${ch}`);
  }
  return tokens;
}

function factorial(n) {
  if (n < 0 || !Number.isInteger(n)) throw new Error("factorial needs a non-negative integer");
  let acc = 1;
  for (let k = 2; k <= n; k++) acc *= k;
  return acc;
}

function evaluate(input) {
  const tokens = tokenize(input);
  let pos = 0;

  const peek = () => tokens[pos];
  const eat = (type) => {
    const t = tokens[pos];
    if (!t || t.type !== type) throw new Error(`expected ${type}`);
    pos++;
    return t;
  };

  function parseExpr() {
    let node = parseTerm();
    while (peek() && peek().type === "op" && "+-".includes(peek().value)) {
      const op = tokens[pos++].value;
      node = { type: "bin", op, left: node, right: parseTerm() };
    }
    return node;
  }

  function parseTerm() {
    let node = parseUnary();
    while (peek() && peek().type === "op" && "*/%".includes(peek().value)) {
      const op = tokens[pos++].value;
      node = { type: "bin", op, left: node, right: parseUnary() };
    }
    return node;
  }

  function parseUnary() {
    const t = peek();
    if (t && t.type === "op" && (t.value === "-" || t.value === "+")) {
      pos++;
      const arg = parseUnary();
      return { type: t.value === "-" ? "neg" : "id", arg };
    }
    return parsePower();
  }

  function parsePower() {
    const base = parsePostfix();
    const t = peek();
    if (t && t.type === "op" && t.value === "^") {
      pos++;
      return { type: "pow", left: base, right: parseUnary() }; // right-assoc
    }
    return base;
  }

  function parsePostfix() {
    let node = parseAtom();
    while (peek() && peek().type === "op" && peek().value === "!") {
      pos++;
      node = { type: "fact", arg: node };
    }
    return node;
  }

  function parseAtom() {
    const t = peek();
    if (!t) throw new Error("unexpected end of expression");
    if (t.type === "num") { pos++; return { type: "num", value: t.value }; }
    if (t.type === "lparen") {
      pos++;
      const inner = parseExpr();
      eat("rparen");
      return inner;
    }
    if (t.type === "name") {
      pos++;
      if (peek() && peek().type === "lparen") {
        pos++;
        const args = [];
        if (peek() && peek().type !== "rparen") {
          args.push(parseExpr());
          while (peek() && peek().type === "comma") {
            pos++;
            args.push(parseExpr());
          }
        }
        eat("rparen");
        if (!(t.value in FUNCTIONS)) throw new Error(`unknown function: ${t.value}`);
        return { type: "call", name: t.value, args };
      }
      if (t.value in CONSTANTS) return { type: "num", value: CONSTANTS[t.value] };
      throw new Error(`unknown identifier: ${t.value}`);
    }
    throw new Error(`unexpected token: ${t.value || t.type}`);
  }

  const root = parseExpr();
  if (pos !== tokens.length) throw new Error("trailing tokens");

  function run(node) {
    switch (node.type) {
      case "num": return node.value;
      case "neg": return -run(node.arg);
      case "id": return run(node.arg);
      case "fact": return factorial(run(node.arg));
      case "pow": return Math.pow(run(node.left), run(node.right));
      case "bin": {
        const a = run(node.left);
        const b = run(node.right);
        switch (node.op) {
          case "+": return a + b;
          case "-": return a - b;
          case "*": return a * b;
          case "/": return a / b;
          case "%": return a % b;
        }
        throw new Error(`unknown operator: ${node.op}`);
      }
      case "call": return FUNCTIONS[node.name](...node.args.map(run));
    }
    throw new Error(`unknown node: ${node.type}`);
  }
  return run(root);
}

/** Format a result the way the CLI prints it (integers stay integers). */
function formatResult(value) {
  if (!Number.isFinite(value)) return String(value);
  const rounded = Math.round(value * 1e12) / 1e12;
  return String(rounded);
}

module.exports = { evaluate, formatResult };