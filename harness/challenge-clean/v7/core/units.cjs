"use strict";
/** Meridian unit conversion — factor-based dimensions plus affine temperature. */
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const CATALOG_PATH = join(__dirname, "..", "data", "catalog.json");

function loadCatalog() {
  return JSON.parse(readFileSync(CATALOG_PATH, "utf8"));
}

function resolveUnit(catalog, symbol) {
  const units = catalog.units;
  if (units[symbol]) return { symbol, ...units[symbol] };
  for (const [name, u] of Object.entries(units)) {
    if (Array.isArray(u.aliases) && u.aliases.includes(symbol)) {
      return { symbol: name, ...u };
    }
  }
  return null;
}

function toBase(catalog, symbol, value) {
  const u = resolveUnit(catalog, symbol);
  if (!u) throw new Error(`unknown unit: ${symbol}`);
  if (u.dim === "temperature") {
    switch (u.symbol) {
      case "K": return value;
      case "degC": return value + 273.15;
      case "degF": return (value - 32) * (5 / 9) + 273.15;
    }
  }
  return value * u.factor;
}

function fromBase(catalog, symbol, value) {
  const u = resolveUnit(catalog, symbol);
  if (!u) throw new Error(`unknown unit: ${symbol}`);
  if (u.dim === "temperature") {
    switch (u.symbol) {
      case "K": return value;
      case "degC": return value - 273.15;
      case "degF": return (value - 273.15) * (9 / 5) + 32;
    }
  }
  return value / u.factor;
}

function convert(catalog, value, from, to) {
  const base = toBase(catalog, from, value);
  const result = fromBase(catalog, to, base);
  const rounded = Math.round(result * 1e11) / 1e11;
  return `${String(rounded)} ${to}`;
}

function listUnits(catalog) {
  const byDim = new Map();
  for (const [symbol, u] of Object.entries(catalog.units)) {
    if (!byDim.has(u.dim)) byDim.set(u.dim, []);
    byDim.get(u.dim).push(symbol);
  }
  const lines = [];
  for (const [dim, symbols] of byDim) {
    lines.push(`${dim.padEnd(12)} ${symbols.join(", ")}`);
  }
  return lines.join("\n");
}

module.exports = { loadCatalog, convert, listUnits };