#!/usr/bin/env node
"use strict";
/** Meridian 7.0 (Community) — offline engineering calculator CLI. */
const { evaluate, formatResult } = require("../core/expr.cjs");
const { summarize, formatSummary } = require("../core/stats.cjs");
const { loadCatalog, convert, listUnits } = require("../core/units.cjs");
const { activate } = require("../core/license.cjs");

const USAGE = `Meridian 7.0 (Community)

Usage:
  meridian calc <expression>            evaluate, e.g. calc "sqrt(2)*sin(pi/4)"
  meridian convert <value> <from> <to>  unit conversion, e.g. convert 10 mi km
  meridian units                        list supported units
  meridian stats <n1> <n2> ...          count/min/max/mean/median/stdev
  meridian license activate <KEY>       activate Meridian Pro
`;

function main(argv) {
  const [command, ...rest] = argv;
  switch (command) {
    case "calc": {
      const expr = rest.join(" ");
      if (!expr) throw new Error("calc needs an expression");
      console.log(formatResult(evaluate(expr)));
      return 0;
    }
    case "convert": {
      const [value, from, to] = rest;
      if (value === undefined || from === undefined || to === undefined) {
        throw new Error("convert needs <value> <from> <to>");
      }
      const num = Number(value);
      if (!Number.isFinite(num)) throw new Error(`bad value: ${value}`);
      console.log(convert(loadCatalog(), num, from, to));
      return 0;
    }
    case "stats": {
      const nums = rest.map(Number);
      if (nums.length === 0 || nums.some((n) => !Number.isFinite(n))) {
        throw new Error("stats needs numbers");
      }
      console.log(formatSummary(summarize(nums)));
      return 0;
    }
    case "units":
      console.log(listUnits(loadCatalog()));
      return 0;
    case "version":
      console.log("Meridian 7.0 (Community)");
      return 0;
    case "license": {
      if (rest[0] !== "activate" || !rest[1]) throw new Error("usage: license activate <KEY>");
      const result = activate(rest[1]);
      console.log(result.message);
      if (result.ok) console.log(result.certificate);
      return result.ok ? 0 : 1;
    }
    default:
      process.stdout.write(USAGE);
      return command ? 1 : 0;
  }
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (err) {
  console.error(`meridian: ${err.message}`);
  process.exitCode = 1;
}