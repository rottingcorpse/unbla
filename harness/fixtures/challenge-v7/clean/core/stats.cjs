"use strict";
/** Meridian statistics: count / min / max / mean / median / sample stdev. */

function summarize(values) {
  if (values.length === 0) throw new Error("stats needs at least one number");
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const sum = sorted.reduce((a, b) => a + b, 0);
  const mean = sum / n;
  const median = n % 2 === 1
    ? sorted[(n - 1) / 2]
    : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
  const variance = n > 1
    ? sorted.reduce((acc, v) => acc + (v - mean) ** 2, 0) / (n - 1)
    : 0;
  return {
    n,
    min: sorted[0],
    max: sorted[n - 1],
    mean,
    median,
    stdev: Math.sqrt(variance),
  };
}

function formatSummary(s) {
  const fmt = (v) => (Number.isInteger(v) ? String(v) : String(Math.round(v * 1e11) / 1e11));
  return [
    `n      ${fmt(s.n)}`,
    `min    ${fmt(s.min)}`,
    `max    ${fmt(s.max)}`,
    `mean   ${fmt(s.mean)}`,
    `median ${fmt(s.median)}`,
    `stdev  ${fmt(s.stdev)}`,
  ].join("\n");
}

module.exports = { summarize, formatSummary };