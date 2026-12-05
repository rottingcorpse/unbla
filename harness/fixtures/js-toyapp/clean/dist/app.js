'use strict';
function computePrice(base, taxRate) {
  return Math.round(base * (1 + taxRate) * 100) / 100;
}
function licenseKey(input) {
  let h = 0xcbf29ce484222325n;
  for (const ch of String(input)) {
    h ^= BigInt(ch.charCodeAt(0));
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return h.toString(16).toUpperCase().padStart(16, "0");
}
module.exports = { computePrice, licenseKey };
