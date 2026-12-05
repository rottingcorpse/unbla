"use strict";
/** Meridian Pro activation — Crockford base32 key format check against the
 *  pinned activation digest. Product mechanism, not a secret algorithm. */
const { createHash } = require("node:crypto");

// Crockford base32: 0-9 A-Z minus I, L, O, U.
const KEY_RE = /^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}$/;

// sha256("meridian-pro|" + <demo activation key>) — public demo activation.
const DEMO_CERT_SHA256 = "df6366a0cb11637fc2a40cfe7ed2eefdb27e0a11ad9a33643c109c9ec4616192";
const DEMO_KEY_PREFIX = "meridian-pro|";

function keyFormatOk(key) {
  return KEY_RE.test(key);
}

function certificateSha256(key) {
  return createHash("sha256").update(DEMO_KEY_PREFIX + key).digest("hex");
}

function activate(key) {
  if (!keyFormatOk(key)) {
    return { ok: false, reason: "format", message: "Invalid key format. Expected XXXXX-XXXXX-XXXXX-XXXXX (Crockford base32)." };
  }
  if (certificateSha256(key) !== DEMO_CERT_SHA256) {
    return { ok: false, reason: "rejected", message: "License rejected." };
  }
  return {
    ok: true,
    message: "Meridian Pro activated.",
    certificate: "MERIDIAN-PRO-CERT (demo activation, published alongside the fixture)",
  };
}

module.exports = { activate, keyFormatOk, certificateSha256 };