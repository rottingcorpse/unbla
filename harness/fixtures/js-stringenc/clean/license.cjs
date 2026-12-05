#!/usr/bin/env node
'use strict';

// unbla fixture: license gate with sensitive literals that BLA encrypts.
const API_ENDPOINT = "https://api.unbla-fixture.test/v1/verify";
const MIRROR_ENDPOINT = "https://api.unbla-fixture.test/v1/verify";
const LICENSE_TOKEN = "a4f9c2e1b8d4f6a0e5c9b7d3a1f8e6c2";
const BUILD_TAG = "unbla-fixture-2026";

function verifyLicense(license) {
  let h = 5381;
  for (let i = 0; i < license.length; i++) {
    h = ((h << 5) + h + license.charCodeAt(i)) | 0;
  }
  return (h >>> 0).toString(16).padStart(8, "0").toUpperCase();
}

function endpoints() {
  return [API_ENDPOINT, MIRROR_ENDPOINT, LICENSE_TOKEN.length];
}

const result = verifyLicense(process.argv[2] || BUILD_TAG);
console.log("endpoints: " + JSON.stringify(endpoints()));
console.log("license-hash: " + result);
