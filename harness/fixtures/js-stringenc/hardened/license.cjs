#!/usr/bin/env node
'use strict';
var catalogFrameTableRuntimeForLazyUed=["104,247,222,104,170,10,99,144,247,26,90,12,133,59,78,161,14,13,102,95,152,151,117,43,84,55,113,85,88,92,21,92,151,241,251,198,2,22,22,204".split(",").map(Number),"27,134,80,97,92,55,75,92,90,169,111,129,83,87,65,59,26,221,64,100,97,173,50,12,221,18,126,43,156,85,63,62".split(",").map(Number)];var sessionKeyMaskPrimaryLedgerV9nth="122,66,162,87,135,149,160,140,76,75,91,141,91,167,21,77,152,30,133,250,193,139,175,175,121,150,211,45,123,191,228,15,138,173,55,162,55,241,165,169,123,237,3,162,170,195,165,185,129,175,17,130,141,176,149,221,44,94,218,114,0,211,170,225".split(",").map(Number);function resolveBundleSlotPrimaryTicketImpl807jq(i){var r=catalogFrameTableRuntimeForLazyUed[i],m=sessionKeyMaskPrimaryLedgerV9nth,ml=m.length,p=new Uint8Array(r.length);for(var t=0;t<r.length;t++){var s=m[(i*11+(t>>2))%ml],c=m[(t+i*179)%ml];var g=((i*107+s+t*71)&255)^c;p[t]=(g^r[t])&255;}return typeof Buffer!=="undefined"?Buffer.from(p).toString("utf8"):(typeof TextDecoder!=="undefined"?new TextDecoder().decode(p):String.fromCharCode.apply(null,Array.from(p)));}var _blaS=resolveBundleSlotPrimaryTicketImpl807jq;var _blaT=catalogFrameTableRuntimeForLazyUed;


// unbla fixture: license gate with sensitive literals that BLA encrypts.
const API_ENDPOINT = (resolveBundleSlotPrimaryTicketImpl807jq(0));
const MIRROR_ENDPOINT = (resolveBundleSlotPrimaryTicketImpl807jq(0));
const LICENSE_TOKEN = (resolveBundleSlotPrimaryTicketImpl807jq(1));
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
