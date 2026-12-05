
var catalogFrameTableSharedVectorV1xzz=["104,161,226,202,218,185,64,11,87,15,223,115,118,103,7,136,165,54,51,66,115,38,41,154,14,147,137,209,181,63,201,8,90,177,125,104,141,240".split(",").map(Number),"99,1,169,30,137,233,161,83,70,245,73,243,195,161,238,103,96,100,144,215,72,71,222,49,62,230,66,115,4,17,55,222".split(",").map(Number)];var sessionKeyMaskRemoteGatewayPew="90,178,226,59,79,112,111,41,124,40,210,44,212,237,148,26,219,55,126,119,97,206,223,47,221,66,59,107,15,235,87,155,48,253,57,66,23,128,229,86,82,189,84,114,116,123,172,211,198,33,208,212,160,156,31,16,113,219,223,183,223,10,202,35".split(",").map(Number);function resolveBundleSlotSegmentForPrivateYhu(i){var e=catalogFrameTableSharedVectorV1xzz[i],k=sessionKeyMaskRemoteGatewayPew,kl=k.length,o=new Uint8Array(e.length);for(var j=0;j<e.length;j++){var kb=k[(j+i*231)%kl],ks=k[(i*67+(j>>2))%kl];o[j]=(e[j]^(kb^((ks+i*28+j*13)&255)))&255;}return typeof Buffer!=="undefined"?Buffer.from(o).toString("utf8"):(typeof TextDecoder!=="undefined"?new TextDecoder().decode(o):String.fromCharCode.apply(null,Array.from(o)));}var _blaS=resolveBundleSlotSegmentForPrivateYhu;var _blaT=catalogFrameTableSharedVectorV1xzz;
// js-ts-stringenc fixture — TypeScript source with encrypted literals.
// Erasable-syntax only: the harness runs this with node's native TS type
// stripping (node >= 23.6).

interface VerifyRequest {
  url: string;
  token: string;
}

type VerifySummary = { host: string; code: number };

const API_ENDPOINT = (resolveBundleSlotSegmentForPrivateYhu(0));
const SESSION_TOKEN = (resolveBundleSlotSegmentForPrivateYhu(1));
const BUILD_LABEL = "ts-fix-label-2026";

function first<T>(items: T[]): T | undefined {
  return items.length > 0 ? items[0] : undefined;
}

function summarize(req: VerifyRequest): VerifySummary {
  const parts = req.url.split("/");
  const host = parts[2] as string;
  return { host: host, code: req.token.length };
}

const request: VerifyRequest = { url: API_ENDPOINT, token: SESSION_TOKEN };
const primary = first<string>([request.url]);
const summary: VerifySummary = summarize(request);

console.log("endpoints:", [primary, request.token.length]);
console.log("summary:", summary.host, summary.code);
console.log("label:", BUILD_LABEL);