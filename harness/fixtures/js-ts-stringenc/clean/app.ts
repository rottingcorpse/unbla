// js-ts-stringenc fixture — TypeScript source with encrypted literals.
// Erasable-syntax only: the harness runs this with node's native TS type
// stripping (node >= 23.6).

interface VerifyRequest {
  url: string;
  token: string;
}

type VerifySummary = { host: string; code: number };

const API_ENDPOINT = "https://api.unbla-tsfix.test/v1/verify";
const SESSION_TOKEN = "b7e4d1c9a2f80536e7d4c1b8a5f2e930";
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