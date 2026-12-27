import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "./worker.js";

const mockBatchFetch = async () =>
  new Response(
    JSON.stringify({
      results: [{ vulns: [{ id: "GHSA-jf85-cpcp-j695" }] }, { vulns: [] }],
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );

test("GET /.well-known/x402 returns valid $0.002 USDC manifest", async () => {
  const res = await handleRequest(new Request("https://osv.example/.well-known/x402"), mockBatchFetch);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.x402Version, 1);
  assert.equal(body.priceUsd, "0.002");
  assert.equal(body.endpoint, "/v1/batch-audit");
  assert.equal(body.maxPackages, 50);
});

test("POST /v1/batch-audit without payment returns HTTP 402 + X-Payment-Required", async () => {
  const req = new Request("https://osv.example/v1/batch-audit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] }),
  });
  const res = await handleRequest(req, mockBatchFetch);
  assert.equal(res.status, 402);
  assert.ok(res.headers.get("X-Payment-Required"));
  const body = await res.json();
  assert.equal(body.x402Version, 1);
});

test("POST /v1/batch-audit with valid X-PAYMENT returns 200 + SHA-256 delivery_receipt & X-Payment-Response", async () => {
  const payment = Buffer.from(
    JSON.stringify({
      scheme: "exact",
      network: "base",
      asset: "USDC",
      amount: "2000",
      signature: "0xabcdef1234567890abcdef1234567890",
    }),
  ).toString("base64");

  const req = new Request("https://osv.example/v1/batch-audit", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-PAYMENT": payment },
    body: JSON.stringify({
      packages: [
        { ecosystem: "npm", name: "lodash", version: "4.17.20" },
        { ecosystem: "npm", name: "lodash", version: "4.17.21" },
      ],
    }),
  });
  const res = await handleRequest(req, mockBatchFetch);
  assert.equal(res.status, 200);
  assert.ok(res.headers.get("X-Payment-Response"));
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.total_checked, 2);
  assert.equal(body.vulnerable_packages, 1);
  assert.match(body.delivery_receipt.payload_sha256, /^[0-9a-f]{64}$/);
});

test("POST /v1/batch-audit with valid X-OSV-Pro-Key returns 200", async () => {
  const req = new Request("https://osv.example/v1/batch-audit", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-OSV-Pro-Key": "osv_pro_secret_1" },
    body: JSON.stringify({
      packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }],
    }),
  });
  const res = await handleRequest(req, mockBatchFetch, { OSV_PRO_KEYS: "osv_pro_secret_1" });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.delivery_receipt.mode, "pro_key");
});
