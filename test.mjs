import test from "node:test";
import assert from "node:assert/strict";
import { summarizeVuln, verifyPackage } from "./verify.mjs";
import { handleRequest } from "./worker.js";

test("summarizeVuln extracts id, aliases, fixed_versions", () => {
  const s = summarizeVuln({
    id: "GHSA-1234",
    aliases: ["CVE-2024-0001"],
    summary: "Prototype pollution",
    database_specific: { severity: "HIGH" },
    affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
  });
  assert.equal(s.id, "GHSA-1234");
  assert.deepEqual(s.aliases, ["CVE-2024-0001"]);
  assert.equal(s.severity, "HIGH");
  assert.deepEqual(s.fixed_versions, ["4.17.21"]);
});

test("verifyPackage rejects missing ecosystem or pkg", async () => {
  await assert.rejects(() => verifyPackage({ ecosystem: "npm" }), /Missing required fields/);
});

test("verifyPackage handles OSV response cleanly", async () => {
  const mockFetch = async () => ({
    ok: true,
    json: async () => ({
      vulns: [{ id: "GHSA-test", summary: "Test vuln", affected: [] }],
    }),
  });
  const res = await verifyPackage({
    ecosystem: "npm",
    pkg: "lodash",
    version: "4.17.20",
    fetchImpl: mockFetch,
  });
  assert.equal(res.ok, true);
  assert.equal(res.vulnerable, true);
  assert.equal(res.vuln_count, 1);
  assert.equal(res.vulns[0].id, "GHSA-test");
});

test("worker GET /health and OPTIONS return expected responses with CORS", async () => {
  const healthRes = await handleRequest(new Request("https://example.com/health"));
  assert.equal(healthRes.status, 200);
  assert.equal(healthRes.headers.get("Access-Control-Allow-Origin"), "*");
  const healthBody = await healthRes.json();
  assert.equal(healthBody.status, "ok");

  const optRes = await handleRequest(new Request("https://example.com/verify", { method: "OPTIONS" }));
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get("Access-Control-Allow-Origin"), "*");
});

test("worker POST /verify rejects null JSON body, whitespace fields, and handles upstream failure", async () => {
  const nullRes = await handleRequest(
    new Request("https://example.com/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "null",
    }),
  );
  assert.equal(nullRes.status, 400);
  assert.deepEqual(await nullRes.json(), { ok: false, error: "JSON body must be an object" });

  const blankRes = await handleRequest(
    new Request("https://example.com/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ecosystem: "  ", package: "lodash" }),
    }),
  );
  assert.equal(blankRes.status, 400);

  const badVersionRes = await handleRequest(
    new Request("https://example.com/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ecosystem: "npm", package: "lodash", version: 123 }),
    }),
  );
  assert.equal(badVersionRes.status, 400);

  const netErrRes = await handleRequest(
    new Request("https://example.com/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ecosystem: "npm", package: "lodash", version: "4.17.20" }),
    }),
    async () => {
      throw new Error("network down");
    },
  );
  assert.equal(netErrRes.status, 502);
  assert.equal(netErrRes.headers.get("Access-Control-Allow-Origin"), "*");
  assert.deepEqual(await netErrRes.json(), { ok: false, error: "OSV upstream request failed" });
});

test("worker POST /verify trims fields and summarizes vulnerabilities", async () => {
  let capturedBody;
  const res = await handleRequest(
    new Request("https://example.com/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ecosystem: " npm ", package: " lodash ", version: " 4.17.20 " }),
    }),
    async (_url, init) => {
      capturedBody = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          vulns: [{ id: "GHSA-jf85-cpcp-j695", summary: "Prototype Pollution" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    },
  );
  assert.equal(res.status, 200);
  assert.deepEqual(capturedBody, { package: { name: "lodash", ecosystem: "npm" }, version: "4.17.20" });
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.vulnerable, true);
  assert.equal(data.vuln_count, 1);
  assert.equal(data.query.package, "lodash");
});

test("worker /batch enforces method, validates array bounds and element shapes", async () => {
  const getRes = await handleRequest(new Request("https://example.com/batch", { method: "GET" }));
  assert.equal(getRes.status, 405);

  const nullRes = await handleRequest(
    new Request("https://example.com/batch", {
      method: "POST",
      body: "null",
    }),
  );
  assert.equal(nullRes.status, 400);

  const tooManyQueries = Array.from({ length: 16 }, (_, i) => ({
    ecosystem: "npm",
    package: `pkg-${i}`,
  }));
  const overLimitRes = await handleRequest(
    new Request("https://example.com/batch", {
      method: "POST",
      body: JSON.stringify({ queries: tooManyQueries }),
    }),
  );
  assert.equal(overLimitRes.status, 400);

  const invalidItemRes = await handleRequest(
    new Request("https://example.com/batch", {
      method: "POST",
      body: JSON.stringify({ queries: [{ ecosystem: "npm", package: "lodash" }, null] }),
    }),
  );
  assert.equal(invalidItemRes.status, 400);
  const invalidItemBody = await invalidItemRes.json();
  assert.match(invalidItemBody.error, /index 1/);

  const missingPkgRes = await handleRequest(
    new Request("https://example.com/batch", {
      method: "POST",
      body: JSON.stringify({ queries: [{ ecosystem: "npm" }] }),
    }),
  );
  assert.equal(missingPkgRes.status, 400);
  assert.match((await missingPkgRes.json()).error, /index 0/);
});

test("worker POST /batch aggregates valid batch results", async () => {
  const res = await handleRequest(
    new Request("https://example.com/batch", {
      method: "POST",
      body: JSON.stringify({
        queries: [
          { ecosystem: "npm", package: "lodash", version: "4.17.20" },
          { ecosystem: "PyPI", package: "requests", version: "2.32.3" },
        ],
      }),
    }),
    async () =>
      new Response(
        JSON.stringify({
          results: [{ vulns: [{ id: "GHSA-1" }, { id: "GHSA-2" }] }, {}],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.total_checked, 2);
  assert.equal(data.vulnerable_packages, 1);
  assert.deepEqual(data.results[0].vuln_ids, ["GHSA-1", "GHSA-2"]);
  assert.equal(data.results[1].vuln_count, 0);
});
