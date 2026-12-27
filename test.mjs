import test from "node:test";
import assert from "node:assert/strict";
import { summarizeVuln, verifyPackage } from "./verify.mjs";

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
