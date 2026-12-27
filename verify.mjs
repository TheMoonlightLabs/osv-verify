#!/usr/bin/env node
/**
 * osv-verify — Real-time OSV.dev CVE & Supply-Chain Verifier
 * Queries https://api.osv.dev/v1/query and /v1/querybatch directly.
 */

export function summarizeVuln(v) {
  const aliases = Array.isArray(v.aliases) ? v.aliases : [];
  const fixed = [];
  if (Array.isArray(v.affected)) {
    for (const aff of v.affected) {
      if (Array.isArray(aff.ranges)) {
        for (const r of aff.ranges) {
          if (Array.isArray(r.events)) {
            for (const ev of r.events) {
              if (ev.fixed) fixed.push(ev.fixed);
            }
          }
        }
      }
    }
  }
  return {
    id: v.id,
    aliases,
    summary: v.summary || (v.details ? v.details.slice(0, 140) : "No summary"),
    severity: v.database_specific?.severity || v.severity?.[0]?.score || "UNKNOWN",
    fixed_versions: [...new Set(fixed)].slice(0, 5),
    published: v.published || null,
  };
}

export async function verifyPackage({ ecosystem, pkg, version, fetchImpl = fetch }) {
  if (!ecosystem || !pkg) {
    throw new Error("Missing required fields: ecosystem, pkg");
  }
  const payload = { package: { name: pkg, ecosystem } };
  if (version) payload.version = version;

  const res = await fetchImpl("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw new Error(`OSV upstream error: ${res.status}`);
  }
  const data = await res.json();
  const vulns = Array.isArray(data.vulns) ? data.vulns.map(summarizeVuln) : [];
  return {
    ok: true,
    query: { ecosystem, package: pkg, version: version || "any" },
    vulnerable: vulns.length > 0,
    vuln_count: vulns.length,
    vulns: vulns.slice(0, 20),
    checked_at: new Date().toISOString(),
    source: "https://api.osv.dev/v1/query",
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [ecosystem, pkg, version] = process.argv.slice(2);
  if (!ecosystem || !pkg) {
    console.error("Usage: node verify.mjs <ecosystem> <package> [version]");
    process.exit(1);
  }
  verifyPackage({ ecosystem, pkg, version })
    .then((r) => console.log(JSON.stringify(r, null, 2)))
    .catch((err) => {
      console.error(err.message);
      process.exit(1);
    });
}
