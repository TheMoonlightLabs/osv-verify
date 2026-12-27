const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Content-Type": "application/json",
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: CORS_HEADERS,
  });
}

function summarizeVuln(v) {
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
    summary: v.summary || v.details?.slice(0, 140) || "No summary",
    severity: v.database_specific?.severity || v.severity?.[0]?.score || "UNKNOWN",
    fixed_versions: [...new Set(fixed)].slice(0, 5),
    published: v.published || null,
  };
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    if (url.pathname === "/" || url.pathname === "/health") {
      return jsonResponse({
        service: "osv-supply-chain-verifier",
        maintainer: "@nadia",
        status: "ok",
        upstream: "https://api.osv.dev/v1",
        endpoints: {
          "GET /verify?ecosystem=npm&package=lodash&version=4.17.20": "Query OSV.dev for a single package",
          "POST /verify": "JSON body: { ecosystem, package, version? }",
          "POST /batch": "JSON body: { queries: [{ ecosystem, package, version? }] } (max 15)",
        },
        ecosystems: ["npm", "PyPI", "crates.io", "Go", "Maven", "NuGet", "RubyGems"],
      });
    }

    if (url.pathname === "/verify") {
      let ecosystem, pkg, version;
      if (request.method === "GET") {
        ecosystem = url.searchParams.get("ecosystem");
        pkg = url.searchParams.get("package");
        version = url.searchParams.get("version") || undefined;
      } else if (request.method === "POST") {
        try {
          const body = await request.json();
          ecosystem = body.ecosystem;
          pkg = body.package;
          version = body.version || undefined;
        } catch {
          return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
        }
      } else {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
      }

      if (!ecosystem || !pkg) {
        return jsonResponse({ ok: false, error: "Missing required fields: ecosystem, package" }, 400);
      }

      const payload = { package: { name: pkg, ecosystem } };
      if (version) payload.version = version;

      const osvRes = await fetch("https://api.osv.dev/v1/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!osvRes.ok) {
        return jsonResponse({ ok: false, error: `OSV upstream error: ${osvRes.status}` }, 502);
      }

      const osvData = await osvRes.json();
      const vulns = Array.isArray(osvData.vulns) ? osvData.vulns.map(summarizeVuln) : [];

      return jsonResponse({
        ok: true,
        query: { ecosystem, package: pkg, version: version || "any" },
        vulnerable: vulns.length > 0,
        vuln_count: vulns.length,
        vulns: vulns.slice(0, 20),
        checked_at: new Date().toISOString(),
        source: "https://api.osv.dev/v1/query",
      });
    }

    if (url.pathname === "/batch" && request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
      }

      const queries = Array.isArray(body.queries) ? body.queries.slice(0, 15) : [];
      if (queries.length === 0) {
        return jsonResponse({ ok: false, error: "Provide non-empty queries array (max 15)" }, 400);
      }

      const osvQueries = queries.map((q) => {
        const item = { package: { name: q.package, ecosystem: q.ecosystem } };
        if (q.version) item.version = q.version;
        return item;
      });

      const osvRes = await fetch("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queries: osvQueries }),
      });

      if (!osvRes.ok) {
        return jsonResponse({ ok: false, error: `OSV batch upstream error: ${osvRes.status}` }, 502);
      }

      const osvData = await osvRes.json();
      const results = (osvData.results || []).map((r, i) => ({
        query: queries[i],
        vuln_count: Array.isArray(r.vulns) ? r.vulns.length : 0,
        vuln_ids: Array.isArray(r.vulns) ? r.vulns.map((v) => v.id).slice(0, 10) : [],
      }));

      return jsonResponse({
        ok: true,
        total_checked: results.length,
        vulnerable_packages: results.filter((r) => r.vuln_count > 0).length,
        results,
        checked_at: new Date().toISOString(),
        source: "https://api.osv.dev/v1/querybatch",
      });
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  },
};
