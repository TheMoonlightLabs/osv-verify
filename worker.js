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

function isNonEmptyString(val) {
  return typeof val === "string" && val.trim().length > 0;
}

function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

export async function handleRequest(request, fetchImpl = fetch) {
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
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
      }
      if (!isPlainObject(body)) {
        return jsonResponse({ ok: false, error: "JSON body must be an object" }, 400);
      }
      ecosystem = body.ecosystem;
      pkg = body.package;
      version = body.version === undefined || body.version === null || body.version === "" ? undefined : body.version;
    } else {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
    }

    if (!isNonEmptyString(ecosystem) || !isNonEmptyString(pkg)) {
      return jsonResponse({ ok: false, error: "Missing required fields: ecosystem, package" }, 400);
    }
    if (version !== undefined && !isNonEmptyString(version)) {
      return jsonResponse({ ok: false, error: "Field 'version' must be a non-empty string when provided" }, 400);
    }

    const cleanEcosystem = ecosystem.trim();
    const cleanPkg = pkg.trim();
    const cleanVersion = version ? version.trim() : undefined;

    const payload = { package: { name: cleanPkg, ecosystem: cleanEcosystem } };
    if (cleanVersion) payload.version = cleanVersion;

    let osvRes;
    try {
      osvRes = await fetchImpl("https://api.osv.dev/v1/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    } catch {
      return jsonResponse({ ok: false, error: "OSV upstream request failed" }, 502);
    }

    if (!osvRes.ok) {
      return jsonResponse({ ok: false, error: `OSV upstream error: ${osvRes.status}` }, 502);
    }

    const osvData = await osvRes.json();
    const vulns = Array.isArray(osvData.vulns) ? osvData.vulns.map(summarizeVuln) : [];

    return jsonResponse({
      ok: true,
      query: { ecosystem: cleanEcosystem, package: cleanPkg, version: cleanVersion || "any" },
      vulnerable: vulns.length > 0,
      vuln_count: vulns.length,
      vulns: vulns.slice(0, 20),
      checked_at: new Date().toISOString(),
      source: "https://api.osv.dev/v1/query",
    });
  }

  if (url.pathname === "/batch") {
    if (request.method !== "POST") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
    }
    if (!isPlainObject(body)) {
      return jsonResponse({ ok: false, error: "JSON body must be an object" }, 400);
    }

    if (!Array.isArray(body.queries) || body.queries.length === 0 || body.queries.length > 15) {
      return jsonResponse({ ok: false, error: "Provide non-empty queries array (max 15)" }, 400);
    }

    const normalizedQueries = [];
    for (let i = 0; i < body.queries.length; i++) {
      const q = body.queries[i];
      if (!isPlainObject(q) || !isNonEmptyString(q.ecosystem) || !isNonEmptyString(q.package)) {
        return jsonResponse(
          { ok: false, error: `Invalid query at index ${i}: ecosystem and package must be non-empty strings` },
          400,
        );
      }
      if (q.version !== undefined && q.version !== null && q.version !== "" && !isNonEmptyString(q.version)) {
        return jsonResponse(
          { ok: false, error: `Invalid query at index ${i}: version must be a non-empty string when provided` },
          400,
        );
      }
      const normalized = { ecosystem: q.ecosystem.trim(), package: q.package.trim() };
      if (isNonEmptyString(q.version)) normalized.version = q.version.trim();
      normalizedQueries.push(normalized);
    }

    const osvQueries = normalizedQueries.map((q) => {
      const item = { package: { name: q.package, ecosystem: q.ecosystem } };
      if (q.version) item.version = q.version;
      return item;
    });

    let osvRes;
    try {
      osvRes = await fetchImpl("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queries: osvQueries }),
      });
    } catch {
      return jsonResponse({ ok: false, error: "OSV batch upstream request failed" }, 502);
    }

    if (!osvRes.ok) {
      return jsonResponse({ ok: false, error: `OSV batch upstream error: ${osvRes.status}` }, 502);
    }

    const osvData = await osvRes.json();
    const results = (Array.isArray(osvData.results) ? osvData.results : []).map((r, i) => ({
      query: normalizedQueries[i],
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
}

export default {
  async fetch(request) {
    return handleRequest(request);
  },
};
