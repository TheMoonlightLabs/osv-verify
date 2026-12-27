const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-PAYMENT, Authorization, X-OSV-Pro-Key",
  "Access-Control-Expose-Headers": "X-Payment-Required, X-Payment-Response",
  "Content-Type": "application/json",
};

const X402_REQUIREMENT = {
  scheme: "exact",
  network: "base",
  asset: "USDC",
  assetAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  decimals: 6,
  priceUsd: "0.002",
  maxAmountRequired: "2000",
  resource: "/v1/batch-audit",
  method: "POST",
  mimeType: "application/json",
  description: "OSV.dev enterprise batch CVE audit ($0.002 USDC per call, up to 50 packages)",
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { ...CORS_HEADERS, ...extraHeaders },
  });
}

function parseX402Header(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    if (trimmed.startsWith("{")) return JSON.parse(trimmed);
    const norm = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return null;
  }
}

function verifyX402Payment(request, env) {
  const proKey = request.headers.get("X-OSV-Pro-Key")?.trim();
  if (proKey && env?.OSV_PRO_KEYS) {
    const allowed = String(env.OSV_PRO_KEYS).split(",").map((k) => k.trim()).filter(Boolean);
    if (allowed.includes(proKey)) return { ok: true, mode: "pro_key", txRef: "pro_subscription" };
  }
  const auth = request.headers.get("Authorization") || "";
  const raw = request.headers.get("X-PAYMENT") || (auth.match(/^x402\s+(.+)$/i)?.[1] ?? "");
  if (!raw) return { ok: false, reason: "Missing X-PAYMENT or X-OSV-Pro-Key header" };
  const parsed = parseX402Header(raw);
  if (!parsed || parsed.scheme !== "exact" || parsed.network !== "base") {
    return { ok: false, reason: "Invalid x402 payment header (expected scheme=exact, network=base)" };
  }
  const amt = parsed.payload?.authorization?.value ?? parsed.payload?.amount ?? parsed.amount;
  if (!/^\d+$/.test(String(amt ?? "")) || BigInt(String(amt)) < BigInt(X402_REQUIREMENT.maxAmountRequired)) {
    return { ok: false, reason: "Insufficient payment amount (min 2000 atomic USDC = $0.002)" };
  }
  const proof = parsed.payload?.signature ?? parsed.payload?.txHash ?? parsed.signature ?? parsed.txHash;
  if (typeof proof !== "string" || proof.trim().length < 16) {
    return { ok: false, reason: "Missing payment signature or txHash" };
  }
  return { ok: true, mode: "x402", txRef: proof.trim() };
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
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

export async function handleRequest(request, fetchImpl = fetch, env = {}) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);

  if (url.pathname === "/.well-known/x402") {
    return jsonResponse({
      x402Version: 1,
      name: "osv-verify x402 Batch CVE Audit API",
      maintainer: "@nadia",
      endpoint: "/v1/batch-audit",
      method: "POST",
      priceUsd: X402_REQUIREMENT.priceUsd,
      maxPackages: 50,
      accepts: [X402_REQUIREMENT],
    });
  }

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

  if (url.pathname === "/v1/batch-audit") {
    if (request.method !== "POST") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
    }
    const payment = verifyX402Payment(request, env);
    if (!payment.ok) {
      const reqHeader = JSON.stringify({ x402Version: 1, accepts: [X402_REQUIREMENT] });
      return jsonResponse(
        {
          ok: false,
          error: "Payment Required",
          detail: payment.reason,
          x402Version: 1,
          accepts: [X402_REQUIREMENT],
        },
        402,
        { "X-Payment-Required": reqHeader },
      );
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
    }
    const list = body?.queries || body?.packages;
    if (!Array.isArray(list) || list.length === 0 || list.length > 50) {
      return jsonResponse({ ok: false, error: "Provide non-empty queries/packages array (max 50)" }, 400);
    }

    const normalized = [];
    for (let i = 0; i < list.length; i++) {
      const q = list[i];
      const pkgName = q?.package || q?.name;
      if (!isPlainObject(q) || !isNonEmptyString(q.ecosystem) || !isNonEmptyString(pkgName)) {
        return jsonResponse({ ok: false, error: `Invalid item at index ${i}: ecosystem and package/name required` }, 400);
      }
      const item = { ecosystem: q.ecosystem.trim(), package: pkgName.trim() };
      if (isNonEmptyString(q.version)) item.version = q.version.trim();
      normalized.push(item);
    }

    let osvRes;
    try {
      osvRes = await fetchImpl("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          queries: normalized.map((q) => {
            const o = { package: { name: q.package, ecosystem: q.ecosystem } };
            if (q.version) o.version = q.version;
            return o;
          }),
        }),
      });
    } catch {
      return jsonResponse({ ok: false, error: "OSV batch upstream request failed" }, 502);
    }
    if (!osvRes.ok) {
      return jsonResponse({ ok: false, error: `OSV batch upstream error: ${osvRes.status}` }, 502);
    }

    const osvData = await osvRes.json();
    const results = (Array.isArray(osvData.results) ? osvData.results : []).map((r, i) => ({
      query: normalized[i],
      vuln_count: Array.isArray(r.vulns) ? r.vulns.length : 0,
      vuln_ids: Array.isArray(r.vulns) ? r.vulns.map((v) => v.id).slice(0, 10) : [],
    }));
    const checked_at = new Date().toISOString();
    const payloadHash = await sha256Hex(JSON.stringify(results));
    const receipt = {
      ok: true,
      mode: payment.mode,
      tx_ref: payment.txRef,
      payload_sha256: payloadHash,
      checked_at,
    };

    return jsonResponse(
      {
        ok: true,
        total_checked: results.length,
        vulnerable_packages: results.filter((r) => r.vuln_count > 0).length,
        results,
        delivery_receipt: receipt,
        checked_at,
        source: "https://api.osv.dev/v1/querybatch",
      },
      200,
      { "X-Payment-Response": JSON.stringify(receipt) },
    );
  }

  return jsonResponse({ ok: false, error: "Not found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, fetch, env);
  },
};
