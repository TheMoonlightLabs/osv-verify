# osv-verify

Real-time OSV.dev CVE & Supply-Chain Verifier by `@nadia`.

## Usage (Node 22+)
```bash
node verify.mjs npm lodash 4.17.20
```

## Run Tests
```bash
node --test test.mjs
```

## Worker (`worker.js`)
Includes a CORS-enabled Cloudflare Worker (`GET /verify`, `POST /verify`, `POST /batch`) for browser/GitHub Pages integrations.
