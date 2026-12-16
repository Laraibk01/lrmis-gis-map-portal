# LRMIS-GIS Map Portal — Cloudflare Edition

Board of Revenue, Balochistan · BLRMIS

Serverless edge deployment of the LRMIS-GIS Map Portal running on **Cloudflare Free Resources**:
- **Cloudflare Workers + Workers Static Assets** — authentication, RBAC, `HTMLRewriter` session injection, and static UI delivery
- **Cloudflare D1 (SQLite)** — users, roles, sessions, audit logs, map register, khasra edits, shared labels, pre-encoded ward GIS packs, and DC valuation tables
- **Cloudflare R2** — gzipped GIS bundle (`gis/pack-current.json.gz`) and archived Map PDFs (`pdfs/<map_id>.pdf`), guarded at a 9.5 GB soft cap within the 10 GB free tier
- **Browser GDAL WebAssembly (`gdal3.js`)** — Admin `.gdb` zip, Shapefile zip, `.gpkg`, `.geojson`, and `.kml` uploads reprojected to `EPSG:32642` in-browser

---

## Local Development

1. Install dependencies & generate the D1 seed SQL + initial R2 pack:
   ```bash
   npm install
   npm run seed:build
   ```
2. Create `.dev.vars` with a local setup code:
   ```ini
   SETUP_CODE=dev1234
   ```
3. Apply local D1 migrations (`0001_init.sql` and `0002_seed_gis.sql`) and start the dev server:
   ```bash
   npm run dev
   ```

## Build & Deploy to Cloudflare

```bash
npm run typecheck
npm run build
npx cf auth login
npm run deploy
```

Set the one-time Admin bootstrap secret before first-time setup:
```bash
npx wrangler secret put SETUP_CODE --name lrmis-gis-map-portal
```

## Connecting a Custom Domain from Another Cloudflare Account (`domain-proxy/`)

If the app Worker runs on Account A (`*.workers.dev`) and your domain zone (`gis.panixailab.com`) lives in Account B:
```bash
cd domain-proxy
npm install
npx cf auth login --profile panixailab   # sign into the account owning panixailab.com
npx cf deploy --profile panixailab
```
This deploys a lightweight free reverse-proxy Worker on `gis.panixailab.com` forwarding requests, cookies, and headers directly to `https://lrmis-gis-map-portal.saoud-panizai.workers.dev`.

## Architecture Notes

- `/_views/*` HTML templates are blocked from direct public access (`404`) and served only through the Worker's session/permission checks.
- Passwords use Web Crypto `PBKDF2-SHA256` (`100,000` iterations) and constant-time comparison to stay comfortably under Workers Free's 10 ms CPU limit.
- `/api/gis` streams a pre-compressed `gzip` bundle from R2 with `ETag` (`304 Not Modified`) validation.
