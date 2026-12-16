import type { Env } from "./types.ts";

export const R2_GIS_PACK_KEY = "gis/pack-current.json";

const enc = new TextEncoder();

export async function getSetting<T = unknown>(db: D1Database, k: string, fallback: T): Promise<T> {
  const row = await db.prepare("SELECT v FROM settings WHERE k = ?").bind(k).first<{ v: string }>();
  if (!row) return fallback;
  try {
    return JSON.parse(row.v) as T;
  } catch {
    return fallback;
  }
}

export async function getDataVersion(db: D1Database): Promise<number> {
  const v = await getSetting<number>(db, "data_version", 0);
  return Number(v) || 0;
}

export async function areaNames(db: D1Database): Promise<string[]> {
  const r = await db.prepare("SELECT name FROM areas ORDER BY sort, name").all<{ name: string }>();
  return (r.results || []).map((x) => x.name);
}

/**
 * Rebuilds the v2 delta-encoded GIS bundle directly from D1 pre-encoded fragments
 * and stores it in R2 so `/api/gis` streams straight from R2 (<0.5ms Worker CPU),
 * while Cloudflare's edge network applies Brotli/Gzip compression over HTTPS.
 */
export async function rebuildGisPack(env: Env): Promise<{ version: number; etag: string; bytes: ArrayBuffer }> {
  const [version, dcSrc, areaRows, roadRows, dcRows] = await Promise.all([
    getDataVersion(env.DB),
    getSetting<string>(env.DB, "dc_source", ""),
    env.DB.prepare("SELECT pack_json FROM areas ORDER BY sort, name").all<{ pack_json: string }>(),
    env.DB.prepare("SELECT pack_json FROM road_lines ORDER BY cls").all<{ pack_json: string }>(),
    env.DB.prepare("SELECT kind, key, data FROM dc_rates").all<{ kind: string; key: string; data: string }>(),
  ]);

  const dc: { w: Record<string, unknown>; m: Record<string, unknown>; src: string } = {
    w: {},
    m: {},
    src: String(dcSrc || ""),
  };
  for (const r of dcRows.results || []) {
    if (r.kind === "w" || r.kind === "m") {
      try {
        dc[r.kind][r.key] = JSON.parse(r.data);
      } catch {
        // skip malformed entry
      }
    }
  }

  const areasArr = (areaRows.results || []).map((r) => r.pack_json);
  const roadArrays: string[] = [];
  for (const r of roadRows.results || []) {
    const trimmed = String(r.pack_json || "[]").trim();
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      const inner = trimmed.slice(1, -1).trim();
      if (inner) roadArrays.push(inner);
    }
  }

  const header = `{"v":2,"crs":"EPSG:32642","q":10,"version":${version},"areas":[`;
  const mid1 = `],"lines":[`;
  const mid2 = `],"dc":${JSON.stringify(dc)}}`;

  const chunks: Uint8Array[] = [enc.encode(header)];
  let totalLen = chunks[0].byteLength;
  const push = (str: string) => {
    const b = enc.encode(str);
    chunks.push(b);
    totalLen += b.byteLength;
  };

  for (let i = 0; i < areasArr.length; i++) {
    if (i > 0) push(",");
    push(areasArr[i]);
  }
  push(mid1);
  for (let i = 0; i < roadArrays.length; i++) {
    if (i > 0) push(",");
    push(roadArrays[i]);
  }
  push(mid2);

  const out = new Uint8Array(new ArrayBuffer(totalLen));
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }

  const etag = `"d${version}"`;
  await env.BUCKET.put(R2_GIS_PACK_KEY, out.buffer, {
    httpMetadata: {
      contentType: "application/json; charset=utf-8",
    },
    customMetadata: {
      version: String(version),
    },
  });

  return { version, etag, bytes: out.buffer };
}

export async function serveGisPack(
  req: Request,
  env: Env,
  secHeaders: Record<string, string>
): Promise<Response> {
  const version = await getDataVersion(env.DB);
  const etag = `"d${version}"`;
  if (req.headers.get("If-None-Match") === etag) {
    return new Response(null, {
      status: 304,
      headers: {
        ...secHeaders,
        ETag: etag,
        "Cache-Control": "private, no-cache",
      },
    });
  }

  const obj = await env.BUCKET.get(R2_GIS_PACK_KEY);
  if (obj && obj.customMetadata?.version === String(version)) {
    return new Response(obj.body, {
      status: 200,
      headers: {
        ...secHeaders,
        "Content-Type": "application/json; charset=utf-8",
        ETag: etag,
        "Cache-Control": "private, no-cache",
      },
    });
  }

  const rebuilt = await rebuildGisPack(env);
  return new Response(rebuilt.bytes, {
    status: 200,
    headers: {
      ...secHeaders,
      "Content-Type": "application/json; charset=utf-8",
      ETag: rebuilt.etag,
      "Cache-Control": "private, no-cache",
    },
  });
}

export interface ImportAreaPayload {
  n: string;
  k?: string;
  t?: string;
  d?: string;
  b?: number[][][];
  p?: unknown[];
}

function isValidEncPolys(b: unknown): b is number[][][] {
  return (
    Array.isArray(b) &&
    b.length > 0 &&
    b.every(
      (poly) =>
        Array.isArray(poly) &&
        poly.length > 0 &&
        poly.every((ring) => Array.isArray(ring) && ring.length >= 6 && ring.every((n) => typeof n === "number" && Number.isFinite(n)))
    )
  );
}

export interface ImportPayload {
  what: "parcels" | "boundary" | "roads";
  allowNew?: boolean;
  updateBoundary?: boolean;
  replaceRoads?: boolean;
  roadClass?: number | string | null;
  areas?: ImportAreaPayload[];
  lines?: Array<[number, string, number[]]>;
}

export async function applyGisImport(
  payload: ImportPayload,
  username: string,
  env: Env
): Promise<{ count: number; note: string; areas: string[] }> {
  const what = payload.what;
  const knownRows = await env.DB.prepare(
    "SELECT name, kind, tehsil, district, has_boundary, parcels_count, roads_count, sort, pack_json FROM areas"
  ).all<{
    name: string;
    kind: string;
    tehsil: string;
    district: string;
    has_boundary: number;
    parcels_count: number;
    roads_count: number;
    sort: number;
    pack_json: string;
  }>();

  const known = new Map((knownRows.results || []).map((r) => [r.name, r]));
  let maxSort = 0;
  for (const r of known.values()) {
    if (r.sort > maxSort) maxSort = r.sort;
  }

  const stmts: D1PreparedStatement[] = [];
  const touched: string[] = [];
  let count = 0;
  let note = "";
  const now = Date.now();

  if (what === "parcels") {
    const incoming = Array.isArray(payload.areas) ? payload.areas : [];
    if (!incoming.length) {
      throw Object.assign(new Error("No usable parcel shapes were found in this layer."), { code: 400 });
    }
    for (const a of incoming) {
      const name = String(a.n || "").trim();
      if (!name) continue;
      const existing = known.get(name);
      if (!existing && !payload.allowNew) {
        throw Object.assign(
          new Error(`"${name}" is not a ward or mouza in the system. Tick "add new wards / mouzas" or fix the name.`),
          { code: 400 }
        );
      }
      const oldPack = existing ? (JSON.parse(existing.pack_json) as ImportAreaPayload) : null;
      const kind = existing?.kind || (/mouza/i.test(a.k || "") ? "Mouza" : /^ward/i.test(name) ? "Ward" : "Mouza");
      const tehsil = existing?.tehsil || a.t || "Quetta City";
      const district = existing?.district || a.d || "Quetta";
      const boundary = payload.updateBoundary && isValidEncPolys(a.b) ? a.b : oldPack?.b || [];
      const parcels = Array.isArray(a.p) ? a.p : [];
      if (!parcels.length) continue;

      const roadsCount = parcels.reduce<number>((acc, item) => acc + (Array.isArray(item) && item[2] ? 1 : 0), 0);
      const packObj = { n: name, k: kind, t: tehsil, d: district, b: boundary, p: parcels };
      const sort = existing ? existing.sort : ++maxSort;

      stmts.push(
        env.DB.prepare(
          `INSERT INTO areas (name, kind, tehsil, district, has_boundary, parcels_count, roads_count, sort, pack_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(name) DO UPDATE SET
             has_boundary = excluded.has_boundary,
             parcels_count = excluded.parcels_count,
             roads_count = excluded.roads_count,
             pack_json = excluded.pack_json`
        ).bind(name, kind, tehsil, district, boundary.length ? 1 : 0, parcels.length, roadsCount, sort, JSON.stringify(packObj))
      );
      stmts.push(env.DB.prepare("DELETE FROM edits WHERE area = ? AND id LIKE 'ED~%'").bind(name));
      count += parcels.length;
      touched.push(name);
    }
    note = `${count} khasras in ${touched.join(", ")}`;
  } else if (what === "boundary") {
    const incoming = Array.isArray(payload.areas) ? payload.areas : [];
    if (!incoming.length) {
      throw Object.assign(new Error("No usable boundary polygons were found in this layer."), { code: 400 });
    }
    for (const a of incoming) {
      const name = String(a.n || "").trim();
      if (!name || !isValidEncPolys(a.b)) continue;
      const existing = known.get(name);
      if (!existing && !payload.allowNew) {
        throw Object.assign(
          new Error(`"${name}" is not a ward or mouza in the system. Tick "add new wards / mouzas" or fix the name.`),
          { code: 400 }
        );
      }
      const oldPack = existing ? (JSON.parse(existing.pack_json) as ImportAreaPayload) : null;
      const kind = existing?.kind || (/^ward/i.test(name) ? "Ward" : "Mouza");
      const tehsil = existing?.tehsil || a.t || "Quetta City";
      const district = existing?.district || a.d || "Quetta";
      const parcels = oldPack?.p || [];
      const roadsCount = existing?.roads_count || 0;
      const packObj = { n: name, k: kind, t: tehsil, d: district, b: a.b, p: parcels };
      const sort = existing ? existing.sort : ++maxSort;

      stmts.push(
        env.DB.prepare(
          `INSERT INTO areas (name, kind, tehsil, district, has_boundary, parcels_count, roads_count, sort, pack_json)
           VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
           ON CONFLICT(name) DO UPDATE SET
             has_boundary = 1,
             pack_json = excluded.pack_json`
        ).bind(name, kind, tehsil, district, parcels.length, roadsCount, sort, JSON.stringify(packObj))
      );
      count++;
      touched.push(name);
    }
    note = `${count} boundaries`;
  } else if (what === "roads") {
    const incoming = Array.isArray(payload.lines) ? payload.lines : [];
    if (!incoming.length) {
      throw Object.assign(new Error("No usable road or street lines were found in this layer."), { code: 400 });
    }
    const existingRoads = await env.DB.prepare("SELECT cls, pack_json FROM road_lines").all<{ cls: number; pack_json: string }>();
    const byCls = new Map<number, Array<[number, string, number[]]>>([[0, []], [1, []], [2, []]]);
    for (const r of existingRoads.results || []) {
      try {
        byCls.set(r.cls, JSON.parse(r.pack_json));
      } catch {
        byCls.set(r.cls, []);
      }
    }

    if (payload.replaceRoads) {
      const targetCls = payload.roadClass === "" || payload.roadClass == null ? null : Number(payload.roadClass);
      if (targetCls == null || Number.isNaN(targetCls)) {
        byCls.set(0, []);
        byCls.set(1, []);
        byCls.set(2, []);
      } else if (byCls.has(targetCls)) {
        byCls.set(targetCls, []);
      }
    }

    for (const l of incoming) {
      const cls = [0, 1, 2].includes(Number(l[0])) ? Number(l[0]) : 2;
      byCls.get(cls)!.push([cls, String(l[1] || ""), l[2] || []]);
      count++;
    }

    for (const [cls, arr] of byCls.entries()) {
      stmts.push(
        env.DB.prepare(
          "INSERT INTO road_lines (cls, count, pack_json) VALUES (?, ?, ?) ON CONFLICT(cls) DO UPDATE SET count = excluded.count, pack_json = excluded.pack_json"
        ).bind(cls, arr.length, JSON.stringify(arr))
      );
    }
    note = `${count} road / street lines${payload.replaceRoads ? " (old ones replaced)" : " (added)"}`;
  } else {
    throw Object.assign(new Error("Choose what the file holds."), { code: 400 });
  }

  if (!count) {
    throw Object.assign(new Error("No usable shapes were found in this layer. Check the layer and the fields."), {
      code: 400,
    });
  }

  stmts.push(
    env.DB.prepare("INSERT INTO data_imports (t, by_user, what, area, features, note) VALUES (?, ?, ?, ?, ?, ?)").bind(
      now,
      username,
      what,
      touched.join(", ").slice(0, 500),
      count,
      note
    )
  );
  stmts.push(
    env.DB.prepare("INSERT OR REPLACE INTO settings (k, v) VALUES ('data_version', ?)").bind(JSON.stringify(now))
  );

  // D1 batch limit safety: split large updates cleanly if ever > 80 statements
  for (let i = 0; i < stmts.length; i += 80) {
    await env.DB.batch(stmts.slice(i, i + 80));
  }

  await rebuildGisPack(env);
  return { count, note, areas: touched };
}
