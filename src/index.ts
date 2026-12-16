import {
  clearLoginFailures,
  cookieAttributes,
  hashPassword,
  ipOf,
  isLoginLocked,
  parseCookies,
  pwProblem,
  randomHex,
  recordLoginFailure,
  sha256Hex,
  timingSafeEqualStr,
  verifyPassword,
} from "./auth.ts";
import { applyGisImport, areaNames, rebuildGisPack, serveGisPack, type ImportPayload } from "./gis.ts";
import type { Env, MapRow, RoleMaps, RoleRow, UserRow } from "./types.ts";

const SHARED_KV = ["kms.roadNames", "kms.roadMarks", "kms.roadHide", "kms.roadLbl", "kms.mapLabels"];
const R2_PDF_LIMIT_BYTES = Math.floor(9.5 * 1024 * 1024 * 1024); // 9.5 GB soft guard inside 10 GB R2 Free Tier

const PERMS: Record<string, string> = {
  make: "Make and download maps (PDF)",
  edit: "Change khasras (cut, merge, reshape, renumber)",
  digitize: "Digitize roads, streets and plots",
  names: "Type road / street names and move labels",
  verify: "Verify maps",
  delMap: "Delete maps from the register",
  audit: "See the activity record",
  data: "Update ward GIS data and DC rates",
  users: "Add and change users",
};
const ALL_PERM_KEYS = Object.keys(PERMS);

const ACT: Record<string, string> = {
  login: "Signed in",
  logout: "Signed out",
  "login-failed": "Wrong password",
  "password-changed": "Changed password",
  setup: "First start",
  "map-made": "Made a map",
  "map-verified": "Verified a map",
  "map-deleted": "Deleted a map",
  "pdf-saved": "Saved map PDF",
  "khasra-edit": "Changed khasras",
  digitize: "Digitized",
  "data-deleted": "Removed edits",
  "road-names": "Road names",
  "all-edits-cleared": "Cleared all edits",
  "user-added": "Added a user",
  "user-changed": "Changed a user",
  "role-added": "Added a role",
  "role-changed": "Changed a role",
  "role-removed": "Removed a role",
  "data-import": "Updated GIS data",
  "dc-changed": "Changed DC rates",
  "log-exported": "Downloaded the activity record",
};

const ACT_GROUP: Record<string, string[]> = {
  signin: ["login", "logout", "login-failed", "password-changed", "setup"],
  maps: ["map-made", "map-verified", "map-deleted", "pdf-saved"],
  edits: ["khasra-edit", "digitize", "data-deleted", "road-names", "all-edits-cleared", "data-import", "dc-changed"],
  users: ["user-added", "user-changed", "role-added", "role-changed", "role-removed"],
};

const SEC_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "same-origin",
  "Cache-Control": "no-store",
};

class HttpError extends Error {
  code: number;
  constructor(code: number, msg: string) {
    super(msg);
    this.code = code;
  }
}

function withSecurityHeaders(res: Response, isHttps: boolean, cacheControl?: string): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(SEC_HEADERS)) headers.set(k, v);
  if (isHttps) headers.set("Strict-Transport-Security", "max-age=31536000");
  if (cacheControl) headers.set("Cache-Control", cacheControl);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

function sendJson(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...SEC_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function sendErr(status: number, error: string): Response {
  return sendJson({ error }, status);
}

function redirect(to: string, extraHeaders: Record<string, string> = {}): Response {
  return new Response(null, {
    status: 302,
    headers: {
      ...SEC_HEADERS,
      Location: to,
      ...extraHeaders,
    },
  });
}

async function readJsonBody<T = Record<string, unknown>>(req: Request, maxBytes = 2_000_000): Promise<T> {
  const lenHeader = req.headers.get("Content-Length");
  if (lenHeader && Number(lenHeader) > maxBytes) {
    throw new HttpError(413, "Too large.");
  }
  const buf = await req.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new HttpError(413, "Too large.");
  }
  const text = new TextDecoder().decode(buf);
  try {
    return (text ? JSON.parse(text) : {}) as T;
  } catch {
    throw new HttpError(400, "Bad JSON");
  }
}

function parseJsonArray<T = string>(raw: string | null | undefined, fallback: T[] = []): T[] {
  if (!raw) return fallback;
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? (v as T[]) : fallback;
  } catch {
    return fallback;
  }
}

async function loadRoleMaps(db: D1Database): Promise<RoleMaps> {
  const res = await db.prepare("SELECT key, name, perms FROM roles ORDER BY sort, name").all<RoleRow>();
  const roles: Record<string, string> = {};
  const rolePerms: Record<string, string[]> = {};
  for (const r of res.results || []) {
    roles[r.key] = r.name;
    const raw = parseJsonArray<string>(r.perms);
    rolePerms[r.key] = r.key === "admin" ? ALL_PERM_KEYS : raw.filter((p) => PERMS[p] && p !== "users");
  }
  return { roles, rolePerms };
}

function permsOf(u: UserRow, roleMaps: RoleMaps): string[] {
  if (u.role === "admin") return ALL_PERM_KEYS;
  if (u.perms != null) return parseJsonArray<string>(u.perms);
  return roleMaps.rolePerms[u.role] || [];
}

function can(u: UserRow, roleMaps: RoleMaps, perm: string): boolean {
  return permsOf(u, roleMaps).includes(perm);
}

function wardsOf(u: UserRow): string[] {
  return parseJsonArray<string>(u.wards);
}

function allowed(u: UserRow, area: string): boolean {
  const w = wardsOf(u);
  return w.includes("*") || w.includes(area);
}

function samePerms(a: string[], b: string[]): boolean {
  return [...a].sort().join() === [...b].sort().join();
}

function cleanPerms(role: string, list: unknown, roleMaps: RoleMaps): string[] | null {
  if (role === "admin" || !Array.isArray(list)) return null;
  const v = [...new Set(list.map(String).filter((p) => PERMS[p] && p !== "users"))];
  return samePerms(v, roleMaps.rolePerms[role] || []) ? null : v;
}

async function cleanWards(db: D1Database, role: string, w: unknown): Promise<string[]> {
  if (role === "admin") return ["*"];
  const arr = Array.isArray(w) ? w.map(String) : [];
  if (arr.includes("*")) return ["*"];
  const valid = new Set(await areaNames(db));
  return [...new Set(arr.filter((x) => valid.has(x)))];
}

function publicUser(u: UserRow, roleMaps: RoleMaps, maps = 0) {
  return {
    id: u.id,
    username: u.username,
    name: u.name,
    designation: u.designation || "",
    role: u.role,
    roleName: roleMaps.roles[u.role] || u.role,
    wards: wardsOf(u),
    perms: permsOf(u, roleMaps),
    custom: u.role !== "admin" && u.perms != null,
    disabled: Boolean(u.disabled),
    created: new Date(u.created).toISOString(),
    lastLogin: u.last_login ? new Date(u.last_login).toISOString() : null,
    mustChange: Boolean(u.must_change),
    maps,
  };
}

function mapRec(r: MapRow) {
  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(r.rec || "{}");
  } catch {
    parsed = {};
  }
  return {
    ...parsed,
    id: r.id,
    serial: r.serial,
    mapNo: r.map_no,
    area: r.area,
    madeBy: r.made_by,
    madeAt: r.made_at,
    verifiedBy: r.verified_by,
    verifiedAt: r.verified_at || null,
    hasPdf: Boolean(r.has_pdf) || Boolean(parsed.hasPdf),
    pdfSize: r.pdf_size || 0,
  };
}

async function mapsFor(db: D1Database, u: UserRow) {
  const w = wardsOf(u);
  if (w.includes("*")) {
    const r = await db.prepare("SELECT * FROM maps ORDER BY made_at DESC LIMIT 5000").all<MapRow>();
    return (r.results || []).map(mapRec);
  }
  if (!w.length) return [];
  const placeholders = w.map(() => "?").join(",");
  const r = await db
    .prepare(`SELECT * FROM maps WHERE area IN (${placeholders}) ORDER BY made_at DESC LIMIT 5000`)
    .bind(...w)
    .all<MapRow>();
  return (r.results || []).map(mapRec);
}

const areaOfPath = (p: unknown): string => String(p || "").split("/").filter(Boolean).slice(-1)[0] || "";
const areaOfLayerId = (id: unknown): string => {
  const m = /^BI~(.+?)~/.exec(String(id || ""));
  return m ? m[1] : "";
};

function queueAudit(
  ctx: ExecutionContext,
  env: Env,
  req: Request,
  user: { username?: string; name?: string; role?: string; designation?: string } | null,
  action: string,
  detail = ""
) {
  const p = env.DB.prepare(
    "INSERT INTO audit (t, username, name, role, desig, action, detail, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  )
    .bind(
      Date.now(),
      user?.username || "-",
      user?.name || "",
      user?.role || "",
      user?.designation || "",
      action,
      String(detail).slice(0, 500),
      ipOf(req)
    )
    .run()
    .catch((e) => console.error(JSON.stringify({ message: "audit insert failed", error: String(e) })));
  ctx.waitUntil(p);
}

function auditWhere(sp: URLSearchParams): { where: string; args: unknown[] } {
  const w: string[] = [];
  const args: unknown[] = [];
  const user = sp.get("user");
  const kind = sp.get("kind");
  const from = sp.get("from");
  const to = sp.get("to");
  const qStr = sp.get("q");
  if (user) {
    w.push("username = ?");
    args.push(user);
  }
  if (kind) {
    const list = ACT_GROUP[kind] || [kind];
    w.push(`action IN (${list.map(() => "?").join(",")})`);
    args.push(...list);
  }
  if (from) {
    const ms = Date.parse(`${from}T00:00:00Z`);
    if (Number.isFinite(ms)) {
      w.push("t >= ?");
      args.push(ms);
    }
  }
  if (to) {
    const ms = Date.parse(`${to}T00:00:00Z`);
    if (Number.isFinite(ms)) {
      w.push("t < ?");
      args.push(ms + 86_400_000);
    }
  }
  if (qStr) {
    const like = `%${qStr.toLowerCase()}%`;
    w.push(
      "LOWER(COALESCE(username,'')||' '||COALESCE(name,'')||' '||COALESCE(action,'')||' '||COALESCE(detail,'')||' '||COALESCE(ip,'')) LIKE ?"
    );
    args.push(like);
  }
  return { where: w.length ? `WHERE ${w.join(" AND ")}` : "", args };
}

interface AuditDbRow {
  t: number;
  username: string;
  name: string;
  role: string;
  desig: string;
  action: string;
  detail: string;
  ip: string;
}

const auditRow = (r: AuditDbRow) => ({
  t: new Date(r.t).toISOString(),
  user: r.username,
  name: r.name,
  role: r.role,
  desig: r.desig,
  action: r.action,
  what: ACT[r.action] || r.action,
  detail: r.detail,
  ip: r.ip,
});

async function serveAssetView(req: Request, env: Env, viewPath: string): Promise<Response> {
  const url = new URL(viewPath, req.url);
  const res = await env.ASSETS.fetch(new Request(url.toString(), { method: "GET" }));
  return withSecurityHeaders(res, new URL(req.url).protocol === "https:", "no-store");
}

async function userOf(req: Request, env: Env): Promise<UserRow | null> {
  const tok = parseCookies(req).kms_sid;
  if (!tok || !/^[a-f0-9]{64}$/.test(tok)) return null;
  const hash = await sha256Hex(tok);
  const row = await env.DB.prepare(
    `SELECT u.id, u.username, u.name, u.designation, u.role, u.wards, u.perms, u.pw, u.must_change, u.disabled, u.created, u.last_login
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires > ? AND u.disabled = 0`
  )
    .bind(hash, Date.now())
    .first<UserRow>();
  return row || null;
}

async function handleRequest(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(req.url);
  const p = url.pathname;
  const m = req.method;
  const isHttps = url.protocol === "https:";

  if (p.startsWith("/_views/")) {
    return sendErr(404, "Not found.");
  }

  if (p === "/bg.svg" || p === "/logo.png" || p === "/admin-gis-wasm.js") {
    const res = await env.ASSETS.fetch(req);
    return withSecurityHeaders(res, isHttps, "public, max-age=86400");
  }

  if (p === "/healthz") {
    await env.DB.prepare("SELECT 1").first();
    return sendJson({ ok: true });
  }

  const countRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first<{ n: number }>();
  const nUsers = Number(countRow?.n || 0);

  if (!nUsers) {
    if (p === "/setup" && m === "GET") return serveAssetView(req, env, "/_views/setup.html");
    if (p === "/api/setup-info" && m === "GET") return sendJson({ needCode: Boolean(env.SETUP_CODE) });
    if (p === "/api/setup" && m === "POST") {
      const b = await readJsonBody<{ name?: string; username?: string; password?: string; designation?: string; code?: string }>(req);
      const name = String(b.name || "").trim();
      const username = String(b.username || "").trim().toLowerCase();
      if (!name || !/^[a-z0-9._-]{3,32}$/.test(username)) {
        return sendErr(400, "Give a name and a user name (3-32 letters or numbers).");
      }
      const pe = pwProblem(b.password);
      if (pe) return sendErr(400, pe);
      if (env.SETUP_CODE) {
        const okCode = await timingSafeEqualStr(String(b.code || ""), env.SETUP_CODE);
        if (!okCode) return sendErr(403, "The setup code is wrong. Check the Worker SETUP_CODE secret.");
      }
      const id = crypto.randomUUID();
      const desig = String(b.designation || "").trim().slice(0, 80);
      const pwHash = await hashPassword(String(b.password));
      const res = await env.DB.prepare(
        `INSERT INTO users (id, username, name, designation, role, wards, pw, created)
         SELECT ?, ?, ?, ?, 'admin', '["*"]', ?, ?
         WHERE NOT EXISTS (SELECT 1 FROM users)`
      )
        .bind(id, username, name, desig, pwHash, Date.now())
        .run();
      if (!res.meta.changes) return sendErr(400, "The Admin is already made. Please sign in.");
      queueAudit(ctx, env, req, { username, name, role: "admin", designation: desig }, "setup", "first admin created");
      return sendJson({ ok: true, needCode: Boolean(env.SETUP_CODE) });
    }
    return redirect("/setup");
  }

  if (p === "/login" && m === "GET") return serveAssetView(req, env, "/_views/login.html");

  if (p === "/api/login" && m === "POST") {
    const b = await readJsonBody<{ username?: string; password?: string }>(req);
    const name = String(b.username || "").trim().toLowerCase();
    const failKey = `${ipOf(req)}|${name}`;
    if (await isLoginLocked(env.DB, failKey)) {
      return sendErr(429, "Too many wrong passwords. Try again in 10 minutes.");
    }
    const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(name).first<UserRow>();
    const validPw = user && !user.disabled ? await verifyPassword(String(b.password || ""), user.pw) : false;
    if (!user || user.disabled || !validPw) {
      await recordLoginFailure(env.DB, failKey);
      queueAudit(
        ctx,
        env,
        req,
        { username: name, name: user?.name || "" },
        "login-failed",
        user ? "wrong password" : "unknown user name"
      );
      return sendErr(401, "Wrong user name or password.");
    }
    await clearLoginFailures(env.DB, failKey);
    const sessionHours = Math.max(1, Number(env.SESSION_HOURS || 12) || 12);
    const tok = randomHex(32);
    const tokHash = await sha256Hex(tok);
    const now = Date.now();
    const expires = now + sessionHours * 3600_000;
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET last_login = ? WHERE id = ?").bind(now, user.id),
      env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires) VALUES (?, ?, ?)").bind(tokHash, user.id, expires),
    ]);
    ctx.waitUntil(env.DB.prepare("DELETE FROM sessions WHERE expires < ?").bind(now).run().catch(() => {}));
    queueAudit(ctx, env, req, user, "login");
    return sendJson(
      { ok: true, mustChange: Boolean(user.must_change) },
      200,
      { "Set-Cookie": `kms_sid=${tok}; ${cookieAttributes(req, sessionHours * 3600)}` }
    );
  }

  const u = await userOf(req, env);

  if (p === "/logout") {
    const tok = parseCookies(req).kms_sid;
    if (tok) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(tok)).run();
    }
    if (u) queueAudit(ctx, env, req, u, "logout");
    return redirect("/login", { "Set-Cookie": `kms_sid=; ${cookieAttributes(req, 0)}` });
  }

  if (!u) {
    if (p.startsWith("/api/")) return sendErr(401, "Please sign in.");
    return redirect("/login" + (p.length > 1 ? "?next=" + encodeURIComponent(p.slice(1)) : ""));
  }

  if (p.startsWith("/api/") && m !== "GET" && req.headers.get("X-KMS") !== "1") {
    return sendErr(403, "Request refused.");
  }

  const roleMaps = await loadRoleMaps(env.DB);

  if ((p === "/" || p === "/app") && m === "GET") {
    if (u.must_change) return redirect("/account?first=1");
    const assetRes = await serveAssetView(req, env, "/_views/app.html");
    const info = JSON.stringify({
      dataUrl: "api/gis",
      user: {
        name: u.name,
        username: u.username,
        role: u.role,
        roleName: roleMaps.roles[u.role] || u.role,
        designation: u.designation || "",
        wards: wardsOf(u),
        perms: permsOf(u, roleMaps),
      },
    }).replace(/</g, "\\u003c");
    return new HTMLRewriter()
      .on("script#kmsCap", {
        element(el) {
          el.before(`<script>window.KMS_SERVER = ${info};</script>\n`, { html: true });
        },
      })
      .transform(assetRes);
  }

  if (p === "/account" && m === "GET") return serveAssetView(req, env, "/_views/account.html");

  if (p === "/admin" && m === "GET") {
    if (!can(u, roleMaps, "users") && !can(u, roleMaps, "audit") && !can(u, roleMaps, "data")) {
      return redirect("/");
    }
    return serveAssetView(req, env, "/_views/admin.html");
  }

  if (p === "/api/me" && m === "GET") return sendJson(publicUser(u, roleMaps));

  if (p === "/api/me/password" && m === "POST") {
    const b = await readJsonBody<{ old?: string; password?: string }>(req);
    if (!(await verifyPassword(String(b.old || ""), u.pw))) {
      return sendErr(400, "The current password is wrong.");
    }
    const pe = pwProblem(b.password);
    if (pe) return sendErr(400, pe);
    const pwHash = await hashPassword(String(b.password));
    const curTok = parseCookies(req).kms_sid || "";
    const curHash = curTok ? await sha256Hex(curTok) : "";
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET pw = ?, must_change = 0 WHERE id = ?").bind(pwHash, u.id),
      env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?").bind(u.id, curHash),
    ]);
    queueAudit(ctx, env, req, u, "password-changed");
    return sendJson({ ok: true });
  }

  if (p === "/api/gis" && m === "GET") {
    return serveGisPack(req, env, SEC_HEADERS);
  }

  if (p === "/api/state" && m === "GET") {
    const [edRows, kvRows, mapList] = await Promise.all([
      env.DB.prepare("SELECT area, meta, data FROM edits").all<{ area: string; meta: string; data: string }>(),
      env.DB.prepare("SELECT k, entry, v FROM shared_kv").all<{ k: string; entry: string; v: string }>(),
      mapsFor(env.DB, u),
    ]);
    const data = (edRows.results || [])
      .filter((r) => allowed(u, r.area))
      .map((r) => ({ meta: JSON.parse(r.meta), data: JSON.parse(r.data) }));
    const kv: Record<string, Record<string, unknown>> = {};
    for (const k of SHARED_KV) kv[k] = {};
    for (const r of kvRows.results || []) {
      if (kv[r.k]) {
        try {
          kv[r.k][r.entry] = JSON.parse(r.v);
        } catch {
          kv[r.k][r.entry] = r.v;
        }
      }
    }
    return sendJson({ data, kv, maps: mapList });
  }

  let mm: RegExpExecArray | null;

  if ((mm = /^\/api\/data\/(.+)$/.exec(p))) {
    const id = decodeURIComponent(mm[1]);
    if (!/^(DG|ED)~/.test(id) || id.length > 300) return sendErr(400, "Unknown record.");
    const isEdit = id.startsWith("ED~");
    if (!can(u, roleMaps, isEdit ? "edit" : "digitize")) {
      return sendErr(403, isEdit ? "You are not allowed to change khasras." : "You are not allowed to digitize.");
    }
    if (m === "PUT") {
      const b = await readJsonBody<{ meta?: { id?: string; path?: string }; data?: unknown }>(req, 60_000_000);
      if (!b.meta || b.meta.id !== id) return sendErr(400, "Record does not match.");
      const area = areaOfPath(b.meta.path) || areaOfLayerId(id.slice(3));
      if (!allowed(u, area)) return sendErr(403, "This ward is not given to you.");
      await env.DB.prepare(
        `INSERT INTO edits (id, area, meta, data, by_user, at) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET area = excluded.area, meta = excluded.meta, data = excluded.data, by_user = excluded.by_user, at = excluded.at`
      )
        .bind(id, area, JSON.stringify(b.meta), JSON.stringify(b.data), u.username, Date.now())
        .run();
      queueAudit(ctx, env, req, u, isEdit ? "khasra-edit" : "digitize", area);
      return sendJson({ ok: true });
    }
    if (m === "DELETE") {
      const g = await env.DB.prepare("SELECT area FROM edits WHERE id = ?").bind(id).first<{ area: string }>();
      if (g && !allowed(u, g.area)) return sendErr(403, "This ward is not given to you.");
      await env.DB.prepare("DELETE FROM edits WHERE id = ?").bind(id).run();
      queueAudit(ctx, env, req, u, "data-deleted", id);
      return sendJson({ ok: true });
    }
  }

  if ((mm = /^\/api\/kv\/(.+)$/.exec(p)) && m === "PATCH") {
    const k = decodeURIComponent(mm[1]);
    if (!SHARED_KV.includes(k)) return sendErr(400, "Unknown setting.");
    if (!can(u, roleMaps, "names")) return sendErr(403, "You are not allowed to change road names.");
    const b = await readJsonBody<{ set?: Record<string, unknown>; del?: unknown[] }>(req, 5_000_000);
    const setEntries = Object.entries(b.set || {});
    const delKeys = (Array.isArray(b.del) ? b.del : []).map(String);
    const stmts: D1PreparedStatement[] = [];
    for (const [entry, val] of setEntries) {
      stmts.push(
        env.DB.prepare(
          "INSERT INTO shared_kv (k, entry, v) VALUES (?, ?, ?) ON CONFLICT(k, entry) DO UPDATE SET v = excluded.v"
        ).bind(k, entry, JSON.stringify(val))
      );
    }
    for (const entry of delKeys) {
      stmts.push(env.DB.prepare("DELETE FROM shared_kv WHERE k = ? AND entry = ?").bind(k, entry));
    }
    for (let i = 0; i < stmts.length; i += 80) {
      await env.DB.batch(stmts.slice(i, i + 80));
    }
    queueAudit(ctx, env, req, u, "road-names", `${k}: ${setEntries.length} set, ${delKeys.length} removed`);
    return sendJson({ ok: true });
  }

  if (p === "/api/maps" && m === "GET") {
    return sendJson(await mapsFor(env.DB, u));
  }

  if ((mm = /^\/api\/maps\/([A-Za-z0-9_-]{1,40})(\/verify)?$/.exec(p))) {
    const id = mm[1];
    const isVerify = Boolean(mm[2]);
    const old = await env.DB.prepare("SELECT * FROM maps WHERE id = ?").bind(id).first<MapRow>();

    if (isVerify && m === "POST") {
      if (!can(u, roleMaps, "verify")) return sendErr(403, "You are not allowed to verify maps.");
      if (!old || !allowed(u, old.area || "")) return sendErr(404, "Map not found.");
      const title = u.designation || roleMaps.roles[u.role] || "";
      const oldRec = JSON.parse(old.rec || "{}");
      oldRec.verifiedByTitle = title;
      const now = Date.now();
      await env.DB.prepare("UPDATE maps SET verified_by = ?, verified_at = ?, rec = ? WHERE id = ?")
        .bind(u.name, now, JSON.stringify(oldRec), id)
        .run();
      const updated = await env.DB.prepare("SELECT * FROM maps WHERE id = ?").bind(id).first<MapRow>();
      queueAudit(ctx, env, req, u, "map-verified", old.map_no || id);
      return sendJson(mapRec(updated!));
    }

    if (m === "PUT") {
      if (!can(u, roleMaps, "make")) return sendErr(403, "You are not allowed to make maps.");
      const rec = await readJsonBody<Record<string, unknown>>(req, 8_000_000);
      rec.id = id;
      const area = areaOfLayerId(rec.selLayerId) || old?.area || "";
      if (area && !allowed(u, area)) return sendErr(403, "This ward is not given to you.");
      const clientNo = String(rec.mapNo || "");
      for (const k of ["madeBy", "madeAt", "verifiedBy", "verifiedAt", "serial", "mapNo", "area"]) {
        delete rec[k];
      }
      if (old) {
        const prevRec = JSON.parse(old.rec || "{}");
        if (prevRec.madeByTitle !== undefined) rec.madeByTitle = prevRec.madeByTitle;
        if (prevRec.verifiedByTitle !== undefined) rec.verifiedByTitle = prevRec.verifiedByTitle;
        await env.DB.prepare("UPDATE maps SET rec = ? WHERE id = ?").bind(JSON.stringify(rec), id).run();
        const updated = await env.DB.prepare("SELECT * FROM maps WHERE id = ?").bind(id).first<MapRow>();
        return sendJson(mapRec(updated!));
      }

      const want = Number((clientNo.match(/(\d+)$/) || [])[1] || 0);
      rec.madeByTitle = u.designation || roleMaps.roles[u.role] || "";
      const now = Date.now();
      let inserted: MapRow | null = null;

      for (let attempt = 0; attempt < 5; attempt++) {
        let serial: number;
        if (attempt === 0 && want > 0) {
          const taken = await env.DB.prepare("SELECT 1 FROM maps WHERE serial = ?").bind(want).first();
          if (!taken) {
            serial = want;
          } else {
            const maxRow = await env.DB.prepare("SELECT COALESCE(MAX(serial), 0) AS mx FROM maps").first<{ mx: number }>();
            serial = Number(maxRow?.mx || 0) + 1;
          }
        } else {
          const maxRow = await env.DB.prepare("SELECT COALESCE(MAX(serial), 0) AS mx FROM maps").first<{ mx: number }>();
          serial = Number(maxRow?.mx || 0) + 1;
        }
        const baseNo = clientNo || `W${area.replace(/\D/g, "") || "0"}/${new Date().getFullYear()}/0000`;
        const mapNo = baseNo.replace(/\d+$/, String(serial).padStart(4, "0"));
        try {
          await env.DB.prepare(
            "INSERT INTO maps (id, serial, map_no, area, made_by, made_at, rec) VALUES (?, ?, ?, ?, ?, ?, ?)"
          )
            .bind(id, serial, mapNo, area, u.name, now, JSON.stringify(rec))
            .run();
          inserted = await env.DB.prepare("SELECT * FROM maps WHERE id = ?").bind(id).first<MapRow>();
          break;
        } catch (err) {
          if (attempt === 4 || !/UNIQUE/i.test(String(err))) throw err;
        }
      }
      queueAudit(ctx, env, req, u, "map-made", `${inserted!.map_no} · ${area} · khasra ${String(rec.khasraText || "")}`);
      return sendJson(mapRec(inserted!));
    }

    if (m === "DELETE") {
      if (!can(u, roleMaps, "delMap")) return sendErr(403, "You are not allowed to delete maps.");
      if (!old) return sendJson({ ok: true });
      if (!allowed(u, old.area || "")) return sendErr(403, "This ward is not given to you.");
      await env.DB.prepare("DELETE FROM maps WHERE id = ?").bind(id).run();
      if (old.has_pdf) {
        ctx.waitUntil(env.BUCKET.delete(`pdfs/${id}.pdf`).catch(() => {}));
      }
      queueAudit(ctx, env, req, u, "map-deleted", old.map_no || id);
      return sendJson({ ok: true });
    }
  }

  if ((mm = /^\/api\/pdf\/([A-Za-z0-9_-]{1,40})$/.exec(p))) {
    const id = mm[1];
    const rec = await env.DB.prepare("SELECT id, area, map_no, pdf_size FROM maps WHERE id = ?")
      .bind(id)
      .first<{ id: string; area: string; map_no: string; pdf_size: number }>();

    if (m === "PUT") {
      if (!can(u, roleMaps, "make")) return sendErr(403, "You are not allowed to make maps.");
      if (!rec || !allowed(u, rec.area || "")) return sendErr(404, "Map not found.");
      const buf = await req.arrayBuffer();
      if (buf.byteLength > 60_000_000) return sendErr(413, "Too large.");
      const head = new TextDecoder().decode(new Uint8Array(buf, 0, Math.min(5, buf.byteLength)));
      if (head !== "%PDF-") return sendErr(400, "Not a PDF.");

      const usage = await env.DB.prepare("SELECT COALESCE(SUM(pdf_size), 0) AS total FROM maps WHERE id <> ?")
        .bind(id)
        .first<{ total: number }>();
      if (Number(usage?.total || 0) + buf.byteLength > R2_PDF_LIMIT_BYTES) {
        return sendErr(400, "Free R2 PDF storage limit (9.5 GB) reached. Delete old maps or upgrade storage.");
      }

      await env.BUCKET.put(`pdfs/${id}.pdf`, buf, {
        httpMetadata: { contentType: "application/pdf" },
      });
      await env.DB.prepare("UPDATE maps SET has_pdf = 1, pdf_size = ? WHERE id = ?").bind(buf.byteLength, id).run();
      queueAudit(ctx, env, req, u, "pdf-saved", rec.map_no || id);
      return sendJson({ ok: true });
    }

    if (m === "GET") {
      if (!rec || !allowed(u, rec.area || "")) return sendErr(404, "Not found.");
      const obj = await env.BUCKET.get(`pdfs/${id}.pdf`);
      if (!obj) return sendErr(404, "The PDF of this map is not on the server.");
      const safeFile = (rec.map_no || id).replace(/[^A-Za-z0-9_-]/g, "-");
      return new Response(obj.body, {
        status: 200,
        headers: {
          ...SEC_HEADERS,
          "Content-Type": "application/pdf",
          "Content-Disposition": `attachment; filename="${safeFile}.pdf"`,
        },
      });
    }
  }

  /* ---------------------------------------------------------------- admin API */
  if (p.startsWith("/api/admin/")) {
    const isLog = /^\/api\/admin\/audit(\.csv)?$/.test(p);
    const isData = p.startsWith("/api/admin/gis") || p.startsWith("/api/admin/dc");
    if (isLog && !can(u, roleMaps, "audit")) return sendErr(403, "You are not allowed to see the activity record.");
    if (isData && !can(u, roleMaps, "data")) return sendErr(403, "You are not allowed to change the GIS data.");
    if (!isLog && !isData && p !== "/api/admin/meta" && !can(u, roleMaps, "users")) {
      return sendErr(403, "Admins only.");
    }

    if (p === "/api/admin/meta" && m === "GET") {
      const todayStart = new Date();
      todayStart.setUTCHours(0, 0, 0, 0);
      const [stRow, pdfStats, peopleRows, wards] = await Promise.all([
        env.DB.prepare(
          `SELECT
            (SELECT COUNT(*) FROM users WHERE disabled = 0) AS users,
            (SELECT COUNT(*) FROM maps) AS maps,
            (SELECT COUNT(*) FROM maps WHERE verified_by IS NOT NULL) AS verified,
            (SELECT COUNT(*) FROM maps WHERE made_at >= ?) AS today,
            (SELECT COUNT(DISTINCT area) FROM edits) AS edited`
        )
          .bind(todayStart.getTime())
          .first<{ users: number; maps: number; verified: number; today: number; edited: number }>(),
        env.DB.prepare("SELECT COUNT(*) AS pdfCount, COALESCE(SUM(pdf_size), 0) AS pdfBytes FROM maps WHERE has_pdf = 1")
          .first<{ pdfCount: number; pdfBytes: number }>(),
        env.DB.prepare("SELECT username, name, role, designation FROM users ORDER BY name").all<{
          username: string;
          name: string;
          role: string;
          designation: string;
        }>(),
        areaNames(env.DB),
      ]);
      return sendJson({
        roles: roleMaps.roles,
        wards,
        perms: PERMS,
        rolePerms: roleMaps.rolePerms,
        people: peopleRows.results || [],
        me: publicUser(u, roleMaps),
        stats: stRow || { users: 0, maps: 0, verified: 0, today: 0, edited: 0 },
        storage: {
          pdfCount: Number(pdfStats?.pdfCount || 0),
          pdfBytes: Number(pdfStats?.pdfBytes || 0),
          pdfLimitBytes: R2_PDF_LIMIT_BYTES,
        },
      });
    }

    if (p === "/api/admin/users" && m === "GET") {
      const [countsRes, usersRes] = await Promise.all([
        env.DB.prepare("SELECT made_by, COUNT(*) AS n FROM maps GROUP BY made_by").all<{ made_by: string; n: number }>(),
        env.DB.prepare("SELECT * FROM users ORDER BY created").all<UserRow>(),
      ]);
      const counts = new Map((countsRes.results || []).map((r) => [r.made_by, Number(r.n)]));
      return sendJson((usersRes.results || []).map((x) => publicUser(x, roleMaps, counts.get(x.name) || 0)));
    }

    if (p === "/api/admin/users" && m === "POST") {
      const b = await readJsonBody<{
        username?: string;
        name?: string;
        designation?: string;
        role?: string;
        password?: string;
        wards?: unknown;
        perms?: unknown;
      }>(req);
      const username = String(b.username || "").trim().toLowerCase();
      const name = String(b.name || "").trim();
      if (!name || !/^[a-z0-9._-]{3,32}$/.test(username)) {
        return sendErr(400, "Give a name and a user name (3-32 letters or numbers, no spaces).");
      }
      const exists = await env.DB.prepare("SELECT 1 FROM users WHERE username = ?").bind(username).first();
      if (exists) return sendErr(400, "This user name is taken.");
      if (!b.role || !roleMaps.roles[b.role]) return sendErr(400, "Choose a role.");
      const pe = pwProblem(b.password);
      if (pe) return sendErr(400, pe);
      const wards = await cleanWards(env.DB, b.role, b.wards);
      if (!wards.length) return sendErr(400, "Give at least one ward.");
      const perms = cleanPerms(b.role, b.perms, roleMaps);
      const id = crypto.randomUUID();
      const now = Date.now();
      const desig = String(b.designation || "").trim().slice(0, 80);
      const pwHash = await hashPassword(String(b.password));
      await env.DB.prepare(
        "INSERT INTO users (id, username, name, designation, role, wards, perms, pw, must_change, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)"
      )
        .bind(id, username, name, desig, b.role, JSON.stringify(wards), perms ? JSON.stringify(perms) : null, pwHash, now)
        .run();
      const created = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first<UserRow>();
      queueAudit(ctx, env, req, u, "user-added", `${username} (${roleMaps.roles[b.role]})`);
      return sendJson(publicUser(created!, roleMaps));
    }

    if ((mm = /^\/api\/admin\/users\/([0-9a-f-]{36})$/.exec(p)) && m === "PUT") {
      const targetId = mm[1];
      const t = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(targetId).first<UserRow>();
      if (!t) return sendErr(404, "No such user.");
      const b = await readJsonBody<{
        name?: string;
        designation?: string;
        role?: string;
        perms?: unknown;
        wards?: unknown;
        disabled?: boolean;
        password?: string;
      }>(req);
      let nextName = t.name;
      let nextDesig = t.designation;
      let nextRole = t.role;
      let nextPerms: string[] | null = t.perms != null ? parseJsonArray<string>(t.perms) : null;
      let nextWards = wardsOf(t);
      let nextDisabled = Boolean(t.disabled);
      let nextPw = t.pw;
      let nextMustChange = Boolean(t.must_change);
      let signOut = false;

      if (b.name != null) nextName = String(b.name).trim() || t.name;
      if (b.designation != null) nextDesig = String(b.designation).trim().slice(0, 80);
      if (b.role != null) {
        if (!roleMaps.roles[b.role]) return sendErr(400, "Unknown role.");
        if (t.id === u.id && b.role !== "admin") return sendErr(400, "You cannot take away your own Admin role.");
        nextRole = b.role;
      }
      if (b.perms !== undefined || b.role != null) {
        nextPerms = cleanPerms(nextRole, b.perms !== undefined ? b.perms : nextPerms, roleMaps);
      }
      if (b.wards != null) {
        const w = await cleanWards(env.DB, nextRole, b.wards);
        if (!w.length) return sendErr(400, "Give at least one ward.");
        nextWards = w;
      }
      if (nextRole === "admin") nextWards = ["*"];
      if (b.disabled != null) {
        if (t.id === u.id) return sendErr(400, "You cannot switch off your own account.");
        nextDisabled = Boolean(b.disabled);
        signOut = nextDisabled;
      }
      if (b.password) {
        const pe = pwProblem(b.password);
        if (pe) return sendErr(400, pe);
        nextPw = await hashPassword(b.password);
        nextMustChange = true;
        signOut = true;
      }

      if (t.role === "admin" && (nextRole !== "admin" || nextDisabled)) {
        const activeAdmins = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0 AND id <> ?"
        )
          .bind(t.id)
          .first<{ n: number }>();
        if (!Number(activeAdmins?.n || 0)) return sendErr(400, "At least one Admin must stay.");
      }

      const stmts: D1PreparedStatement[] = [
        env.DB.prepare(
          "UPDATE users SET name = ?, designation = ?, role = ?, perms = ?, wards = ?, disabled = ?, pw = ?, must_change = ? WHERE id = ?"
        ).bind(
          nextName,
          nextDesig,
          nextRole,
          nextPerms ? JSON.stringify(nextPerms) : null,
          JSON.stringify(nextWards),
          nextDisabled ? 1 : 0,
          nextPw,
          nextMustChange ? 1 : 0,
          t.id
        ),
      ];
      if (signOut) stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(t.id));
      await env.DB.batch(stmts);

      const updated = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(t.id).first<UserRow>();
      queueAudit(
        ctx,
        env,
        req,
        u,
        "user-changed",
        `${t.username} ${Object.keys(b).filter((k) => k !== "password").join(",")}${b.password ? ",password" : ""}`
      );
      return sendJson(publicUser(updated!, roleMaps));
    }

    if (p === "/api/admin/roles" && m === "GET") {
      const [countsRes, rolesRes] = await Promise.all([
        env.DB.prepare("SELECT role, COUNT(*) AS n FROM users GROUP BY role").all<{ role: string; n: number }>(),
        env.DB.prepare("SELECT key, name FROM roles ORDER BY sort, name").all<{ key: string; name: string }>(),
      ]);
      const counts = new Map((countsRes.results || []).map((r) => [r.role, Number(r.n)]));
      return sendJson(
        (rolesRes.results || []).map((r) => ({
          ...r,
          perms: roleMaps.rolePerms[r.key] || [],
          users: counts.get(r.key) || 0,
        }))
      );
    }

    if (p === "/api/admin/roles" && m === "POST") {
      const b = await readJsonBody<{ name?: string; perms?: unknown }>(req);
      const name = String(b.name || "").trim().slice(0, 60);
      if (!name) return sendErr(400, "Give the role a name.");
      if (Object.values(roleMaps.roles).some((x) => x.toLowerCase() === name.toLowerCase())) {
        return sendErr(400, "A role with this name is already there.");
      }
      let key = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "role";
      while (roleMaps.roles[key]) key += "-2";
      const perms = (Array.isArray(b.perms) ? b.perms : []).map(String).filter((x) => PERMS[x] && x !== "users");
      await env.DB.prepare("INSERT INTO roles (key, name, perms) VALUES (?, ?, ?)").bind(key, name, JSON.stringify(perms)).run();
      queueAudit(ctx, env, req, u, "role-added", name);
      return sendJson({ ok: true, key });
    }

    if ((mm = /^\/api\/admin\/roles\/([a-z0-9-]{1,64})$/.exec(p))) {
      const key = mm[1];
      if (!roleMaps.roles[key]) return sendErr(404, "No such role.");
      if (m === "PUT") {
        const b = await readJsonBody<{ name?: string; perms?: unknown }>(req);
        if (b.name != null && String(b.name).trim()) {
          await env.DB.prepare("UPDATE roles SET name = ? WHERE key = ?").bind(String(b.name).trim().slice(0, 60), key).run();
        }
        if (Array.isArray(b.perms) && key !== "admin") {
          const clean = b.perms.map(String).filter((x) => PERMS[x] && x !== "users");
          await env.DB.prepare("UPDATE roles SET perms = ? WHERE key = ?").bind(JSON.stringify(clean), key).run();
        }
        queueAudit(ctx, env, req, u, "role-changed", roleMaps.roles[key]);
        return sendJson({ ok: true });
      }
      if (m === "DELETE") {
        if (key === "admin") return sendErr(400, "The Admin role cannot be removed.");
        const used = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role = ?").bind(key).first<{ n: number }>();
        if (Number(used?.n || 0) > 0) {
          return sendErr(400, `${used!.n} user(s) have this role. Give them another role first.`);
        }
        const nm = roleMaps.roles[key];
        await env.DB.prepare("DELETE FROM roles WHERE key = ?").bind(key).run();
        queueAudit(ctx, env, req, u, "role-removed", nm);
        return sendJson({ ok: true });
      }
    }

    if (p === "/api/admin/audit" && m === "GET") {
      const { where, args } = auditWhere(url.searchParams);
      const off = Math.max(0, Number(url.searchParams.get("offset") || 0) || 0);
      const lim = Math.min(500, Math.max(1, Number(url.searchParams.get("limit") || 100) || 100));
      const editsActions = ACT_GROUP.edits.map(() => "?").join(",");
      const [tot, rows] = await Promise.all([
        env.DB.prepare(
          `SELECT
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN action = 'login' THEN 1 ELSE 0 END), 0) AS signin,
            COALESCE(SUM(CASE WHEN action = 'map-made' THEN 1 ELSE 0 END), 0) AS maps,
            COALESCE(SUM(CASE WHEN action IN (${editsActions}) THEN 1 ELSE 0 END), 0) AS edits,
            COALESCE(SUM(CASE WHEN action = 'login-failed' THEN 1 ELSE 0 END), 0) AS failed
           FROM audit ${where}`
        )
          .bind(...ACT_GROUP.edits, ...args)
          .first<{ total: number; signin: number; maps: number; edits: number; failed: number }>(),
        env.DB.prepare(`SELECT * FROM audit ${where} ORDER BY t DESC, id DESC LIMIT ? OFFSET ?`)
          .bind(...args, lim, off)
          .all<AuditDbRow>(),
      ]);
      return sendJson({
        total: Number(tot?.total || 0),
        rows: (rows.results || []).map(auditRow),
        sum: {
          signin: Number(tot?.signin || 0),
          maps: Number(tot?.maps || 0),
          edits: Number(tot?.edits || 0),
          failed: Number(tot?.failed || 0),
        },
      });
    }

    if (p === "/api/admin/audit.csv" && m === "GET") {
      const { where, args } = auditWhere(url.searchParams);
      const res = await env.DB.prepare(`SELECT * FROM audit ${where} ORDER BY t DESC LIMIT 50000`)
        .bind(...args)
        .all<AuditDbRow>();
      const rows = (res.results || []).map(auditRow);
      const cell = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
      const tz = env.TZ || "Asia/Karachi";
      const csv =
        "\uFEFFTime,User name,Name,Designation,Role,What,Detail,Computer (IP)\r\n" +
        rows
          .map((a) =>
            [
              new Date(a.t).toLocaleString("en-GB", { timeZone: tz }),
              a.user,
              a.name,
              a.desig,
              roleMaps.roles[a.role] || a.role,
              a.what,
              a.detail,
              a.ip,
            ]
              .map(cell)
              .join(",")
          )
          .join("\r\n");
      queueAudit(ctx, env, req, u, "log-exported", `${rows.length} lines`);
      return new Response(csv, {
        status: 200,
        headers: {
          ...SEC_HEADERS,
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="activity-${new Date().toISOString().slice(0, 10)}.csv"`,
        },
      });
    }

    if (p === "/api/admin/clear-edits" && m === "POST") {
      if (u.role !== "admin") return sendErr(403, "Admins only.");
      await env.DB.batch([env.DB.prepare("DELETE FROM edits"), env.DB.prepare("DELETE FROM shared_kv")]);
      queueAudit(ctx, env, req, u, "all-edits-cleared");
      return sendJson({ ok: true });
    }

    if (p === "/api/admin/gis" && m === "GET") {
      const [areasRes, linesRes, importsRes, dcRes] = await Promise.all([
        env.DB.prepare(
          "SELECT name, kind, tehsil, has_boundary, parcels_count AS parcels, roads_count AS roads FROM areas ORDER BY sort, name"
        ).all(),
        env.DB.prepare("SELECT cls, count AS n FROM road_lines ORDER BY cls").all(),
        env.DB.prepare("SELECT id, t, by_user AS by, what, area, features, note FROM data_imports ORDER BY t DESC LIMIT 50").all(),
        env.DB.prepare("SELECT kind, key FROM dc_rates").all<{ kind: string; key: string }>(),
      ]);
      return sendJson({
        areas: areasRes.results || [],
        lines: linesRes.results || [],
        imports: (importsRes.results || []).map((r: Record<string, unknown>) => ({
          ...r,
          t: new Date(Number(r.t || 0)).toISOString(),
        })),
        dcKeys: (dcRes.results || []).map((r) => `${r.kind}:${r.key}`),
        gdal: true,
      });
    }

    if (p === "/api/admin/gis/apply" && m === "POST") {
      const b = await readJsonBody<ImportPayload>(req, 25_000_000);
      const r = await applyGisImport(b, u.username, env);
      queueAudit(ctx, env, req, u, "data-import", `${b.what}: ${r.note}`);
      return sendJson(r);
    }

    if ((mm = /^\/api\/admin\/dc\/(w|m)\/([^/]{1,80})$/.exec(p))) {
      const kind = mm[1];
      const key = decodeURIComponent(mm[2]);
      if (m === "GET") {
        const row = await env.DB.prepare("SELECT data FROM dc_rates WHERE kind = ? AND key = ?")
          .bind(kind, key)
          .first<{ data: string }>();
        return sendJson(row ? JSON.parse(row.data) : { c: "", l: [] });
      }
      if (m === "PUT") {
        const b = await readJsonBody<{ c?: string; l?: unknown[] }>(req, 2_000_000);
        if (!b || !Array.isArray(b.l)) return sendErr(400, "Bad table.");
        const clean = { c: String(b.c || ""), l: b.l };
        const now = Date.now();
        await env.DB.batch([
          env.DB.prepare(
            "INSERT INTO dc_rates (kind, key, data) VALUES (?, ?, ?) ON CONFLICT(kind, key) DO UPDATE SET data = excluded.data"
          ).bind(kind, key, JSON.stringify(clean)),
          env.DB.prepare("INSERT OR REPLACE INTO settings (k, v) VALUES ('data_version', ?)").bind(JSON.stringify(now)),
        ]);
        await rebuildGisPack(env);
        queueAudit(ctx, env, req, u, "dc-changed", `${kind === "w" ? "Ward " : ""}${key}`);
        return sendJson({ ok: true });
      }
    }
  }

  return sendErr(404, "Not found.");
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    try {
      return await handleRequest(request, env, ctx);
    } catch (e) {
      if (e instanceof HttpError) {
        return sendErr(e.code, e.message);
      }
      const errObj = e as Error & { code?: number };
      if (errObj?.code && [400, 403, 404, 413].includes(errObj.code)) {
        return sendErr(errObj.code, errObj.message);
      }
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          path: new URL(request.url).pathname,
          error: errObj instanceof Error ? errObj.message : String(e),
        })
      );
      return sendErr(500, "Server error. Please try again.");
    }
  },
} satisfies ExportedHandler<Env>;
