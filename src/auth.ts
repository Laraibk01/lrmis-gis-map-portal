import { timingSafeEqual } from "node:crypto";

const enc = new TextEncoder();

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function fromHex(hex: string): Uint8Array<ArrayBuffer> {
  const len = hex.length >> 1;
  const out = new Uint8Array(new ArrayBuffer(len));
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function randomHex(byteLength: number): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return toHex(buf);
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return toHex(new Uint8Array(digest));
}

export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  return timingSafeEqual(new Uint8Array(ha), new Uint8Array(hb));
}

export async function hashPassword(pw: string): Promise<string> {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const iterations = 100000;
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256
  );
  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}

export async function verifyPassword(pw: string, stored: string): Promise<boolean> {
  const parts = String(stored || "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = Number(parts[1]);
  const saltHex = parts[2];
  const hashHex = parts[3];
  if (!Number.isFinite(iterations) || iterations < 1000 || !/^[a-f0-9]+$/i.test(saltHex) || !/^[a-f0-9]+$/i.test(hashHex)) {
    return false;
  }
  const salt = fromHex(saltHex);
  const expected = fromHex(hashHex);
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    expected.length * 8
  );
  const actual = new Uint8Array(bits);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function pwProblem(pw: unknown): string {
  const s = String(pw ?? "");
  if (s.length < 8) return "Password must be at least 8 characters.";
  if (!/[A-Za-z]/.test(s) || !/\d/.test(s)) return "Password must have letters and numbers.";
  return "";
}

export function parseCookies(req: Request): Record<string, string> {
  const out: Record<string, string> = {};
  const raw = req.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

export function cookieAttributes(req: Request, maxAgeSeconds: number): string {
  const isHttps = new URL(req.url).protocol === "https:";
  return `Path=/; HttpOnly; SameSite=Strict${isHttps ? "; Secure" : ""}; Max-Age=${maxAgeSeconds}`;
}

export function ipOf(req: Request): string {
  return (
    req.headers.get("CF-Connecting-IP") ||
    String(req.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    ""
  );
}

const LOCK_WINDOW_MS = 600_000;
const LOCK_MAX_FAILS = 5;

export async function isLoginLocked(db: D1Database, key: string): Promise<boolean> {
  const row = await db
    .prepare("SELECT fails, last_fail FROM login_attempts WHERE k = ?")
    .bind(key)
    .first<{ fails: number; last_fail: number }>();
  if (!row) return false;
  return row.fails >= LOCK_MAX_FAILS && Date.now() - row.last_fail < LOCK_WINDOW_MS;
}

export async function recordLoginFailure(db: D1Database, key: string): Promise<void> {
  const now = Date.now();
  const row = await db
    .prepare("SELECT fails, last_fail FROM login_attempts WHERE k = ?")
    .bind(key)
    .first<{ fails: number; last_fail: number }>();
  const nextFails = row && now - row.last_fail < LOCK_WINDOW_MS ? row.fails + 1 : 1;
  await db
    .prepare(
      "INSERT INTO login_attempts (k, fails, last_fail) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET fails = excluded.fails, last_fail = excluded.last_fail"
    )
    .bind(key, nextFails, now)
    .run();
}

export async function clearLoginFailures(db: D1Database, key: string): Promise<void> {
  await db.prepare("DELETE FROM login_attempts WHERE k = ?").bind(key).run();
}
