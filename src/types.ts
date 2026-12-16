export interface Env {
  DB: D1Database;
  BUCKET: R2Bucket;
  ASSETS: Fetcher;
  SESSION_HOURS?: string;
  SETUP_CODE?: string;
  TZ?: string;
}

export interface UserRow {
  id: string;
  username: string;
  name: string;
  designation: string;
  role: string;
  wards: string;
  perms: string | null;
  pw: string;
  must_change: number;
  disabled: number;
  created: number;
  last_login: number | null;
}

export interface RoleRow {
  key: string;
  name: string;
  perms: string;
  sort: number;
}

export interface RoleMaps {
  roles: Record<string, string>;
  rolePerms: Record<string, string[]>;
}

export interface MapRow {
  id: string;
  serial: number | null;
  map_no: string | null;
  area: string | null;
  made_by: string | null;
  made_at: number;
  verified_by: string | null;
  verified_at: number | null;
  has_pdf: number;
  pdf_size: number;
  rec: string;
}
