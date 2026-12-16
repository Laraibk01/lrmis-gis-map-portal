-- LRMIS-GIS Map Portal (BLRMIS) - D1 SQLite Schema

CREATE TABLE IF NOT EXISTS roles (
  key   TEXT PRIMARY KEY,
  name  TEXT NOT NULL,
  perms TEXT NOT NULL DEFAULT '[]',
  sort  INTEGER NOT NULL DEFAULT 100
);

INSERT OR IGNORE INTO roles (key, name, perms, sort) VALUES
  ('admin',     'Admin',            '["make","edit","digitize","names","verify","delMap","audit","data","users"]', 0),
  ('operator',  'GIS Operator',     '["make","edit","digitize","names","delMap"]', 1),
  ('patwari',   'Patwari',          '["make"]', 2),
  ('tehsildar', 'Tehsildar',        '["verify"]', 3),
  ('registrar', 'Registrar Office', '["verify"]', 4);

CREATE TABLE IF NOT EXISTS users (
  id          TEXT PRIMARY KEY,
  username    TEXT UNIQUE NOT NULL,
  name        TEXT NOT NULL,
  designation TEXT NOT NULL DEFAULT '',
  role        TEXT NOT NULL REFERENCES roles(key),
  wards       TEXT NOT NULL DEFAULT '[]',
  perms       TEXT,
  pw          TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 0,
  disabled    INTEGER NOT NULL DEFAULT 0,
  created     INTEGER NOT NULL,
  last_login  INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS login_attempts (
  k         TEXT PRIMARY KEY,
  fails     INTEGER NOT NULL DEFAULT 0,
  last_fail INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  t        INTEGER NOT NULL,
  username TEXT,
  name     TEXT,
  role     TEXT,
  desig    TEXT,
  action   TEXT NOT NULL,
  detail   TEXT,
  ip       TEXT
);
CREATE INDEX IF NOT EXISTS audit_t      ON audit(t DESC, id DESC);
CREATE INDEX IF NOT EXISTS audit_user   ON audit(username);
CREATE INDEX IF NOT EXISTS audit_action ON audit(action);

CREATE TABLE IF NOT EXISTS maps (
  id          TEXT PRIMARY KEY,
  serial      INTEGER UNIQUE,
  map_no      TEXT,
  area        TEXT,
  made_by     TEXT,
  made_at     INTEGER NOT NULL,
  verified_by TEXT,
  verified_at INTEGER,
  has_pdf     INTEGER NOT NULL DEFAULT 0,
  pdf_size    INTEGER NOT NULL DEFAULT 0,
  rec         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS maps_area    ON maps(area);
CREATE INDEX IF NOT EXISTS maps_made_at ON maps(made_at DESC);

CREATE TABLE IF NOT EXISTS edits (
  id      TEXT PRIMARY KEY,
  area    TEXT,
  meta    TEXT NOT NULL,
  data    TEXT NOT NULL,
  by_user TEXT,
  at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS edits_area ON edits(area);

CREATE TABLE IF NOT EXISTS shared_kv (
  k     TEXT NOT NULL,
  entry TEXT NOT NULL,
  v     TEXT,
  PRIMARY KEY (k, entry)
);

CREATE TABLE IF NOT EXISTS areas (
  name          TEXT PRIMARY KEY,
  kind          TEXT NOT NULL DEFAULT 'Ward',
  tehsil        TEXT NOT NULL DEFAULT 'Quetta City',
  district      TEXT NOT NULL DEFAULT 'Quetta',
  has_boundary  INTEGER NOT NULL DEFAULT 0,
  parcels_count INTEGER NOT NULL DEFAULT 0,
  roads_count   INTEGER NOT NULL DEFAULT 0,
  sort          INTEGER NOT NULL DEFAULT 1000,
  pack_json     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS areas_sort ON areas(sort, name);

CREATE TABLE IF NOT EXISTS road_lines (
  cls       INTEGER PRIMARY KEY,
  count     INTEGER NOT NULL DEFAULT 0,
  pack_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dc_rates (
  kind TEXT NOT NULL,
  key  TEXT NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (kind, key)
);

CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS data_imports (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  t        INTEGER NOT NULL,
  by_user  TEXT,
  what     TEXT,
  area     TEXT,
  features INTEGER,
  note     TEXT
);
