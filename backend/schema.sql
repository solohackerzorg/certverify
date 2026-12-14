CREATE TABLE IF NOT EXISTS certificates (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  course     TEXT NOT NULL,
  issuer     TEXT NOT NULL,
  grade      TEXT NOT NULL DEFAULT '',
  issued     TEXT NOT NULL,
  token      TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'valid' CHECK (status IN ('valid', 'revoked')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates (status);
