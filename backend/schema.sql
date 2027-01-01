CREATE TABLE IF NOT EXISTS certificates (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, course TEXT NOT NULL, issuer TEXT NOT NULL,
 grade TEXT NOT NULL DEFAULT '', course_code TEXT NOT NULL DEFAULT '',
 recipient_email TEXT NOT NULL DEFAULT '', issued TEXT NOT NULL, expires TEXT,
 metadata TEXT NOT NULL DEFAULT '{}', token TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'valid' CHECK(status IN ('valid','revoked')),
 created_at TEXT NOT NULL DEFAULT(datetime('now')), revoked_at TEXT,
 revoked_reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
 certificate_id TEXT, detail TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT(datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_certificates_id_upper ON certificates(UPPER(id));
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);
CREATE INDEX IF NOT EXISTS idx_certificates_issuer ON certificates(issuer);
CREATE INDEX IF NOT EXISTS idx_certificates_course ON certificates(course);
CREATE INDEX IF NOT EXISTS idx_certificates_expires ON certificates(expires);
CREATE INDEX IF NOT EXISTS idx_audit_certificate ON audit_logs(certificate_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
