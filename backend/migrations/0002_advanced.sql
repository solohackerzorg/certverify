-- For databases created with the first CertVerify schema.
ALTER TABLE certificates ADD COLUMN course_code TEXT NOT NULL DEFAULT '';
ALTER TABLE certificates ADD COLUMN recipient_email TEXT NOT NULL DEFAULT '';
ALTER TABLE certificates ADD COLUMN expires TEXT;
ALTER TABLE certificates ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}';
ALTER TABLE certificates ADD COLUMN revoked_reason TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
 certificate_id TEXT, detail TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT(datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_certificates_issuer ON certificates(issuer);
CREATE INDEX IF NOT EXISTS idx_certificates_course ON certificates(course);
CREATE INDEX IF NOT EXISTS idx_certificates_expires ON certificates(expires);
CREATE INDEX IF NOT EXISTS idx_audit_certificate ON audit_logs(certificate_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
