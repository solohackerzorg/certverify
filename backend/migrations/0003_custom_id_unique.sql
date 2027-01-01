-- CertVerify 1.4.0: custom certificate IDs are case-insensitive, so the
-- database must reject a second ID that differs only by letter case.
-- If this fails, the database already holds case-duplicate IDs; rename or
-- revoke the duplicates first, then apply this migration again.
CREATE UNIQUE INDEX IF NOT EXISTS idx_certificates_id_upper ON certificates(UPPER(id));
