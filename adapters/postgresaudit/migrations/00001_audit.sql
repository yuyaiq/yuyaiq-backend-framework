-- Apply once as the migration owner in the target application database.
-- Provision the two non-owner group roles separately; no credentials here.
BEGIN;
CREATE SCHEMA ybf_audit;
REVOKE ALL ON SCHEMA ybf_audit FROM PUBLIC;
CREATE TABLE ybf_audit.version (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 version integer NOT NULL CHECK (version = 1)
);
INSERT INTO ybf_audit.version(version) VALUES (1);

CREATE TABLE ybf_audit.evidence (
 tenant bigint NOT NULL CHECK (tenant >= 0),
 emitter text COLLATE "C" NOT NULL CHECK (length(emitter) BETWEEN 1 AND 80),
 event_id text COLLATE "C" NOT NULL CHECK (length(event_id) BETWEEN 1 AND 80),
 canonical bytea NOT NULL CHECK (octet_length(canonical) BETWEEN 1 AND 4096),
 digest bytea NOT NULL CHECK (octet_length(digest) = 32),
 atomic_mutation boolean NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, emitter, event_id)
);
ALTER TABLE ybf_audit.evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_audit.evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY scoped_select ON ybf_audit.evidence FOR SELECT TO ybf_audit_writer, ybf_audit_reader
 USING (tenant::text = current_setting('ybf.audit_tenant', true));
CREATE POLICY scoped_insert ON ybf_audit.evidence FOR INSERT TO ybf_audit_writer
 WITH CHECK (tenant::text = current_setting('ybf.audit_tenant', true));
REVOKE ALL ON ALL TABLES IN SCHEMA ybf_audit FROM PUBLIC, ybf_audit_writer, ybf_audit_reader;
GRANT USAGE ON SCHEMA ybf_audit TO ybf_audit_writer, ybf_audit_reader;
GRANT SELECT ON ybf_audit.version, ybf_audit.evidence TO ybf_audit_writer, ybf_audit_reader;
GRANT INSERT (tenant, emitter, event_id, canonical, digest, atomic_mutation) ON ybf_audit.evidence TO ybf_audit_writer;
COMMIT;
