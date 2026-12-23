-- Preprovision ybf_grant_writer NOLOGIN; apply once using a distinct owner.
BEGIN;
CREATE SCHEMA ybf_grants;
REVOKE ALL ON SCHEMA ybf_grants FROM PUBLIC;
CREATE TABLE ybf_grants.version (version integer PRIMARY KEY CHECK (version = 1));
INSERT INTO ybf_grants.version VALUES (1);
CREATE TABLE ybf_grants.grant_state (
 tenant bigint NOT NULL CHECK (tenant > 0),
 namespace text COLLATE "C" NOT NULL CHECK (octet_length(namespace) BETWEEN 1 AND 128),
 principal text COLLATE "C" NOT NULL CHECK (octet_length(principal) BETWEEN 1 AND 128),
 grant_id text COLLATE "C" NOT NULL CHECK (octet_length(grant_id) BETWEEN 1 AND 128),
 checkpoint bytea NOT NULL CHECK (octet_length(checkpoint) BETWEEN 1 AND 1024),
 envelope bytea NOT NULL CHECK (octet_length(envelope) <= 524288),
 PRIMARY KEY (tenant, namespace, principal, grant_id)
);
CREATE TABLE ybf_grants.receipt (
 tenant bigint NOT NULL,
 namespace text COLLATE "C" NOT NULL,
 principal text COLLATE "C" NOT NULL,
 grant_id text COLLATE "C" NOT NULL,
 mutation text COLLATE "C" NOT NULL CHECK (octet_length(mutation) BETWEEN 1 AND 128),
 digest bytea NOT NULL CHECK (octet_length(digest) = 32),
 PRIMARY KEY (tenant, namespace, principal, grant_id, mutation),
 FOREIGN KEY (tenant, namespace, principal, grant_id)
   REFERENCES ybf_grants.grant_state (tenant, namespace, principal, grant_id)
);
ALTER TABLE ybf_grants.grant_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_grants.grant_state FORCE ROW LEVEL SECURITY;
ALTER TABLE ybf_grants.receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_grants.receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY grant_scope ON ybf_grants.grant_state TO ybf_grant_writer
 USING (tenant::text=current_setting('ybf.grant_tenant',true) AND principal=current_setting('ybf.grant_principal',true) AND namespace=current_setting('ybf.grant_namespace',true));
CREATE POLICY receipt_scope ON ybf_grants.receipt TO ybf_grant_writer
 USING (tenant::text=current_setting('ybf.grant_tenant',true) AND principal=current_setting('ybf.grant_principal',true) AND namespace=current_setting('ybf.grant_namespace',true));
REVOKE ALL ON ALL TABLES IN SCHEMA ybf_grants FROM PUBLIC, ybf_grant_writer;
GRANT USAGE ON SCHEMA ybf_grants TO ybf_grant_writer;
GRANT SELECT ON ALL TABLES IN SCHEMA ybf_grants TO ybf_grant_writer;
GRANT INSERT ON ybf_grants.grant_state, ybf_grants.receipt TO ybf_grant_writer;
GRANT UPDATE(checkpoint,envelope) ON ybf_grants.grant_state TO ybf_grant_writer;
COMMIT;
