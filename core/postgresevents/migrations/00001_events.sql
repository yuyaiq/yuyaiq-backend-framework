-- +goose Up
CREATE SCHEMA ybf_events;
REVOKE ALL ON SCHEMA ybf_events FROM PUBLIC;

-- Provisioned by the deployment owner, not an application role. Bind a
-- workload login to its allowed tenant(s); the transaction GUC is not authority.
CREATE TABLE ybf_events.scope (
 login name NOT NULL, tenant bigint NOT NULL CHECK (tenant > 0),
 PRIMARY KEY(login, tenant)
);
-- +goose StatementBegin
CREATE FUNCTION ybf_events.allowed(target bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
 SELECT target::text = current_setting('ybf.event_tenant', true)
 AND EXISTS (SELECT 1 FROM ybf_events.scope
             WHERE login = SESSION_USER AND tenant = target)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ybf_events.allowed(bigint) FROM PUBLIC;

CREATE TABLE ybf_events.quota (
 tenant bigint PRIMARY KEY CHECK (tenant > 0),
 max_events bigint NOT NULL CHECK (max_events > 0),
 max_bytes bigint NOT NULL CHECK (max_bytes > 0),
 used_events bigint NOT NULL DEFAULT 0 CHECK (used_events BETWEEN 0 AND max_events),
 used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes BETWEEN 0 AND max_bytes)
);

CREATE TABLE ybf_events.outbox (
 tenant bigint NOT NULL REFERENCES ybf_events.quota(tenant), source text NOT NULL, id text NOT NULL,
 wire bytea NOT NULL CHECK (octet_length(wire) BETWEEN 1 AND 73728),
 created timestamptz NOT NULL DEFAULT statement_timestamp(),
 available timestamptz NOT NULL DEFAULT statement_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
 fence uuid, leased_until timestamptz,
 published timestamptz, terminal timestamptz,
 reason text CHECK (reason IN ('transient','ambiguous','permanent','exhausted')),
 PRIMARY KEY(tenant, source, id),
 CHECK ((fence IS NULL) = (leased_until IS NULL)),
 CHECK (published IS NULL OR terminal IS NULL)
);
CREATE INDEX ybf_event_ready ON ybf_events.outbox (tenant, available, created)
 WHERE published IS NULL AND terminal IS NULL;
CREATE INDEX ybf_event_published ON ybf_events.outbox (tenant, published) WHERE published IS NOT NULL;

CREATE TABLE ybf_events.inbox (
 tenant bigint NOT NULL CHECK (tenant > 0), consumer text NOT NULL, source text NOT NULL, id text NOT NULL,
 digest bytea NOT NULL CHECK (octet_length(digest)=32),
 processed timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY (tenant, consumer, source, id)
);

-- Broker's durable stream location identifies an undeliverable envelope even
-- if it has no valid ID. No payload is stored here; inspect/replay via a
-- privileged operator while the broker record still exists.
CREATE TABLE ybf_events.terminal (
 tenant bigint NOT NULL CHECK (tenant > 0), consumer text NOT NULL, transport_ref text NOT NULL,
 reason text NOT NULL CHECK (reason IN ('invalid','forbidden','permanent','exhausted')),
 parked timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant, consumer, transport_ref)
);

ALTER TABLE ybf_events.quota ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_events.quota FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON ybf_events.quota USING (ybf_events.allowed(tenant)) WITH CHECK (ybf_events.allowed(tenant));
ALTER TABLE ybf_events.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_events.outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON ybf_events.outbox USING (ybf_events.allowed(tenant)) WITH CHECK (ybf_events.allowed(tenant));
ALTER TABLE ybf_events.inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_events.inbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON ybf_events.inbox USING (ybf_events.allowed(tenant)) WITH CHECK (ybf_events.allowed(tenant));
ALTER TABLE ybf_events.terminal ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_events.terminal FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON ybf_events.terminal USING (ybf_events.allowed(tenant)) WITH CHECK (ybf_events.allowed(tenant));

-- +goose Down
DROP TABLE ybf_events.terminal, ybf_events.inbox, ybf_events.outbox, ybf_events.quota;
DROP FUNCTION ybf_events.allowed(bigint);
DROP TABLE ybf_events.scope;
DROP SCHEMA ybf_events;
