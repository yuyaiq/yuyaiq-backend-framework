-- +goose Up
CREATE TABLE ybf_events.recovery_scope (
 login name NOT NULL,
 tenant bigint NOT NULL CHECK (tenant > 0),
 consumer text NOT NULL CHECK (length(consumer) BETWEEN 1 AND 128),
 PRIMARY KEY (login, tenant, consumer)
);
REVOKE ALL ON TABLE ybf_events.recovery_scope FROM PUBLIC;

-- '&outbox' is reserved for outbox recovery, not a consumer identifier.
-- +goose StatementBegin
CREATE FUNCTION ybf_events.recovery_allowed(t bigint, c text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog
AS $$
 SELECT ybf_events.allowed(t) AND EXISTS (
   SELECT 1 FROM ybf_events.recovery_scope s
   WHERE s.login=SESSION_USER AND s.tenant=t AND s.consumer=c)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ybf_events.recovery_allowed(bigint,text) FROM PUBLIC;

-- The operation has its own authority and only touches a quiescent terminal
-- record. A new fenced lease will be assigned by the ordinary relay.
CREATE TABLE ybf_events.outbox_recovery (
 tenant bigint NOT NULL CHECK (tenant>0), source text NOT NULL, id text NOT NULL,
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), requested_by name NOT NULL
);
REVOKE ALL ON TABLE ybf_events.outbox_recovery FROM PUBLIC;
CREATE INDEX ybf_event_terminal ON ybf_events.outbox (tenant, terminal, source, id)
 WHERE terminal IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION ybf_events.requeue_terminal(t bigint,s text, eid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
BEGIN
 IF NOT ybf_events.recovery_allowed(t,'&outbox') THEN
   RETURN false;
 END IF;
 UPDATE ybf_events.outbox
 SET terminal=NULL, reason=NULL, attempts=0, available=statement_timestamp()
 WHERE tenant=t AND source=s AND id=eid AND terminal IS NOT NULL
   AND published IS NULL AND fence IS NULL AND leased_until IS NULL;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO ybf_events.outbox_recovery(tenant,source,id,requested_by)
 VALUES(t,s,eid,SESSION_USER);
 RETURN true;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ybf_events.requeue_terminal(bigint,text,text) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION ybf_events.inspect_terminal(t bigint, n integer)
RETURNS TABLE(event_source text,event_id text,failure text,parked_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog
AS $$
 SELECT source,id,reason,terminal FROM ybf_events.outbox
 WHERE tenant=t AND terminal IS NOT NULL
 AND ybf_events.recovery_allowed(t,'&outbox')
 ORDER BY terminal,source,id LIMIT greatest(0,least(n,100))
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ybf_events.inspect_terminal(bigint,integer) FROM PUBLIC;

-- +goose Down
DROP FUNCTION ybf_events.inspect_terminal(bigint,integer);
DROP FUNCTION ybf_events.requeue_terminal(bigint,text,text);
DROP INDEX ybf_events.ybf_event_terminal;
DROP TABLE ybf_events.outbox_recovery;
DROP FUNCTION ybf_events.recovery_allowed(bigint,text);
DROP TABLE ybf_events.recovery_scope;
