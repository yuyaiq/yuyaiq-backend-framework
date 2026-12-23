-- +goose Up
CREATE SCHEMA ybf_jobs;
REVOKE ALL ON SCHEMA ybf_jobs FROM PUBLIC;

-- Installation runs as a trusted migration administrator; this role never logs in.
-- It is cluster-wide and is deliberately not dropped by a database-local rollback.
-- +goose StatementBegin
DO $$
DECLARE r pg_catalog.pg_roles%ROWTYPE;
BEGIN
 PERFORM pg_catalog.pg_advisory_xact_lock(596356978231);
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='ybf_jobs_internal') THEN
  CREATE ROLE ybf_jobs_internal NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION NOINHERIT;
 END IF;
 SELECT * INTO STRICT r FROM pg_catalog.pg_roles WHERE rolname='ybf_jobs_internal';
 IF r.rolcanlogin OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolinherit
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE roleid=r.oid OR member=r.oid) THEN
  RAISE EXCEPTION 'ybf_jobs_internal must be a dedicated non-login role without memberships';
 END IF;
END
$$;
-- +goose StatementEnd
GRANT USAGE ON SCHEMA ybf_jobs TO ybf_jobs_internal;

CREATE TABLE ybf_jobs.access (
    login name NOT NULL, tenant bigint NOT NULL CHECK (tenant > 0),
    capability text NOT NULL CHECK (capability IN ('enqueue','inspect','work','recover')),
    PRIMARY KEY(login, tenant, capability)
);
-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.allowed(t bigint, caps text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
 SELECT t::text = current_setting('ybf.job_tenant', true) AND EXISTS (
     SELECT 1 FROM ybf_jobs.access
     WHERE login = SESSION_USER AND tenant = t AND capability = ANY(caps)
 )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ybf_jobs.allowed(bigint,text[]) FROM PUBLIC;

CREATE TABLE ybf_jobs.quota (
    tenant bigint PRIMARY KEY CHECK (tenant > 0),
    max_rows integer NOT NULL CHECK (max_rows > 0),
    used_rows integer NOT NULL DEFAULT 0 CHECK (used_rows BETWEEN 0 AND max_rows)
);
CREATE TABLE ybf_jobs.job (
    tenant bigint NOT NULL REFERENCES ybf_jobs.quota(tenant), id text NOT NULL,
    kind text NOT NULL, version integer NOT NULL CHECK (version > 0),
    mode text NOT NULL CHECK (mode IN ('local','idempotent','unsafe')),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 16384),
    identity_hash bytea NOT NULL CHECK (octet_length(identity_hash)=32),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','succeeded','dead','uncertain','cancelled','resolved')),
    reason text NOT NULL DEFAULT '' CHECK (reason IN ('','transient','permanent','exhausted','deadline','ambiguous','cancelled','confirmed_effect','confirmed_no_effect')),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    available_at timestamptz NOT NULL, deadline timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND max_attempts),
    max_attempts integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 20),
    fence bigint NOT NULL DEFAULT 0 CHECK (fence >= 0), lease_until timestamptz, lease_key uuid,
    finished_at timestamptz,
    recoveries integer NOT NULL DEFAULT 0 CHECK (recoveries BETWEEN 0 AND 10),
    PRIMARY KEY(tenant,id),
    CHECK ((state = 'running') = (lease_until IS NOT NULL)),
    CHECK ((state = 'running') = (lease_key IS NOT NULL)),
    CHECK (isfinite(deadline) AND isfinite(available_at)),
    CHECK ((state IN ('succeeded','dead','uncertain','cancelled','resolved')) = (finished_at IS NOT NULL)),
    CHECK (octet_length(kind) BETWEEN 1 AND 64 AND octet_length(id) BETWEEN 1 AND 128)
);
CREATE INDEX job_due ON ybf_jobs.job(tenant,available_at,id) WHERE state='queued';
CREATE INDEX job_lease ON ybf_jobs.job(tenant,lease_until,id) WHERE state='running';
CREATE INDEX job_retention ON ybf_jobs.job(tenant,finished_at,id) WHERE state IN ('succeeded','cancelled');

CREATE TABLE ybf_jobs.recovery (
    tenant bigint NOT NULL, id text NOT NULL, generation integer NOT NULL,
    actor name NOT NULL DEFAULT SESSION_USER, created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    action text NOT NULL DEFAULT 'requeue' CHECK (action IN ('requeue','confirmed_effect','confirmed_no_effect','cancel')),
    PRIMARY KEY(tenant,id,generation),
    FOREIGN KEY(tenant,id) REFERENCES ybf_jobs.job(tenant,id) ON DELETE CASCADE
);

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.account() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  UPDATE ybf_jobs.quota SET used_rows=used_rows+1 WHERE tenant=NEW.tenant AND used_rows<max_rows;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='YJ001', MESSAGE='job quota unavailable'; END IF;
 ELSE
  UPDATE ybf_jobs.quota SET used_rows=used_rows-1 WHERE tenant=OLD.tenant;
 END IF;
 RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ybf_jobs.account() FROM PUBLIC;
CREATE TRIGGER account_jobs AFTER INSERT OR DELETE ON ybf_jobs.job
FOR EACH ROW EXECUTE FUNCTION ybf_jobs.account();

ALTER TABLE ybf_jobs.job ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_jobs.job FORCE ROW LEVEL SECURITY;
-- Ordinary roles can only append an initial job and inspect granted columns.
CREATE POLICY job_read ON ybf_jobs.job FOR SELECT USING (ybf_jobs.allowed(tenant, ARRAY['enqueue','inspect']));
CREATE POLICY job_insert ON ybf_jobs.job FOR INSERT WITH CHECK (
 ybf_jobs.allowed(tenant, ARRAY['enqueue']) AND state='queued' AND reason='' AND attempts=0 AND fence=0
 AND recoveries=0 AND created_at=statement_timestamp() AND deadline>GREATEST(statement_timestamp(),available_at)
);
CREATE POLICY internal_read ON ybf_jobs.job FOR SELECT TO ybf_jobs_internal
 USING (ybf_jobs.allowed(tenant, ARRAY['work','recover']));
CREATE POLICY internal_update ON ybf_jobs.job FOR UPDATE TO ybf_jobs_internal
 USING (ybf_jobs.allowed(tenant, ARRAY['work','recover']))
 WITH CHECK (ybf_jobs.allowed(tenant, ARRAY['work','recover']));
CREATE POLICY internal_prune ON ybf_jobs.job FOR DELETE TO ybf_jobs_internal USING (
 ybf_jobs.allowed(tenant, ARRAY['recover']) AND state IN ('succeeded','cancelled')
 AND finished_at<statement_timestamp()-interval '7 days'
);
ALTER TABLE ybf_jobs.recovery ENABLE ROW LEVEL SECURITY;
ALTER TABLE ybf_jobs.recovery FORCE ROW LEVEL SECURITY;
CREATE POLICY recover_read ON ybf_jobs.recovery FOR SELECT USING (ybf_jobs.allowed(tenant, ARRAY['recover']));
CREATE POLICY internal_audit ON ybf_jobs.recovery FOR INSERT TO ybf_jobs_internal
 WITH CHECK (ybf_jobs.allowed(tenant, ARRAY['recover']) AND actor=SESSION_USER);

GRANT SELECT ON ybf_jobs.access TO ybf_jobs_internal;
GRANT SELECT(tenant,used_rows,max_rows), UPDATE(used_rows) ON ybf_jobs.quota TO ybf_jobs_internal;
GRANT SELECT, DELETE ON ybf_jobs.job TO ybf_jobs_internal;
GRANT UPDATE(state,reason,attempts,fence,lease_until,lease_key,available_at,finished_at,recoveries,deadline)
 ON ybf_jobs.job TO ybf_jobs_internal;
GRANT SELECT, INSERT(tenant,id,generation,action) ON ybf_jobs.recovery TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.allowed(bigint,text[]) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.account() OWNER TO ybf_jobs_internal;

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.take_job(t bigint, lease_ms bigint, retry_ms bigint)
RETURNS TABLE (job_id text, kind text, version integer, mode text, payload bytea,
 attempts integer, max_attempts integer, fence bigint, lease_key text, lease_until timestamptz,
 deadline timestamptz, state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF ybf_jobs.allowed(t, ARRAY['work']) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
 IF lease_ms IS NULL OR lease_ms NOT BETWEEN 1 AND 600000 OR retry_ms IS NULL
    OR retry_ms NOT BETWEEN 1 AND 3600000 THEN RAISE invalid_parameter_value; END IF;
 WITH expired AS (
  SELECT j.id FROM ybf_jobs.job j WHERE j.tenant=t AND j.state='running' AND j.lease_until<=statement_timestamp()
  ORDER BY j.lease_until,j.id LIMIT 1 FOR UPDATE SKIP LOCKED
 ) UPDATE ybf_jobs.job j SET
   state=CASE WHEN j.mode='unsafe' THEN 'uncertain' WHEN j.attempts>=j.max_attempts OR j.deadline<=statement_timestamp() THEN 'dead' ELSE 'queued' END,
   reason=CASE WHEN j.mode='unsafe' THEN 'ambiguous' WHEN j.deadline<=statement_timestamp() THEN 'deadline' WHEN j.attempts>=j.max_attempts THEN 'exhausted' ELSE 'transient' END,
   lease_until=NULL,lease_key=NULL,fence=j.fence+1,available_at=statement_timestamp()+retry_ms*interval '1 millisecond',
   finished_at=CASE WHEN j.mode='unsafe' OR j.attempts>=j.max_attempts OR j.deadline<=statement_timestamp() THEN statement_timestamp() END
 FROM expired WHERE j.tenant=t AND j.id=expired.id;
 IF FOUND THEN
  state:='reaped'; RETURN NEXT; RETURN;
 END IF;

 RETURN QUERY
 WITH due AS (
  SELECT j.id FROM ybf_jobs.job j WHERE j.tenant=t AND j.state='queued' AND j.available_at<=statement_timestamp()
  ORDER BY j.available_at,j.id LIMIT 1 FOR UPDATE SKIP LOCKED
 ) UPDATE ybf_jobs.job j SET
   state=CASE WHEN j.deadline<=statement_timestamp() OR j.attempts>=j.max_attempts THEN 'dead' ELSE 'running' END,
   reason=CASE WHEN j.deadline<=statement_timestamp() THEN 'deadline' WHEN j.attempts>=j.max_attempts THEN 'exhausted' ELSE '' END,
   finished_at=CASE WHEN j.deadline<=statement_timestamp() OR j.attempts>=j.max_attempts THEN statement_timestamp() END,
   attempts=j.attempts+CASE WHEN j.deadline>statement_timestamp() AND j.attempts<j.max_attempts THEN 1 ELSE 0 END,
   fence=j.fence+1,
   lease_key=CASE WHEN j.deadline>statement_timestamp() AND j.attempts<j.max_attempts THEN gen_random_uuid() END,
   lease_until=CASE WHEN j.deadline>statement_timestamp() AND j.attempts<j.max_attempts THEN statement_timestamp()+lease_ms*interval '1 millisecond' END
 FROM due WHERE j.tenant=t AND j.id=due.id
 RETURNING j.id,j.kind,j.version,j.mode,j.payload,j.attempts,j.max_attempts,j.fence,j.lease_key::text,j.lease_until,j.deadline,j.state;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.lock_job(t bigint, job_id text, expected_fence bigint, claim_key uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE l timestamptz; d timestamptz;
BEGIN
 IF ybf_jobs.allowed(t, ARRAY['work']) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
 SELECT j.lease_until,j.deadline INTO l,d FROM ybf_jobs.job j
 WHERE j.tenant=t AND j.id=job_id AND j.state='running' AND j.fence=expected_fence AND j.lease_key=claim_key FOR UPDATE;
 RETURN FOUND AND l>clock_timestamp() AND d>clock_timestamp();
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.complete_job(t bigint, job_id text, expected_fence bigint, claim_key uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF ybf_jobs.lock_job(t,job_id,expected_fence,claim_key) IS NOT TRUE THEN RETURN false; END IF;
 UPDATE ybf_jobs.job j SET state='succeeded',reason='',finished_at=clock_timestamp(),lease_until=NULL,lease_key=NULL
 WHERE j.tenant=t AND j.id=job_id AND j.deadline>clock_timestamp() AND j.lease_until>clock_timestamp();
 RETURN FOUND;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.fail_job(t bigint, job_id text, expected_fence bigint, claim_key uuid, permanent boolean, delay_ms bigint)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE old ybf_jobs.job%ROWTYPE; at_time timestamptz; due timestamptz; next_state text; why text;
BEGIN
 IF ybf_jobs.allowed(t, ARRAY['work']) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
 IF permanent IS NULL OR delay_ms IS NULL OR delay_ms NOT BETWEEN 1 AND 3600000 THEN RAISE invalid_parameter_value; END IF;
 SELECT j.* INTO old FROM ybf_jobs.job j WHERE j.tenant=t AND j.id=job_id AND j.state='running'
   AND j.fence=expected_fence AND j.lease_key=claim_key FOR UPDATE;
 at_time:=clock_timestamp();
 IF NOT FOUND OR old.lease_until<=at_time THEN RETURN NULL; END IF;
 due:=at_time+delay_ms*interval '1 millisecond';
 IF old.mode='unsafe' THEN next_state:='uncertain'; why:='ambiguous';
 ELSIF permanent THEN next_state:='dead'; why:='permanent';
 ELSIF due>=old.deadline THEN next_state:='dead'; why:='deadline';
 ELSIF old.attempts>=old.max_attempts THEN next_state:='dead'; why:='exhausted';
 ELSE next_state:='queued'; why:='transient';
 END IF;
 UPDATE ybf_jobs.job j SET state=next_state,reason=why,lease_until=NULL,lease_key=NULL,
  available_at=CASE WHEN next_state='queued' THEN due ELSE j.available_at END,
  finished_at=CASE WHEN next_state<>'queued' THEN at_time END
 WHERE j.tenant=t AND j.id=job_id;
 RETURN next_state;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.requeue_dead(t bigint, job_id text, generation integer, new_deadline timestamptz)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF ybf_jobs.allowed(t, ARRAY['recover']) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
 IF generation IS NULL OR generation NOT BETWEEN 0 AND 9 OR new_deadline IS NULL
   OR NOT isfinite(new_deadline) THEN RAISE invalid_parameter_value; END IF;
 WITH bumped AS (
  UPDATE ybf_jobs.job j SET state='queued',reason='',deadline=new_deadline,available_at=clock_timestamp(),
     attempts=0,recoveries=j.recoveries+1,fence=j.fence+1,finished_at=NULL
  WHERE j.tenant=t AND j.id=job_id AND j.state='dead' AND j.mode<>'unsafe' AND j.recoveries=generation
    AND new_deadline>clock_timestamp()
  RETURNING j.tenant,j.id,j.recoveries
 ) INSERT INTO ybf_jobs.recovery(tenant,id,generation,action) SELECT bumped.tenant,bumped.id,bumped.recoveries,'requeue' FROM bumped;
 IF FOUND THEN RETURN 'changed'; END IF;
 IF EXISTS (
  SELECT 1 FROM ybf_jobs.recovery a WHERE a.tenant=t AND a.id=job_id AND a.generation=requeue_dead.generation+1 AND a.action='requeue'
 ) THEN RETURN 'already'; END IF;
 RETURN 'conflict';
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.cancel_queued(t bigint, job_id text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF ybf_jobs.allowed(t, ARRAY['recover']) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
 WITH cancelled AS (
  UPDATE ybf_jobs.job j SET state='cancelled',reason='cancelled',finished_at=clock_timestamp()
  WHERE j.tenant=t AND j.id=job_id AND j.state='queued' AND j.attempts=0 RETURNING j.tenant,j.id,j.recoveries
 ) INSERT INTO ybf_jobs.recovery(tenant,id,generation,action) SELECT tenant,id,recoveries+1,'cancel' FROM cancelled;
 RETURN FOUND;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.resolve_uncertain(t bigint, job_id text, confirmed boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE why text;
BEGIN
 IF ybf_jobs.allowed(t, ARRAY['recover']) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
 IF confirmed IS NULL THEN RAISE invalid_parameter_value; END IF;
 why:=CASE WHEN confirmed THEN 'confirmed_effect' ELSE 'confirmed_no_effect' END;
 WITH decided AS (
  UPDATE ybf_jobs.job j SET state='resolved',reason=why,finished_at=clock_timestamp()
  WHERE j.tenant=t AND j.id=job_id AND j.state='uncertain' RETURNING j.tenant,j.id,j.recoveries
 ) INSERT INTO ybf_jobs.recovery(tenant,id,generation,action) SELECT tenant,id,recoveries+1,why FROM decided;
 IF FOUND THEN RETURN true; END IF;
 RETURN EXISTS (SELECT 1 FROM ybf_jobs.job j WHERE j.tenant=t AND j.id=job_id AND j.state='resolved' AND j.reason=why);
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ybf_jobs.prune_jobs(t bigint, cutoff timestamptz, batch integer)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE n bigint;
BEGIN
 IF ybf_jobs.allowed(t, ARRAY['recover']) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
 IF cutoff IS NULL OR NOT isfinite(cutoff) OR batch IS NULL OR batch NOT BETWEEN 1 AND 1000 THEN RAISE invalid_parameter_value; END IF;
 WITH victims AS (
   SELECT j.id FROM ybf_jobs.job j WHERE j.tenant=t AND j.state IN ('succeeded','cancelled')
    AND j.finished_at<LEAST(cutoff,statement_timestamp()-interval '7 days')
   ORDER BY j.finished_at,j.id LIMIT batch FOR UPDATE SKIP LOCKED
 ) DELETE FROM ybf_jobs.job j USING victims WHERE j.tenant=t AND j.id=victims.id;
 GET DIAGNOSTICS n=ROW_COUNT;
 RETURN n;
END
$$;
-- +goose StatementEnd

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA ybf_jobs FROM PUBLIC;
ALTER FUNCTION ybf_jobs.take_job(bigint,bigint,bigint) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.lock_job(bigint,text,bigint,uuid) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.complete_job(bigint,text,bigint,uuid) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.fail_job(bigint,text,bigint,uuid,boolean,bigint) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.requeue_dead(bigint,text,integer,timestamptz) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.cancel_queued(bigint,text) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.resolve_uncertain(bigint,text,boolean) OWNER TO ybf_jobs_internal;
ALTER FUNCTION ybf_jobs.prune_jobs(bigint,timestamptz,integer) OWNER TO ybf_jobs_internal;

-- +goose Down
DROP SCHEMA ybf_jobs CASCADE;
