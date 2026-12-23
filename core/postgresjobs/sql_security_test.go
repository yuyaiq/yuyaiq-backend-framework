package postgresjobs

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSQLTransitionPrivileges(t *testing.T) {
	admin, fixture := setup(t)
	ctx := t.Context()
	const setupLogins = `
 CREATE ROLE sql_work LOGIN;
 CREATE ROLE sql_recover LOGIN;
 CREATE ROLE sql_enqueue LOGIN;
 CREATE ROLE sql_inspect LOGIN;
 CREATE ROLE sql_public LOGIN;
 ALTER ROLE d4lab LOGIN;
 GRANT USAGE ON SCHEMA ybf_jobs TO sql_work,sql_recover,sql_enqueue,sql_inspect,sql_public;
 GRANT EXECUTE ON FUNCTION ybf_jobs.allowed(bigint,text[]) TO sql_work,sql_recover,sql_enqueue,sql_inspect;
 INSERT INTO ybf_jobs.access VALUES ('sql_work',1,'work'),('sql_recover',1,'recover'),('sql_enqueue',1,'enqueue'),('sql_inspect',1,'inspect');
 GRANT EXECUTE ON FUNCTION ybf_jobs.take_job(bigint,bigint,bigint),ybf_jobs.lock_job(bigint,text,bigint,uuid),
   ybf_jobs.complete_job(bigint,text,bigint,uuid),ybf_jobs.fail_job(bigint,text,bigint,uuid,boolean,bigint) TO sql_work;
 GRANT EXECUTE ON FUNCTION ybf_jobs.requeue_dead(bigint,text,integer,timestamptz),ybf_jobs.cancel_queued(bigint,text),
   ybf_jobs.resolve_uncertain(bigint,text,boolean),ybf_jobs.prune_jobs(bigint,timestamptz,integer) TO sql_recover;
 GRANT SELECT ON ybf_jobs.recovery TO sql_recover;
 GRANT SELECT(tenant,id,state,reason) ON ybf_jobs.job TO sql_inspect;
 GRANT INSERT(tenant,id,kind,version,mode,payload,identity_hash,available_at,deadline,max_attempts),
   SELECT(tenant,id,identity_hash) ON ybf_jobs.job TO sql_enqueue;
 `
	if _, err := admin.Exec(ctx, setupLogins); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, e := admin.Exec(context.Background(), `DROP OWNED BY sql_work,sql_recover,sql_enqueue,sql_inspect,sql_public;
			DROP ROLE sql_work,sql_recover,sql_enqueue,sql_inspect,sql_public`)
		if e != nil {
			t.Error(e)
		}
	})
	login := func(role string) *pgx.Conn {
		t.Helper()
		cfg, err := pgx.ParseConfig(os.Getenv("YBF_D4_DISPOSABLE_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.User, cfg.Password = role, ""
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close(context.Background()) })
		mustSQL(t, c, "SELECT set_config('ybf.job_tenant','1',false)")
		var session, current string
		if e := c.QueryRow(ctx, "SELECT SESSION_USER,CURRENT_USER").Scan(&session, &current); e != nil || session != role || current != role {
			t.Fatalf("login mismatch: %s %s %v", session, current, e)
		}
		return c
	}
	w, r, enq, ins, public, combo := login("sql_work"), login("sql_recover"), login("sql_enqueue"),
		login("sql_inspect"), login("sql_public"), login("d4lab")
	s, err := New(fixture, time.Second, definition(effect))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"local", "dead", "unsafe", "to-cancel"} {
		if _, e := s.Enqueue(trusted(1), req(id)); e != nil {
			t.Fatal(e)
		}
	}
	// Privileged fixture setup of starting states; no ordinary login can write them.
	mustSQL(t, admin, `UPDATE ybf_jobs.job SET state='dead',reason='exhausted',attempts=max_attempts,finished_at=clock_timestamp() WHERE id='dead';
	  UPDATE ybf_jobs.job SET state='uncertain',mode='unsafe',reason='ambiguous',attempts=1,finished_at=clock_timestamp() WHERE id='unsafe';
	  UPDATE ybf_jobs.job SET available_at=clock_timestamp()+interval '20 seconds' WHERE id='to-cancel'`)
	fail := func(c *pgx.Conn, query string, args ...any) {
		t.Helper()
		_, e := c.Exec(ctx, query, args...)
		var pe *pgconn.PgError
		if !errors.As(e, &pe) || pe.Code != "42501" {
			t.Fatalf("wanted insufficient_privilege, got %v for %s", e, query)
		}
	}
	t.Run("ordinary_DML_denied", func(t *testing.T) {
		for _, c := range []*pgx.Conn{w, r, enq, ins, combo} {
			check(t, c, `SELECT NOT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid='ybf_jobs.job'::regclass
			   AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attnum,'UPDATE'))`)
			// Permission checks are performed even with an empty target set.
			fail(c, "UPDATE ybf_jobs.job SET state=DEFAULT,attempts=DEFAULT,fence=DEFAULT,lease_until=DEFAULT WHERE false")
			fail(c, "DELETE FROM ybf_jobs.job WHERE false")
			fail(c, "UPDATE ybf_jobs.quota SET max_rows=DEFAULT WHERE false")
			fail(c, "UPDATE ybf_jobs.access SET capability=DEFAULT WHERE false")
			fail(c, "INSERT INTO ybf_jobs.recovery(tenant,id,generation) SELECT 1,'fixture',1 WHERE false")
		}
		fail(enq, "INSERT INTO ybf_jobs.job(state) SELECT 'queued' WHERE false")
		fail(ins, "SELECT payload FROM ybf_jobs.job LIMIT 0")
		fail(w, "SELECT lease_key FROM ybf_jobs.job LIMIT 0")
	})
	t.Run("transition_capabilities_and_identity", func(t *testing.T) {
		check(t, admin, `SELECT count(*)=10 AND bool_and(p.prosecdef AND NOT r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls
		   AND r.rolname='ybf_jobs_internal' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
		   FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid JOIN pg_roles r ON r.oid=p.proowner WHERE n.nspname='ybf_jobs'`)
		check(t, public, `SELECT NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
		   WHERE n.nspname='ybf_jobs' AND has_function_privilege(current_user,p.oid,'EXECUTE'))`)
		fail(public, "SELECT ybf_jobs.take_job(1,5000,10)")
		fail(w, "SELECT ybf_jobs.requeue_dead(1,'dead',0,clock_timestamp()+interval '1 minute')")
		fail(w, "SELECT ybf_jobs.cancel_queued(1,'to-cancel')")
		fail(w, "SELECT ybf_jobs.resolve_uncertain(1,'unsafe',true)")
		fail(w, "SELECT ybf_jobs.prune_jobs(1,clock_timestamp(),100)")
		fail(r, "SELECT ybf_jobs.take_job(1,5000,10)")
		fail(ins, "SELECT ybf_jobs.take_job(1,5000,10)")
		// Capabilities remain enforced inside functions, not only via EXECUTE grants.
		mustSQL(t, admin, "GRANT EXECUTE ON FUNCTION ybf_jobs.requeue_dead(bigint,text,integer,timestamptz) TO sql_work")
		fail(w, "SELECT ybf_jobs.requeue_dead(1,'dead',0,clock_timestamp()+interval '1 minute')")
		mustSQL(t, admin, "REVOKE EXECUTE ON FUNCTION ybf_jobs.requeue_dead(bigint,text,integer,timestamptz) FROM sql_work")
		fail(w, "SET ROLE ybf_jobs_internal")
		fail(w, "SET ROLE sql_recover")
		mustSQL(t, w, "SELECT set_config('ybf.job_tenant','2',false)")
		fail(w, "SELECT ybf_jobs.take_job(2,5000,10)")
		fail(w, "SELECT ybf_jobs.take_job(1,5000,10)")
		mustSQL(t, w, "SELECT set_config('ybf.job_tenant','1',false)")
	})
	t.Run("claim_fence_and_recovery", func(t *testing.T) {
		var id, key string
		var fence int64
		if e := w.QueryRow(ctx, "SELECT job_id,fence,lease_key FROM ybf_jobs.take_job(1,10000,10)").Scan(&id, &fence, &key); e != nil || id != "local" || key == "" {
			t.Fatalf("claim %q %d %t %v", id, fence, key != "", e)
		}
		check(t, w, "SELECT NOT ybf_jobs.complete_job(1,$1,$2,$3::text::uuid)", id, fence-1, key)
		check(t, w, "SELECT NOT ybf_jobs.complete_job(1,$1,$2,$3::text::uuid)", id, fence, "11111111-1111-4111-8111-111111111111")
		check(t, w, "SELECT ybf_jobs.complete_job(1,$1,$2,$3::text::uuid)", id, fence, key)
		check(t, w, "SELECT NOT ybf_jobs.complete_job(1,$1,$2,$3::text::uuid)", id, fence, key)
		check(t, r, "SELECT ybf_jobs.requeue_dead(1,'local',0,clock_timestamp()+interval '1 minute')='conflict'")
		check(t, r, "SELECT ybf_jobs.requeue_dead(1,'unsafe',0,clock_timestamp()+interval '1 minute')='conflict'")
		check(t, r, "SELECT ybf_jobs.requeue_dead(1,'dead',1,clock_timestamp()+interval '1 minute')='conflict'")
		check(t, r, "SELECT ybf_jobs.requeue_dead(1,'dead',0,clock_timestamp()+interval '1 minute')='changed'")
		check(t, r, "SELECT ybf_jobs.requeue_dead(1,'dead',0,clock_timestamp()+interval '1 minute')='already'")
		check(t, r, "SELECT ybf_jobs.cancel_queued(1,'to-cancel')")
		check(t, r, "SELECT ybf_jobs.resolve_uncertain(1,'unsafe',true)")
		check(t, r, "SELECT count(*)=3 FROM ybf_jobs.recovery WHERE actor=SESSION_USER AND generation=1")
		check(t, r, "SELECT ybf_jobs.prune_jobs(1,clock_timestamp(),100)=0")
		check(t, ins, "SELECT state='resolved' FROM ybf_jobs.job WHERE id='unsafe'")
		mustSQL(t, admin, "UPDATE ybf_jobs.job SET finished_at=clock_timestamp()-interval '8 days' WHERE state IN ('succeeded','cancelled')")
		check(t, r, "SELECT ybf_jobs.prune_jobs(1,clock_timestamp(),100)=2")
		check(t, admin, "SELECT used_rows=2 FROM ybf_jobs.quota WHERE tenant=1")
		check(t, admin, "SELECT count(*)=2 FROM ybf_jobs.recovery")
		// Expiry of an unsafe claim is terminal uncertain even with attempts left.
		mustSQL(t, admin, `UPDATE ybf_jobs.job SET mode='unsafe' WHERE id='dead'`)
		if e := w.QueryRow(ctx, "SELECT job_id,fence,lease_key FROM ybf_jobs.take_job(1,10000,10)").Scan(&id, &fence, &key); e != nil || id != "dead" {
			t.Fatalf("unsafe fixture claim %q %v", id, e)
		}
		mustSQL(t, admin, `UPDATE ybf_jobs.job SET lease_until=clock_timestamp()-interval '1 second' WHERE id='dead'`)
		check(t, w, "SELECT state='reaped' FROM ybf_jobs.take_job(1,10000,10)")
		check(t, r, "SELECT ybf_jobs.requeue_dead(1,'dead',1,clock_timestamp()+interval '1 minute')='conflict'")
		check(t, admin, "SELECT state='uncertain' AND attempts=1 AND lease_key IS NULL FROM ybf_jobs.job WHERE id='dead'")

	})
}

type sqlExec interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func mustSQL(t *testing.T, c sqlExec, q string) {
	t.Helper()
	if _, e := c.Exec(t.Context(), q); e != nil {
		t.Fatal(e)
	}
}

type sqlRow interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func check(t *testing.T, c sqlRow, q string, args ...any) {
	t.Helper()
	var ok bool
	if err := c.QueryRow(t.Context(), q, args...).Scan(&ok); err != nil || !ok {
		t.Fatalf("invariant false: query=%s error=%v", q, err)
	}
}
