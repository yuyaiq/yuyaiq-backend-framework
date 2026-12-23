package postgresjobs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// The disposable destination commits a deduplication row before returning the
// response. The first effect's acknowledgement is lost by closing its socket.
func TestRemoteIdempotencyContract(t *testing.T) {
	owner, pool := setup(t)
	if _, e := owner.Exec(t.Context(), "CREATE TABLE d4_remote_keys (k text PRIMARY KEY)"); e != nil {
		t.Fatal(e)
	}
	defer func() { _, _ = owner.Exec(context.Background(), "DROP TABLE d4_remote_keys") }()
	var deliveries atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := r.Header.Get("Idempotency-Key")
		if k != "1:remote-safe" {
			http.Error(w, "invalid identity", 400)
			return
		}
		var fulfilled string
		if e := owner.QueryRow(r.Context(), `INSERT INTO d4_remote_keys VALUES ($1)
   ON CONFLICT (k) DO UPDATE SET k=excluded.k RETURNING k`, k).Scan(&fulfilled); e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		if deliveries.Add(1) == 1 {
			c, _, e := http.NewResponseController(w).Hijack()
			if e == nil {
				_ = c.Close()
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := server.Client()
	d := Definition{Kind: "snapshot", Version: 1, Mode: IdempotentRemote, Validate: func(p json.RawMessage) error { return nil },
		Remote: func(ctx context.Context, j Job) error {
			r, e := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, nil)
			if e != nil {
				return e
			}
			r.Header.Set("Idempotency-Key", j.Key())
			// Fresh connection avoids the standard transport's replay on a stale
			// keep-alive connection; the two attempts here belong to the job runtime.
			r.Close = true
			res, e := client.Do(r)
			if e != nil {
				return ErrAmbiguous
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusNoContent {
				return fmt.Errorf("remote status %d", res.StatusCode)
			}
			return nil
		}}
	s, e := New(pool, 250*time.Millisecond, d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Enqueue(trusted(1), req("remote-safe")); e != nil {
		t.Fatal(e)
	}
	w, e := s.Start(t.Context(), workerConfig(1))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = w.Shutdown(c)
	}()
	st := await(t, s, "remote-safe", "succeeded")
	var effects int
	if e = owner.QueryRow(t.Context(), "SELECT count(*) FROM d4_remote_keys").Scan(&effects); e != nil || deliveries.Load() != 2 || st.Attempts != 2 || effects != 1 {
		t.Fatal(e, st, deliveries.Load(), effects)
	}
}
