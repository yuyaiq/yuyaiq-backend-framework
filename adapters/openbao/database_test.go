package baox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func dbMock(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			serveAuth(w, false)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(t.Context(), serverConfig(srv), credentialsFixture())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func dbReply(w http.ResponseWriter, id string, ttl int, renewable bool, issue bool) {
	var data map[string]string
	if issue {
		data = map[string]string{"username": "technical-user", "password": "fixture-value"}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": "database/creds/app/" + id, "lease_duration": ttl, "renewable": renewable, "data": data})
}

func dbSource(t *testing.T, c *Client, owner context.Context) *DatabaseSource {
	t.Helper()
	s, err := c.NewDatabaseSource(owner, DatabaseConfig{Mount: "database", Role: "app"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func dbDue(s *DatabaseSource, expire bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lease.renewAt = time.Now().Add(-time.Second)
	if expire {
		s.lease.expires = s.lease.renewAt
	}
	s.retryAt = time.Time{}
}

func TestDatabaseFlightsAndConsumerCancellation(t *testing.T) {
	for _, renewing := range []bool{false, true} {
		name := "issuance"
		if renewing {
			name = "renewal"
		}
		t.Run(name, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			var issued, renewed atomic.Int32
			c := dbMock(t, func(w http.ResponseWriter, r *http.Request) {
				issue := r.Method == http.MethodGet
				if issue {
					issued.Add(1)
				} else {
					renewed.Add(1)
				}
				if (renewing && !issue) || (!renewing && issue) {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				dbReply(w, "test", 30, true, issue)
			})
			defer unblock()
			s := dbSource(t, c, t.Context())
			if renewing {
				if _, err := s.Current(t.Context()); err != nil {
					t.Fatal(err)
				}
				dbDue(s, false)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := make(chan error, 1)
			go func() { _, err := s.Current(ctx); first <- err }()
			waitRenewalSignal(t, entered)
			second := make(chan error, 40)
			for range cap(second) {
				go func() { _, err := s.Current(t.Context()); second <- err }()
			}
			cancel()
			if err := readResult(t, first); !errors.Is(err, context.Canceled) {
				t.Fatal("caller did not cancel")
			}
			unblock()
			for range cap(second) {
				if err := readResult(t, second); err != nil {
					t.Fatal(err)
				}
			}
			if issued.Load() != 1 || renewing && renewed.Load() != 1 || !renewing && renewed.Load() != 0 {
				t.Fatal("unexpected number of remote operations")
			}
			t.Logf("burst=40 issuance=%d renewal=%d", issued.Load(), renewed.Load())
		})
	}
}

func TestDatabaseLifecycle(t *testing.T) {
	var issues atomic.Int32
	var fail atomic.Int32
	c := dbMock(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			id := "first"
			if issues.Add(1) > 1 {
				id = "next"
			}
			dbReply(w, id, 30, true, true)
		} else if status := fail.Load(); status != 0 {
			http.Error(w, "sensitive-marker", int(status))
		} else {
			dbReply(w, "first", 30, false, false)
		}
	})
	s := dbSource(t, c, t.Context())
	_, password, g1, err := s.Credentials(t.Context())
	if err != nil || g1 == 0 || len(password) == 0 {
		t.Fatal("issuance failed")
	}
	clear(password)
	s.mu.Lock()
	deadline := s.lease.expires
	s.mu.Unlock()
	dbDue(s, false)
	fail.Store(http.StatusServiceUnavailable)
	if g, err := s.Current(t.Context()); g != g1 || err != nil {
		t.Fatal("transient failed before confirmed expiry")
	}
	s.mu.Lock()
	same := s.lease.expires.Equal(deadline)
	s.mu.Unlock()
	if !same {
		t.Fatal("transient failure extended TTL")
	}
	dbDue(s, false)
	fail.Store(http.StatusBadRequest)
	g2, err := s.Current(t.Context())
	if err != nil || g2 <= g1 || s.Valid(g1) {
		t.Fatal("invalid renewal did not replace lease")
	}
	s.Reject(g1)
	if !s.Valid(g2) {
		t.Fatal("late reject invalidated a newer session")
	}
	dbDue(s, true)
	fail.Store(0)
	if g, err := s.Current(t.Context()); err != nil || g <= g2 {
		t.Fatal("expired lease was reused")
	}
}

func TestDatabaseClosingFlight(t *testing.T) {
	for _, renewing := range []bool{false, true} {
		for _, ownerCancel := range []bool{false, true} {
			name := "issue"
			if renewing {
				name = "renew"
			}
			if ownerCancel {
				name += "-owner"
			} else {
				name += "-close"
			}
			t.Run(name, func(t *testing.T) {
				entered := make(chan struct{})
				release := make(chan struct{})
				defer close(release)
				c := dbMock(t, func(w http.ResponseWriter, r *http.Request) {
					if renewing && r.Method == http.MethodGet {
						dbReply(w, "first", 30, true, true)
						return
					}
					close(entered)
					select {
					case <-r.Context().Done():
					case <-release:
					}
				})
				owner, stop := context.WithCancel(t.Context())
				defer stop()
				s := dbSource(t, c, owner)
				if renewing {
					if _, err := s.Current(t.Context()); err != nil {
						t.Fatal(err)
					}
					dbDue(s, false)
				}
				ch := make(chan error, 1)
				go func() { _, err := s.Current(t.Context()); ch <- err }()
				waitRenewalSignal(t, entered)
				if ownerCancel {
					stop()
				} else {
					s.Close()
				}
				if err := readResult(t, ch); !errors.Is(err, ErrClosed) {
					t.Fatal("shared flight not canceled")
				}
				s.Close()
				if s.Valid(1) {
					t.Fatal("closed source still usable")
				}
			})
		}
	}
}

func TestMalformedDatabaseLeases(t *testing.T) {
	for _, fixture := range []string{
		`{"lease_duration":1,"lease_id":"database/creds/app/one","renewable":false,"data":{"username":"login"}}`,
		`{"lease_duration":1,"lease_id":"database/creds/app/one","data":{"username":"login","password":"private-marker"}}`,
		`{"lease_duration":0,"lease_id":"database/creds/app/one","renewable":false,"data":{"username":"login","password":"private-marker"}}`,
		`{"lease_duration":1,"lease_id":"other/creds/app/one","renewable":false,"data":{"username":"login","password":"private-marker"}}`,
		`{"lease_duration":1,"lease_id":"database/creds/app/one","renewable":false,"data":{"username":17,"password":"private-marker"}}`,
	} {
		t.Run("invalid", func(t *testing.T) {
			c := dbMock(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(fixture)) })
			s := dbSource(t, c, t.Context())
			if _, err := s.Current(t.Context()); err != ErrDatabaseLease {
				t.Fatal("malformed lease accepted or exposed")
			}
		})
	}
}

func TestDatabaseNonRenewableAndCappedLease(t *testing.T) {
	for _, tc := range []struct {
		name      string
		renewable bool
		maxAge    time.Duration
	}{
		{"non-renewable", false, 0},
		{"bounded-by-local-max-age", true, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var issued, renewed atomic.Int32
			c := dbMock(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					id := "first"
					if issued.Add(1) > 1 {
						id = "second"
					}
					dbReply(w, id, 30, tc.renewable, true)
				} else {
					renewed.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
				}
			})
			s, err := c.NewDatabaseSource(t.Context(), DatabaseConfig{Mount: "database", Role: "app", MaxAge: tc.maxAge})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			start := time.Now()
			g1, err := s.Current(t.Context())
			if err != nil || g1 == 0 {
				t.Fatal("initial generation required")
			}
			s.mu.Lock()
			exp, renewable := s.lease.expires, s.lease.renewable
			s.mu.Unlock()
			if renewable || tc.maxAge != 0 && exp.After(start.Add(tc.maxAge+100*time.Millisecond)) {
				t.Fatal("expected bounded non-renewable generation")
			}
			dbDue(s, false)
			if g, err := s.Current(t.Context()); err != nil || g != g1 {
				t.Fatal("non-renewable lease was not reused safely")
			}
			dbDue(s, true)
			if g, err := s.Current(t.Context()); err != nil || g <= g1 || issued.Load() != 2 || renewed.Load() != 0 {
				t.Fatal("non-renewable or capped lease was renewed or reused past expiry")
			}
		})
	}
}
