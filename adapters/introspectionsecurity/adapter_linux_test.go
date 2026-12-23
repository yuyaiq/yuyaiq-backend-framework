//go:build linux && !android

package introspectionsecurity

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

func TestHTTPSProtocol(t *testing.T) {
	var calls atomic.Int32
	var behavior atomic.Int32
	var encodingOK atomic.Bool
	c := localConfig(t)
	expectedClient := url.QueryEscape(c.ClientID)
	expectedSecret := url.QueryEscape("fixture value +:% ")
	c.Endpoint, c.RootCAFile = unitTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		u, s, ok := r.BasicAuth()
		if r.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
		encodingOK.Store(ok && u == expectedClient && s == expectedSecret && r.Method == "POST" && r.URL.RawQuery == "" && r.TLS.Version == tls.VersionTLS13 &&
			r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" && r.PostForm.Get("token") == "genuine-opaque-fixture" &&
			r.PostForm.Get("token_type_hint") == "access_token" && len(r.PostForm) == 2)
		w.Header().Set("Content-Type", "application/json")
		switch behavior.Load() {
		case 1:
			w.Header().Set("Location", "/alternate")
			w.WriteHeader(307)
			return
		case 2:
			w.WriteHeader(401)
			fmt.Fprint(w, "SENSITIVE_RESPONSE_SENTINEL")
			return
		case 3:
			fmt.Fprint(w, strings.Repeat("x", 20000))
			return
		case 4:
			w.Header().Set("X-Large", strings.Repeat("x", 40000))
		case 5:
			<-r.Context().Done()
			return
		case 6:
			w.Header().Add("Content-Type", "text/plain")
		case 7:
			json.NewEncoder(w).Encode(map[string]bool{"active": false})
			return
		}
		fmt.Fprint(w, claims(""))
	}))
	c.MaxTokenBytes = 256
	c.MaxResponseBytes = 4096
	c.Timeout = time.Second
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	ctx, e := WithBearerEvidence(context.Background(), "genuine-opaque-fixture")
	if e != nil {
		t.Fatal(e)
	}
	t.Run("form-auth-encoding-and-tls", func(t *testing.T) {
		if _, e := a.Authenticate(ctx); e != nil || !encodingOK.Load() {
			t.Fatal("protocol mismatch", e)
		}
	})
	for _, tc := range []struct {
		name string
		n    int32
		err  error
	}{
		{"no-redirect", 1, security.ErrUnavailable}, {"technical-401", 2, security.ErrUnavailable},
		{"body-bound", 3, security.ErrUnavailable}, {"header-bound", 4, security.ErrUnavailable},
		{"ambiguous-media-type", 6, security.ErrUnavailable}, {"uncached-inactive", 7, security.ErrUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			behavior.Store(tc.n)
			prior := calls.Load()
			id, e := a.Authenticate(ctx)
			if !errors.Is(e, tc.err) || id.Subject().Subject != "" || strings.Contains(e.Error(), "SENSITIVE") || calls.Load() != prior+1 {
				t.Fatal("error classification, leak, or unexpected number of calls", e)
			}
		})
	}
	t.Run("untrusted-cert", func(t *testing.T) {
		x := c
		x.RootCAFile = ""
		b, e := New(x)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		if _, e := b.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) {
			t.Fatal(e)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		behavior.Store(5)
		x := c
		x.Timeout = 75 * time.Millisecond
		b, e := New(x)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		if _, e := b.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) || !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal(e)
		}
	})
	t.Run("bad-credential-files", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			create bool
			mode   os.FileMode
			val    string
		}{
			{"missing", false, 0, ""}, {"empty", true, 0600, ""}, {"insecure-mode", true, 0644, "fixture"}, {"only-whitespace", true, 0600, "   "},
		} {
			t.Run(tc.name, func(t *testing.T) {
				x := c
				x.SecretFile = filepath.Join(t.TempDir(), "consumer")
				if tc.create {
					if e := os.WriteFile(x.SecretFile, []byte(tc.val), tc.mode); e != nil {
						t.Fatal(e)
					}
				}
				b, e := New(x)
				if e != nil {
					t.Fatal(e)
				}
				defer b.Close()
				before := calls.Load()
				if _, e := b.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) || calls.Load() != before {
					t.Fatal("credential failure or outbound call", e)
				}
			})
		}
	})
}

func TestCloseDiscardsSuccessfulLateResponse(t *testing.T) {
	a, e := New(localConfig(t))
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var calls atomic.Int32
	a.client.Transport = testRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		close(entered)
		<-release // Model a peer/transport that already had a successful response in flight.
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(claims("")))}, nil
	})
	ctx, _ := WithBearerEvidence(t.Context(), "fixture-opaque")
	type result struct {
		id  security.Identity
		err error
	}
	out := make(chan result, 1)
	go func() { id, err := a.Authenticate(ctx); out <- result{id, err} }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request never reached transport")
	}
	a.Close()
	close(release)
	select {
	case ans := <-out:
		if !errors.Is(ans.err, security.ErrUnavailable) || ans.id.Subject().Subject != "" {
			t.Fatal("closed adapter returned late success")
		}
	case <-time.After(time.Second):
		t.Fatal("closed adapter did not finish")
	}
	if _, err := a.Authenticate(ctx); !errors.Is(err, security.ErrUnavailable) || calls.Load() != 1 {
		t.Fatal("post-close transport call")
	}
}
