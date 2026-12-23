package oauthclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestR1OutcomeMatrix(t *testing.T) {
	valid := map[ErrorKind][]Outcome{
		InvalidConfiguration:     {NotDispatched},
		UnsupportedCapability:    {NotDispatched},
		InvalidCredentials:       {UnknownOutcome, NotDispatched, ProviderRejected},
		InvalidGrant:             {UnknownOutcome, NotDispatched, ProviderRejected},
		ProviderUnavailable:      {UnknownOutcome, NotDispatched, AmbiguousOutcome},
		Timeout:                  {UnknownOutcome, NotDispatched, AmbiguousOutcome},
		Canceled:                 {UnknownOutcome, NotDispatched, AmbiguousOutcome},
		InvalidProviderResponse:  {UnknownOutcome, AmbiguousOutcome},
		TrustPolicyViolation:     {UnknownOutcome, NotDispatched, AmbiguousOutcome},
		ReauthenticationRequired: {UnknownOutcome, NotDispatched, ProviderRejected},
		AmbiguousOperation:       {AmbiguousOutcome},
		InvalidTarget:            {ProviderRejected},
	}
	listed := func(k ErrorKind, o Outcome) bool {
		for _, v := range valid[k] {
			if v == o {
				return true
			}
		}
		return false
	}
	for k := ErrorKind(0); k <= InvalidTarget+1; k++ {
		for o := Outcome(0); o <= AmbiguousOutcome+1; o++ {
			t.Run(fmt.Sprintf("%d-%d", k, o), func(t *testing.T) {
				f := NewFailure(k, o)
				if !listed(f.Kind(), f.Outcome()) {
					t.Fatalf("invalid pair %d/%d", f.Kind(), f.Outcome())
				}
				if listed(k, o) && (f.Kind() != k || f.Outcome() != o) {
					t.Fatal("valid evidence lost")
				}
				if !listed(k, o) && f.Outcome() == NotDispatched {
					t.Fatal("false absence of dispatch")
				}
				if (o == AmbiguousOutcome || o == ProviderRejected && !listed(k, o)) && f.Outcome() != AmbiguousOutcome {
					t.Fatal("uncertainty lost")
				}
				if (k == Timeout || k == Canceled) && f.Kind() != k {
					t.Fatal("timeout/cancel category lost")
				}
				if errors.Is(f, context.Canceled) != (f.Kind() == Canceled) || errors.Is(f, context.DeadlineExceeded) != (f.Kind() == Timeout) {
					t.Fatal("errors.Is contract changed")
				}
			})
		}
	}
	t.Run("zero", func(t *testing.T) {
		var f Failure
		if f.Kind() != ProviderUnavailable || f.Outcome() != UnknownOutcome || f.Error() != NewFailure(ProviderUnavailable, UnknownOutcome).Error() {
			t.Fatal("unsafe zero")
		}
	})
	t.Run("unknown-max", func(t *testing.T) {
		f := NewFailure(ErrorKind(255), Outcome(255))
		if f.Kind() != ProviderUnavailable || f.Outcome() != UnknownOutcome {
			t.Fatal("unsafe unknown values")
		}
	})
	t.Run("remote-rejection", func(t *testing.T) {
		if f := NewFailure(InvalidGrant, ProviderRejected); f.Kind() != InvalidGrant || f.Outcome() != ProviderRejected {
			t.Fatal("known remote rejection lost")
		}
	})
}
func TestR1CancellationAfterDispatch(t *testing.T) {
	reached := make(chan struct{})
	result := make(chan error, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(reached)
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer server.Close()
	h := clientFor(t, server, true, 2*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := post(t, ctx, server.URL+"/token")
	go func() { _, err := h.Do(req); result <- err }()
	select {
	case <-reached:
	case <-time.After(time.Second):
		t.Fatal("no dispatch")
	}
	cancel()
	select {
	case err := <-result:
		needKind(t, err, Canceled)
		if !errors.Is(err, context.Canceled) || err.(Failure).Outcome() != AmbiguousOutcome {
			t.Fatal("post-dispatch cancellation falsely treated as safe")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel not propagated")
	}
}
