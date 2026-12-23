package foundation

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestLifecycleStartupFailureDoesNotListenAndCleansUp(t *testing.T) {
	cfg := DefaultHTTP()
	cfg.StartupTimeout = 20 * time.Millisecond
	for _, tc := range []struct {
		name    string
		initErr error
		want    error
	}{
		{"initialization fails", errors.New("cannot initialize dependency"), nil},
		{"startup exceeds deadline", nil, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cleaned := 0
			got := runHTTP(context.Background(), cfg, func(ctx context.Context) (http.Handler, func(), error) {
				if tc.initErr == nil {
					<-ctx.Done()
				}
				return http.NotFoundHandler(), func() { cleaned++ }, tc.initErr
			}, func() (net.Listener, error) {
				t.Fatal("must not listen when startup fails")
				return nil, nil
			})
			want := tc.want
			if want == nil {
				want = tc.initErr
			}
			if !errors.Is(got, want) || cleaned != 1 {
				t.Fatalf("error = %v, cleanup count = %d", got, cleaned)
			}
		})
	}
}

func TestServeHTTPCanceledBeforeStartupClosesListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = ServeHTTP(ctx, DefaultHTTP(), listener, func(context.Context) (http.Handler, func(), error) {
		t.Fatal("must not initialize with a canceled context")
		return nil, nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := listener.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("owned listener wasn't closed: %v", err)
	}
}
