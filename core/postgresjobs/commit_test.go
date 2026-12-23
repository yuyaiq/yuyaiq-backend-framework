package postgresjobs

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This test-only transport adapts the D.3 disposable COMMIT fault pattern.
type commitDrop struct {
	net.Conn
	*bufio.Reader
	pending []byte
	armed   *atomic.Bool
	drops   *atomic.Int32
}

func (c *commitDrop) Read(out []byte) (int, error) {
	if len(c.pending) == 0 {
		var h [5]byte
		if _, e := io.ReadFull(c.Reader, h[:]); e != nil {
			return 0, e
		}
		n := binary.BigEndian.Uint32(h[1:])
		if n < 4 || n > 1<<20 {
			return 0, io.ErrUnexpectedEOF
		}
		b := make([]byte, n-4)
		if _, e := io.ReadFull(c.Reader, b); e != nil {
			return 0, e
		}
		if h[0] == 'C' && string(b) == "COMMIT\x00" && c.armed.CompareAndSwap(true, false) {
			c.drops.Add(1)
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		c.pending = append(h[:], b...)
	}
	n := copy(out, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func TestUnknownCommit(t *testing.T) {
	owner, p := setup(t)
	conf, e := pgxpool.ParseConfig(os.Getenv("YBF_D4_DISPOSABLE_DSN"))
	if e != nil {
		t.Fatal(e)
	}
	conf.MaxConns = 1
	conf.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, e := c.Exec(ctx, "SET SESSION AUTHORIZATION d4lab")
		return e
	}
	var armed atomic.Bool
	var drops atomic.Int32
	conf.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, e := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
		if e != nil {
			return nil, e
		}
		return &commitDrop{Conn: c, Reader: bufio.NewReader(c), armed: &armed, drops: &drops}, nil
	}
	faulty, e := pgxpool.NewWithConfig(t.Context(), conf)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(faulty.Close)
	s, e := New(faulty, 200*time.Millisecond, definition(func(ctx context.Context, tx pgx.Tx, j Job) error {
		if e := effect(ctx, tx, j); e != nil {
			return e
		}
		armed.Store(true)
		return nil
	}))
	if e != nil {
		t.Fatal(e)
	}
	r := req("commit-unknown")
	if _, e = s.Enqueue(trusted(1), r); e != nil {
		t.Fatal(e)
	}
	w := Runtime{store: s, cfg: workerConfig(1)}
	l, _, e := w.claim(trusted(1))
	if e != nil || l.ID != r.ID {
		t.Fatal(l, e)
	}
	if got := w.run(trusted(1), l); got != "storage" || drops.Load() != 1 {
		t.Fatal(got, drops.Load())
	}
	recovered, e := New(p, 200*time.Millisecond, definition(effect))
	if e != nil {
		t.Fatal(e)
	}
	st, e := recovered.Inspect(trusted(1), r.ID)
	if e != nil || st.State != "succeeded" || st.Attempts != 1 {
		t.Fatal(st, e)
	}
	w.store = recovered
	l, _, e = w.claim(trusted(1))
	if e != nil || l.ID != "" {
		t.Fatal(l, e)
	}
	var n int
	if e = owner.QueryRow(t.Context(), "SELECT count(*) FROM d4_effects WHERE id='commit-unknown'").Scan(&n); e != nil || n != 1 {
		t.Fatal(n, e)
	}
}
