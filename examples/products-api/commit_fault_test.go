package products

import (
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// commitFaultDSN drops exactly one COMMIT before execution or after the
// backend has acknowledged it. This relay is limited to the disposable test DB.
func commitFaultDSN(t *testing.T, dsn string, afterCommit bool) (string, *atomic.Bool) {
	t.Helper()
	target, err := url.Parse(dsn)
	if err != nil || target.Port() == "" {
		t.Fatal("fault test requires a PostgreSQL URL with an explicit TCP port")
	}
	host := target.Host
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var claimed, cut atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		var relays sync.WaitGroup
		defer relays.Wait()
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			relays.Go(func() {
				defer client.Close()
				server, err := net.DialTimeout("tcp", host, time.Second)
				if err != nil {
					return
				}
				defer server.Close()
				relayCommit(client, server, &claimed, &cut, afterCommit)
			})
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	target.Host = listener.Addr().String()
	query := target.Query()
	query.Set("sslmode", "disable")
	query.Set("default_query_exec_mode", "simple_protocol")
	target.RawQuery = query.Encode()
	return target.String(), &cut
}

func relayCommit(client, server net.Conn, claimed, cut *atomic.Bool, afterCommit bool) {
	startup, err := readPGFrame(client, 4)
	if err != nil {
		return
	}
	if _, err := server.Write(startup); err != nil {
		return
	}
	var suppress atomic.Bool
	frontDone := make(chan struct{})
	go func() {
		defer close(frontDone)
		defer server.Close()
		for {
			frame, err := readPGFrame(client, 5)
			if err != nil {
				return
			}
			if frame[0] == 'Q' && len(frame) > 5 &&
				strings.EqualFold(string(frame[5:len(frame)-1]), "commit") && claimed.CompareAndSwap(false, true) {
				if !afterCommit {
					cut.Store(true)
					return
				}
				suppress.Store(true)
			}
			if _, err := server.Write(frame); err != nil {
				return
			}
		}
	}()
	defer func() { client.Close(); server.Close(); <-frontDone }()
	var committed bool
	for {
		frame, err := readPGFrame(server, 5)
		if err != nil {
			return
		}
		if suppress.Load() {
			if frame[0] == 'C' && string(frame[5:]) == "COMMIT\x00" {
				committed = true
			}
			if frame[0] == 'Z' {
				cut.Store(committed && len(frame) == 6 && frame[5] == 'I')
				return
			}
			continue
		}
		if _, err := client.Write(frame); err != nil {
			return
		}
	}
}

func readPGFrame(conn net.Conn, size int) ([]byte, error) {
	header := make([]byte, size)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[size-4:])
	if length < 4 || length > 1<<20 {
		return nil, io.ErrUnexpectedEOF
	}
	frame := append(header, make([]byte, length-4)...)
	_, err := io.ReadFull(conn, frame[size:])
	return frame, err
}
