package observe

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
)

type responseWriter struct {
	http.ResponseWriter
	status   int
	hijacked bool
}

func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	// 100, 102, 103, etc. leave the final status undecided. 101 commits.
	if w.status == 0 && (status == http.StatusSwitchingProtocols || status >= 200) {
		w.status = status
	}
}

func (w *responseWriter) Write(body []byte) (int, error) {
	w.implicitOK()
	return w.ResponseWriter.Write(body)
}

func (w *responseWriter) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		// An empty copy must not commit an implicit status.
		n, err := rf.ReadFrom(r)
		if n > 0 {
			w.implicitOK()
		}
		return n, err
	}
	// Hide ReadFrom to avoid infinite recursion.
	return io.Copy(struct{ io.Writer }{w}, r)
}

func (w *responseWriter) implicitOK() {
	if w.status == 0 && !w.hijacked {
		w.status = http.StatusOK
	}
}

type flusher struct{ *responseWriter }

func (w flusher) Flush() { _ = w.FlushError() }

// FlushError lets ResponseController traverse wrappers while recording a
// flush even when the transport offers FlushError but not http.Flusher.
func (w *responseWriter) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if !errors.Is(err, http.ErrNotSupported) {
		w.implicitOK()
	}
	return err
}

type hijacker struct{ *responseWriter }

func (w hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, buf, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err == nil {
		w.hijacked = true
	}
	return c, buf, err
}

type pusher struct{ *responseWriter }

func (w pusher) Push(target string, opts *http.PushOptions) error {
	return w.ResponseWriter.(http.Pusher).Push(target, opts)
}

// optional preserves the optional response contracts implemented by the
// underlying writer. ReaderFrom always has a functional Write fallback.
func (w *responseWriter) optional() http.ResponseWriter {
	_, f := w.ResponseWriter.(http.Flusher)
	_, h := w.ResponseWriter.(http.Hijacker)
	_, p := w.ResponseWriter.(http.Pusher)
	switch {
	case f && h && p:
		return struct {
			*responseWriter
			http.Flusher
			http.Hijacker
			http.Pusher
		}{w, flusher{w}, hijacker{w}, pusher{w}}
	case f && h:
		return struct {
			*responseWriter
			http.Flusher
			http.Hijacker
		}{w, flusher{w}, hijacker{w}}
	case f && p:
		return struct {
			*responseWriter
			http.Flusher
			http.Pusher
		}{w, flusher{w}, pusher{w}}
	case h && p:
		return struct {
			*responseWriter
			http.Hijacker
			http.Pusher
		}{w, hijacker{w}, pusher{w}}
	case f:
		return struct {
			*responseWriter
			http.Flusher
		}{w, flusher{w}}
	case h:
		return struct {
			*responseWriter
			http.Hijacker
		}{w, hijacker{w}}
	case p:
		return struct {
			*responseWriter
			http.Pusher
		}{w, pusher{w}}
	default:
		return w
	}
}
