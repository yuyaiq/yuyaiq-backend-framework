// enterprise-check validates a contract with YBF's preexisting independent
// OpenAPI parser and optional synthetic HTTP observations. Never starts a client.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/yuyaiq/yuyaiq-backend-framework/tools/openapicheck"
)

type sample struct {
	Method, Path, Media string
	Status              int
	Body                []byte
}

func run() error {
	if len(os.Args) != 2 && len(os.Args) != 3 {
		return openapicheck.ErrDocument
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		return openapicheck.ErrRead
	}
	defer f.Close()
	c, err := openapicheck.Load(context.Background(), f)
	if err != nil {
		return err
	}
	if len(os.Args) == 2 {
		return nil
	}
	if os.Args[2] != "--sample" {
		return openapicheck.ErrDocument
	}
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	if err != nil || len(in) > 65536 {
		return openapicheck.ErrLimit
	}
	var x sample
	if err = json.Unmarshal(in, &x); err != nil || !strings.HasPrefix(x.Path, "/") || strings.HasPrefix(x.Path, "//") {
		return openapicheck.ErrDocument
	}
	req, err := http.NewRequest(x.Method, "http://127.0.0.1"+x.Path, nil)
	if err != nil {
		return openapicheck.ErrDocument
	}
	headers := make(http.Header)
	headers.Set("Content-Type", x.Media)
	resp := &http.Response{Request: req, StatusCode: x.Status, ContentLength: int64(len(x.Body)), Header: headers, Body: io.NopCloser(bytes.NewReader(x.Body))}
	checked, err := c.CheckResponse(req, resp)
	if err != nil {
		return err
	}
	return checked.Body.Close()
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "independent contract verification failed:", err)
		os.Exit(1)
	}
	fmt.Println("PASS")
}
