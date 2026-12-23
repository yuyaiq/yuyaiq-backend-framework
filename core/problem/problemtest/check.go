// Package problemtest checks the opt-in YBF Problem Details wire contract.
// It is intended for tests and is not needed by HTTP handlers.
package problemtest

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
)

// Check verifies the exact declared problem and occurrence. It consumes
// response.Body up to the profile limit plus one byte; the caller closes it.
// Diagnostic errors do not contain untrusted headers or response bytes.
func Check(response *http.Response, c *problem.Catalog, code string, o problem.Occurrence) error {
	status, expected, err := c.Marshal(code, o)
	if err != nil {
		return err
	}
	return check(response, status, expected)
}

// CheckFallback explicitly expects the internal fallback, not a catalog error.
func CheckFallback(response *http.Response, correlationID string) error {
	body := []byte(`{"type":"about:blank","title":"Internal Server Error","status":500,"code":"` + problem.FallbackCode + `"}`)
	if correlationID != "" {
		if !problem.ValidCorrelationID(correlationID) {
			return problem.ErrInvalidCorrelation
		}
		body = append(body[:len(body)-1], []byte(`,"correlationId":"`+correlationID+`"}`)...)
	}
	return check(response, http.StatusInternalServerError, body)
}

func check(response *http.Response, status int, expected []byte) error {
	if response == nil || response.Body == nil || response.StatusCode != status {
		return errors.New("problemtest: unexpected HTTP status or missing response body")
	}
	contentTypes := response.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		return errors.New("problemtest: expected a single Content-Type")
	}
	media, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/problem+json" || len(params) != 0 {
		return errors.New("problemtest: wrong Content-Type")
	}
	nosniff := response.Header.Values("X-Content-Type-Options")
	if len(nosniff) != 1 || nosniff[0] != "nosniff" {
		return errors.New("problemtest: missing nosniff")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, problem.MaxDocumentBytes+1))
	if err != nil || len(body) > problem.MaxDocumentBytes || !jsontext.Value(body).IsValid() {
		return errors.New("problemtest: malformed or oversized JSON")
	}
	got, want := json.NewDecoder(bytes.NewReader(body)), json.NewDecoder(bytes.NewReader(expected))
	got.UseNumber()
	want.UseNumber()
	var actual, known map[string]any
	if got.Decode(&actual) != nil || want.Decode(&known) != nil || !reflect.DeepEqual(actual, known) {
		return errors.New("problemtest: document differs from expected contract")
	}
	return nil
}
