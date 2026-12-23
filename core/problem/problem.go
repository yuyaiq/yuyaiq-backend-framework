// Package problem writes interoperable HTTP error responses.
package problem

import (
	"encoding/json"
	"net/http"
)

type Details struct {
	Type          string `json:"type"`
	Title         string `json:"title"`
	Status        int    `json:"status"`
	Code          string `json:"code"`
	Detail        string `json:"detail,omitempty"`
	CorrelationID string `json:"correlationId,omitempty"`
}

// Write sends a problem with a stable application code and public detail.
func Write(w http.ResponseWriter, status int, code, detail, correlationID string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Details{
		Type: "urn:ybf:problem:" + code, Title: http.StatusText(status),
		Status: status, Code: code, Detail: detail, CorrelationID: correlationID,
	})
}
