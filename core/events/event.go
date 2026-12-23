// Package events defines YBF's bounded JSON profile of CloudEvents 1.0.
package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	SpecVersion  = "1.0"
	ContentType  = "application/cloudevents+json"
	MaxWireBytes = 72 * 1024
	MaxDataBytes = 64 * 1024
)

var (
	ErrInvalid     = errors.New("invalid event envelope")
	ErrSchema      = errors.New("unsupported event contract or payload")
	ErrForbidden   = errors.New("event not authorized")
	ErrAmbiguous   = errors.New("event publication outcome unknown")
	ErrUnavailable = errors.New("event transport unavailable")
	ErrClosed      = errors.New("event transport closed")
	ErrBusy        = errors.New("event capacity exhausted")
	ErrPermanent   = errors.New("permanent event failure")
	token          = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)
	eventType      = regexp.MustCompile(`^[a-z][a-z0-9.]{1,100}\.v[1-9][0-9]{0,8}$`)
	trace          = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
)

// Tenant, Correlation, Causation, Traceparent and AggregateVersion are profile
// extensions, not required CloudEvents attributes. Versions in Type describe
// the business contract, not the envelope or aggregate.
type Event struct {
	SpecVersion      string          `json:"specversion"`
	ID               string          `json:"id"`
	Source           string          `json:"source"`
	Type             string          `json:"type"`
	Subject          string          `json:"subject,omitempty"`
	Time             time.Time       `json:"time"`
	ContentType      string          `json:"datacontenttype"`
	DataSchema       string          `json:"dataschema,omitempty"`
	Data             json.RawMessage `json:"data"`
	Tenant           string          `json:"tenant"`
	Correlation      string          `json:"correlationid,omitempty"`
	Causation        string          `json:"causationid,omitempty"`
	Traceparent      string          `json:"traceparent,omitempty"`
	AggregateVersion int32           `json:"aggregateversion,omitempty"`
}

func TenantID(value string) (int64, bool) {
	id, err := strconv.ParseInt(value, 10, 64)
	return id, err == nil && id > 0 && strconv.FormatInt(id, 10) == value
}

func (e Event) Validate() error {
	_, tenantOK := TenantID(e.Tenant)
	if e.SpecVersion != SpecVersion || !token.MatchString(e.ID) || !absoluteURI(e.Source) ||
		!eventType.MatchString(e.Type) || e.Time.IsZero() || e.Time.Year() < 1 || e.Time.Year() > 9999 ||
		e.ContentType != "application/json" || len(e.Data) > MaxDataBytes || !utf8.Valid(e.Data) ||
		!json.Valid(e.Data) || !tenantOK || e.AggregateVersion < 0 ||
		!optionalToken(e.Correlation) || !optionalToken(e.Causation) || !optionalToken(e.Subject) ||
		e.DataSchema != "" && !absoluteURI(e.DataSchema) {
		return ErrInvalid
	}
	if e.Traceparent != "" {
		parts := trace.FindStringSubmatch(e.Traceparent)
		if len(parts) != 3 || parts[1] == "00000000000000000000000000000000" || parts[2] == "0000000000000000" {
			return ErrInvalid
		}
	}
	return nil
}

func absoluteURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && len(s) <= 256 && u.IsAbs() && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		(u.Host != "" || u.Opaque != "")
}

func optionalToken(s string) bool { return s == "" || token.MatchString(s) }

func Encode(e Event) ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(e)
	if err != nil || len(b) > MaxWireBytes {
		return nil, ErrInvalid
	}
	return b, nil
}

func Decode(wire []byte) (Event, error) {
	if len(wire) > MaxWireBytes || !utf8.Valid(wire) {
		return Event{}, ErrInvalid
	}
	// Reject duplicate, misspelled, and case-folded attribute names; otherwise
	// two JSON implementations can interpret the same security attributes differently.
	fields := json.NewDecoder(bytes.NewReader(wire))
	start, err := fields.Token()
	if err != nil || start != json.Delim('{') {
		return Event{}, ErrInvalid
	}
	seen := make(map[string]struct{}, 15)
	for fields.More() {
		key, err := fields.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return Event{}, ErrInvalid
		}
		switch name {
		case "specversion", "id", "source", "type", "subject", "time", "datacontenttype", "dataschema", "data", "tenant", "correlationid", "causationid", "traceparent", "aggregateversion":
		default:
			return Event{}, ErrInvalid
		}
		if _, exists := seen[name]; exists {
			return Event{}, ErrInvalid
		}
		seen[name] = struct{}{}
		var raw json.RawMessage
		if fields.Decode(&raw) != nil || name != "data" && bytes.Equal(raw, []byte("null")) {
			return Event{}, ErrInvalid
		}
	}
	if _, err := fields.Token(); err != nil {
		return Event{}, ErrInvalid
	}
	if _, err := fields.Token(); err != io.EOF {
		return Event{}, ErrInvalid
	}
	var e Event
	if json.Unmarshal(wire, &e) != nil || e.Validate() != nil {
		return Event{}, ErrInvalid
	}
	return e, nil
}

// CheckPayload invokes a pure, application-owned validator for a declared
// type/schema. Unregistered types and all validator failures are sanitized.
func (e Event) CheckPayload(schema string, validate func(json.RawMessage) error) error {
	if validate == nil || e.DataSchema != schema || validate(e.Data) != nil {
		return ErrSchema
	}
	return nil
}
