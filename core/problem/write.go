package problem

import (
	"encoding/json"
	"net/http"
)

// Occurrence contains only explicitly public, bounded response options.
type Occurrence struct {
	CorrelationID string
	Fields        []FieldError
	Extensions    []Extension
}

// ValidCorrelationID validates a nonempty wire correlation ID. The empty
// string is an omitted value for Occurrence, not a valid wire ID.
func ValidCorrelationID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Marshal validates an occurrence without performing I/O. It returns status
// and the complete wire body on success, or zero and nil on error.
func (c *Catalog) Marshal(code string, o Occurrence) (int, []byte, error) {
	if c == nil || len(code) > 64 {
		return 0, nil, ErrUnknownCode
	}
	d, ok := c.definitions[code]
	if !ok {
		return 0, nil, ErrUnknownCode
	}
	if o.CorrelationID != "" && !ValidCorrelationID(o.CorrelationID) {
		return 0, nil, ErrInvalidCorrelation
	}
	fields, err := selectFields(d.fields, o.Fields)
	if err != nil {
		return 0, nil, err
	}
	if len(o.Extensions) > MaxExtensions {
		return 0, nil, ErrInvalidExtension
	}
	out := map[string]any{
		"type": d.details.Type, "title": d.details.Title, "status": d.details.Status, "code": d.details.Code,
	}
	if d.details.Detail != "" {
		out["detail"] = d.details.Detail
	}
	if o.CorrelationID != "" {
		out["correlationId"] = o.CorrelationID
	}
	if len(fields) != 0 {
		out["errors"] = fields
	}
	for _, x := range o.Extensions {
		if len(x.name) > 32 {
			return 0, nil, ErrInvalidExtension
		}
		rule, ok := d.extensions[x.name]
		_, exists := out[x.name]
		if !ok || exists || x.kind != rule.kind {
			return 0, nil, ErrInvalidExtension
		}
		switch x.kind {
		case BooleanExtension:
			out[x.name] = x.b
		case IntegerExtension:
			if x.i < -MaxSafeInteger || x.i > MaxSafeInteger {
				return 0, nil, ErrInvalidExtension
			}
			out[x.name] = x.i
		case EnumExtension:
			if len(x.s) > 64 {
				return 0, nil, ErrInvalidExtension
			}
			if _, ok := rule.values[x.s]; !ok {
				return 0, nil, ErrInvalidExtension
			}
			out[x.name] = x.s
		}
	}
	body, err := json.Marshal(out)
	if err != nil {
		return 0, nil, ErrEncoding
	}
	if len(body) >= MaxDocumentBytes {
		return 0, nil, ErrDocumentLimit
	}
	return d.details.Status, append(body, '\n'), nil
}

func send(w http.ResponseWriter, status int, body []byte) error {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The opt-in writer owns its representation, not any prospective length
	// established by a handler before it decided to emit a problem.
	w.Header().Del("Content-Length")
	w.WriteHeader(status)
	if n, err := w.Write(body); err != nil || n != len(body) {
		return ErrTransport
	}
	return nil
}

// Write emits a fully constructed response. On invalid input it emits a safe
// fallback and returns the original fixed validation error, unless transport
// fails. It must be called before the response has been committed.
func (c *Catalog) Write(w http.ResponseWriter, code string, o Occurrence) error {
	status, body, err := c.Marshal(code, o)
	if err != nil {
		if transport := WriteFallback(w, o.CorrelationID); transport != nil {
			return transport
		}
		return err
	}
	return send(w, status, body)
}

// WriteFallback emits only the stable internal error and an optional valid
// correlation ID. It does not accept an internal error or diagnostic.
func WriteFallback(w http.ResponseWriter, correlationID string) error {
	const prefix = `{"type":"about:blank","title":"Internal Server Error","status":500,"code":"` + FallbackCode + `"`
	if ValidCorrelationID(correlationID) {
		return send(w, 500, []byte(prefix+`,"correlationId":"`+correlationID+`"}`+"\n"))
	}
	return send(w, 500, []byte(prefix+"}\n"))
}
