package introspectionsecurity

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var invalidJSON = errors.New("introspectionsecurity: invalid JSON object")

// object refuses ambiguous names (including escaped equivalents), extra JSON
// documents and excessive depth before performing typed field extraction.
func object(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, invalidJSON
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := walkJSON(d, 0); err != nil {
		return nil, invalidJSON
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, invalidJSON
	}
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil || o == nil {
		return nil, invalidJSON
	}
	return o, nil
}

func walkJSON(d *json.Decoder, depth int) error {
	if depth > 24 {
		return invalidJSON
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	if s, ok := t.(string); ok && strings.ContainsRune(s, utf8.RuneError) {
		return invalidJSON
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			s, ok := k.(string)
			if err != nil || !ok || strings.ContainsRune(s, utf8.RuneError) || seen[s] {
				return invalidJSON
			}
			seen[s] = true
			if err := walkJSON(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := walkJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

func field(o map[string]json.RawMessage, k string, max int) (string, bool) {
	var s string
	if json.Unmarshal(o[k], &s) != nil || !identifier(s, max) {
		return "", false
	}
	return s, true
}
