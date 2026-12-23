// Package secureconfig provides opt-in startup validation. It neither selects a
// configuration source nor starts resources. Check Reader.Err before use.
package secureconfig

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Lookup distinguishes an absent value from a present empty value.
type Lookup func(key string) (value string, present bool)

type Code string

const (
	Missing                  Code = "missing"
	Empty                    Code = "empty"
	Invalid                  Code = "invalid"
	OutOfRange               Code = "out_of_range"
	Unavailable              Code = "unavailable"
	UnsafeFile               Code = "unsafe_file"
	TooLarge                 Code = "too_large"
	Changed                  Code = "changed"
	Unsupported              Code = "unsupported"
	PlaintextOutsideLoopback Code = "plaintext_outside_loopback"
)

// Issue contains only a consumer-defined field identifier and a fixed code.
// It deliberately has no cause and does not unwrap operating system errors.
type Issue struct {
	field string
	code  Code
}

func (i Issue) Field() string { return i.field }
func (i Issue) Code() Code    { return i.code }
func (i Issue) Error() string { return i.field + ": " + string(i.code) }

func validField(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
		if !letter && !(i > 0 && (c >= '0' && c <= '9' || c == '.' || c == '-')) {
			return false
		}
	}
	return true
}

func issue(field string, code Code) Issue {
	if !validField(field) {
		field = "configuration"
	}
	return Issue{field, code}
}

// ValidationError is a snapshot; Issues returns an independent copy.
type ValidationError struct{ issues []Issue }

func (e *ValidationError) Issues() []Issue { return slices.Clone(e.issues) }
func (e *ValidationError) Error() string {
	texts := make([]string, len(e.issues))
	for i, problem := range e.issues {
		texts[i] = problem.Error()
	}
	return strings.Join(texts, "; ")
}

// Reader belongs to one startup and is not safe for concurrent mutation.
// Field names must be developer-defined identifiers, never user data.
type Reader struct {
	lookup Lookup
	issues []Issue
}

func New(lookup Lookup) *Reader { return &Reader{lookup: lookup} }

type StringOptions struct {
	Required   bool
	AllowEmpty bool
	Default    *string
}

func (r *Reader) add(field string, code Code) { r.issues = append(r.issues, issue(field, code)) }

// Err returns an immutable diagnostic snapshot ordered by field and code.
func (r *Reader) Err() error {
	if len(r.issues) == 0 {
		return nil
	}
	out := slices.Clone(r.issues)
	slices.SortFunc(out, func(a, b Issue) int {
		if diff := strings.Compare(a.field, b.field); diff != 0 {
			return diff
		}
		return strings.Compare(string(a.code), string(b.code))
	})
	return &ValidationError{out}
}

func (r *Reader) value(field string) (string, bool, bool) {
	if !validField(field) || r.lookup == nil {
		r.add(field, Invalid)
		return "", false, false
	}
	v, ok := r.lookup(field)
	return v, ok, true
}

func (r *Reader) String(field string, opts StringOptions) string {
	if opts.Required && opts.Default != nil {
		r.add(field, Invalid)
		return ""
	}
	v, present, ok := r.value(field)
	if !ok {
		return ""
	}
	if !present {
		if opts.Required {
			r.add(field, Missing)
			return ""
		}
		if opts.Default == nil {
			return ""
		}
		v = *opts.Default
	}
	if v == "" && !opts.AllowEmpty {
		r.add(field, Empty)
	}
	return v
}

func read[T any](r *Reader, field string, defaultValue *T, parse func(string) (T, Code), valid func(T) bool) (zero T) {
	if defaultValue != nil && !valid(*defaultValue) {
		r.add(field, OutOfRange)
		return zero
	}
	raw, present, ok := r.value(field)
	if !ok {
		return zero
	}
	if !present {
		if defaultValue == nil {
			r.add(field, Missing)
			return zero
		}
		return *defaultValue
	}
	if raw == "" {
		r.add(field, Empty)
		return zero
	}
	v, code := parse(raw)
	if code != "" {
		r.add(field, code)
		return zero
	}
	if !valid(v) {
		r.add(field, OutOfRange)
		return zero
	}
	return v
}

// Bool accepts only true and false (case-sensitive).
func (r *Reader) Bool(field string, defaultValue *bool) bool {
	return read(r, field, defaultValue, func(s string) (bool, Code) {
		switch s {
		case "true":
			return true, ""
		case "false":
			return false, ""
		default:
			return false, Invalid
		}
	}, func(bool) bool { return true })
}

func decimal(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (r *Reader) Int(field string, min, max int64, defaultValue *int64) int64 {
	if min > max {
		r.add(field, Invalid)
		return 0
	}
	return read(r, field, defaultValue, func(s string) (int64, Code) {
		if !decimal(strings.TrimPrefix(s, "-")) {
			return 0, Invalid
		}
		n, e := strconv.ParseInt(s, 10, 64)
		if e != nil {
			return 0, OutOfRange
		}
		return n, ""
	}, func(n int64) bool { return n >= min && n <= max })
}

func parsePort(s string) (uint16, Code) {
	if !decimal(s) {
		return 0, Invalid
	}
	n, e := strconv.ParseUint(s, 10, 16)
	if e != nil || n == 0 {
		return 0, OutOfRange
	}
	return uint16(n), ""
}

// Port requires a usable TCP port (1..65535), not a dynamic-bind sentinel.
func (r *Reader) Port(field string, defaultValue *uint16) uint16 {
	return read(r, field, defaultValue, parsePort, func(n uint16) bool { return n != 0 })
}

func (r *Reader) Duration(field string, min, max time.Duration, defaultValue *time.Duration) time.Duration {
	if min > max {
		r.add(field, Invalid)
		return 0
	}
	return read(r, field, defaultValue, func(s string) (time.Duration, Code) {
		n, e := time.ParseDuration(s)
		if e != nil {
			return 0, Invalid
		}
		return n, ""
	}, func(n time.Duration) bool { return n >= min && n <= max })
}
