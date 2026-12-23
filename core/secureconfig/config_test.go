package secureconfig_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	sc "github.com/yuyaiq/yuyaiq-backend-framework/core/secureconfig"
)

func input(values map[string]string) sc.Lookup {
	return func(k string) (string, bool) { v, ok := values[k]; return v, ok }
}

func TestStringOptions(t *testing.T) {
	fallback := "baseline"
	tests := []struct {
		name   string
		values map[string]string
		opts   sc.StringOptions
		want   string
		code   sc.Code
	}{
		{"required_present", map[string]string{"KEY": " v "}, sc.StringOptions{Required: true}, " v ", ""},
		{"required_missing", nil, sc.StringOptions{Required: true}, "", sc.Missing},
		{"optional_missing", nil, sc.StringOptions{}, "", ""},
		{"explicit_empty", map[string]string{"KEY": ""}, sc.StringOptions{Required: true, AllowEmpty: true}, "", ""},
		{"forbid_empty_not_default", map[string]string{"KEY": ""}, sc.StringOptions{Default: &fallback}, "", sc.Empty},
		{"explicit_default", nil, sc.StringOptions{Default: &fallback}, "baseline", ""},
		{"contradictory_default", nil, sc.StringOptions{Required: true, Default: &fallback}, "", sc.Invalid},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			r := sc.New(input(c.values))
			if got := r.String("KEY", c.opts); got != c.want {
				t.Fatal("unexpected string")
			}
			requireReader(t, r, c.code)
		})
	}
}

func requireReader(t *testing.T, r *sc.Reader, c sc.Code) {
	t.Helper()
	err := r.Err()
	if c == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	var v *sc.ValidationError
	if !errors.As(err, &v) || len(v.Issues()) != 1 || v.Issues()[0].Code() != c {
		t.Fatalf("wrong diagnostic: %v", err)
	}
}

func TestTypedValues(t *testing.T) {
	cases := []struct {
		name, wire string
		read       func(*sc.Reader) int64
		expected   int64
		code       sc.Code
	}{
		{"bool_true", "true", func(r *sc.Reader) int64 {
			if r.Bool("FIELD", nil) {
				return 1
			}
			return 0
		}, 1, ""},
		{"bool_false", "false", func(r *sc.Reader) int64 {
			if r.Bool("FIELD", nil) {
				return 1
			}
			return 0
		}, 0, ""},
		{"bool_invalid", "True", func(r *sc.Reader) int64 { r.Bool("FIELD", nil); return 0 }, 0, sc.Invalid},
		{"int_min", "-2", integer, -2, ""}, {"int_max", "5", integer, 5, ""}, {"int_excess", "6", integer, 0, sc.OutOfRange},
		{"int_overflow", "9223372036854775808", integer, 0, sc.OutOfRange}, {"int_bad", "0x20", integer, 0, sc.Invalid},
		{"int_blank", "", integer, 0, sc.Empty},
		{"port_min", "1", port, 1, ""}, {"port_max", "65535", port, 65535, ""}, {"port_zero", "0", port, 0, sc.OutOfRange}, {"port_overflow", "65536", port, 0, sc.OutOfRange}, {"port_invalid", "+80", port, 0, sc.Invalid},
		{"duration_min", "1ms", duration, int64(time.Millisecond), ""}, {"duration_max", "1s", duration, int64(time.Second), ""},
		{"duration_outside", "2s", duration, 0, sc.OutOfRange}, {"duration_invalid", "000", duration, 0, sc.Invalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := sc.New(input(map[string]string{"FIELD": c.wire}))
			if c.read(r) != c.expected {
				t.Fatal("value mismatch")
			}
			requireReader(t, r, c.code)
		})
	}
}
func integer(r *sc.Reader) int64 { return r.Int("FIELD", -2, 5, nil) }
func port(r *sc.Reader) int64    { return int64(r.Port("FIELD", nil)) }
func duration(r *sc.Reader) int64 {
	return int64(r.Duration("FIELD", time.Millisecond, time.Second, nil))
}

func TestTypedDefaults(t *testing.T) {
	r := sc.New(input(nil))
	b, n, p, d := true, int64(3), uint16(65535), time.Second
	if !r.Bool("B", &b) || r.Int("N", 0, 3, &n) != 3 || r.Port("P", &p) != 65535 || r.Duration("D", 0, time.Second, &d) != time.Second || r.Err() != nil {
		t.Fatal("typed defaults not retained")
	}
	r = sc.New(input(nil))
	r.Int("N", 0, 2, &n)
	requireReader(t, r, sc.OutOfRange)
	r = sc.New(input(nil))
	r.Port("P", nil)
	requireReader(t, r, sc.Missing)
	r = sc.New(nil)
	r.Bool("B", nil)
	requireReader(t, r, sc.Invalid)
}

func TestSanitizedDeterministicAggregate(t *testing.T) {
	r := sc.New(input(map[string]string{"PASS": "sentinel.lab://opaque-input"}))
	r.String("Z", sc.StringOptions{Required: true})
	r.Int("PASS", 0, 10, nil)
	r.Bool("A", nil)
	r.String("path/opaque-input", sc.StringOptions{Required: true})
	err := r.Err()
	if err.Error() != "A: missing; PASS: invalid; Z: missing; configuration: invalid" || strings.Contains(fmt.Sprintf("%+v %#v", err, err), "opaque-input") || errors.Unwrap(err) != nil {
		t.Fatal("unexpected public diagnostic")
	}
	var v *sc.ValidationError
	if !errors.As(err, &v) || v.Issues()[0].Field() != "A" {
		t.Fatal("not typed")
	}
	copyOf := v.Issues()
	copyOf[0] = sc.Issue{}
	r.Bool("AA", nil)
	if v.Issues()[0].Field() != "A" || v.Error() == r.Err().Error() {
		t.Fatal("not an independent snapshot")
	}
}
