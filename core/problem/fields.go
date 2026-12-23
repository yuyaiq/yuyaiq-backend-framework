package problem

import (
	"slices"
	"strconv"
	"strings"
)

// FieldRule allowlists a schema pointer and code. IndexTokens are zero-based
// token positions where a declared "*" accepts a bounded array index.
type FieldRule struct {
	Pointer     string
	Code        string
	IndexTokens []int
}

// FieldError carries no rejected value, message or internal cause.
type FieldError struct {
	Pointer string `json:"pointer"`
	Code    string `json:"code"`
}

type fieldRule struct {
	tokens []string
	code   string
	mask   uint16
}

// Pointer builds a pointer from trusted schema tokens with RFC 6901 escaping.
func Pointer(tokens ...string) (string, error) {
	if len(tokens) == 0 || len(tokens) > MaxPointerTokens {
		return "", ErrInvalidField
	}
	var b strings.Builder
	for _, token := range tokens {
		if len(token) >= MaxPointerBytes || !safeText(token) {
			return "", ErrInvalidField
		}
		b.WriteByte('/')
		for i := range len(token) {
			switch token[i] {
			case '~':
				b.WriteString("~0")
			case '/':
				b.WriteString("~1")
			default:
				b.WriteByte(token[i])
			}
			if b.Len() > MaxPointerBytes {
				return "", ErrInvalidField
			}
		}
		if b.Len() > MaxPointerBytes {
			return "", ErrInvalidField
		}
	}
	return b.String(), nil
}

func pointerTokens(pointer string) ([]string, bool) {
	if len(pointer) == 0 || len(pointer) > MaxPointerBytes || pointer[0] != '/' || !safeText(pointer) {
		return nil, false
	}
	tokens := strings.Split(pointer[1:], "/")
	if len(tokens) > MaxPointerTokens {
		return nil, false
	}
	for i, token := range tokens {
		if !strings.Contains(token, "~") {
			continue
		}
		var b strings.Builder
		for j := 0; j < len(token); j++ {
			switch {
			case token[j] != '~':
				b.WriteByte(token[j])
			case j+1 < len(token) && token[j+1] == '0':
				b.WriteByte('~')
				j++
			case j+1 < len(token) && token[j+1] == '1':
				b.WriteByte('/')
				j++
			default:
				return nil, false
			}
		}
		tokens[i] = b.String()
	}
	return tokens, true
}

func compileFields(rules []FieldRule) ([]fieldRule, bool) {
	if len(rules) > MaxFieldErrors {
		return nil, false
	}
	out := make([]fieldRule, 0, len(rules))
	for _, r := range rules {
		tokens, ok := pointerTokens(r.Pointer)
		if !ok || len(r.Code) > 64 || !codePattern.MatchString(r.Code) || len(r.IndexTokens) > len(tokens) {
			return nil, false
		}
		var mask uint16
		for _, i := range r.IndexTokens {
			if i < 0 || i >= len(tokens) || tokens[i] != "*" || mask&(1<<i) != 0 {
				return nil, false
			}
			mask |= 1 << i
		}
		for _, previous := range out {
			if previous.code == r.Code && previous.mask == mask && slices.Equal(previous.tokens, tokens) {
				return nil, false
			}
		}
		out = append(out, fieldRule{tokens, r.Code, mask})
	}
	return out, true
}

func validIndex(token string) bool {
	if len(token) == 0 || len(token) > 5 || (len(token) > 1 && token[0] == '0') {
		return false
	}
	for i := range len(token) {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(token, 10, 16)
	return err == nil
}

func (r fieldRule) matches(tokens []string, code string) bool {
	if r.code != code || len(r.tokens) != len(tokens) {
		return false
	}
	for i, expected := range r.tokens {
		if r.mask&(1<<i) != 0 {
			if !validIndex(tokens[i]) {
				return false
			}
		} else if expected != tokens[i] {
			return false
		}
	}
	return true
}

func selectFields(declared []fieldRule, fields []FieldError) ([]FieldError, error) {
	if len(fields) > MaxFieldErrors {
		return nil, ErrInvalidField
	}
	if len(fields) == 0 {
		return nil, nil
	}
	out := make([]FieldError, 0, len(fields))
	for _, field := range fields {
		tokens, ok := pointerTokens(field.Pointer)
		if !ok || len(field.Code) > 64 || !slices.ContainsFunc(declared, func(rule fieldRule) bool {
			return rule.matches(tokens, field.Code)
		}) {
			return nil, ErrInvalidField
		}
		out = append(out, field)
	}
	slices.SortFunc(out, func(a, b FieldError) int {
		if n := strings.Compare(a.Pointer, b.Pointer); n != 0 {
			return n
		}
		return strings.Compare(a.Code, b.Code)
	})
	return slices.Compact(out), nil
}
