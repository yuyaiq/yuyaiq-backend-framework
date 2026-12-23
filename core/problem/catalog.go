package problem

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Definition declares a service-owned public response. Title and Detail must
// be reviewed public text, never an internal cause or request parameter.
type Definition struct {
	Code, Type, Title, Detail string
	Status                    int
	Fields                    []FieldRule
	Extensions                []ExtensionRule
}

// Limits for the opt-in profile; they do not constrain the historical writer.
const (
	MaxDefinitions   = 128
	MaxFieldErrors   = 32
	MaxPointerBytes  = 256
	MaxPointerTokens = 16
	MaxExtensions    = 8
	MaxDocumentBytes = 8192
	MaxSafeInteger   = 1<<53 - 1
	FallbackCode     = "YBF_INTERNAL_ERROR"
)

type errorKind string

func (e errorKind) Error() string { return string(e) }

// Errors report fixed categories without echoing any supplied input.
const (
	ErrInvalidCatalog     errorKind = "problem: invalid catalog"
	ErrUnknownCode        errorKind = "problem: code is not in catalog"
	ErrInvalidField       errorKind = "problem: invalid field errors"
	ErrInvalidExtension   errorKind = "problem: invalid extensions"
	ErrInvalidCorrelation errorKind = "problem: invalid correlation ID"
	ErrDocumentLimit      errorKind = "problem: document exceeds size limit"
	ErrEncoding           errorKind = "problem: document encoding failed"
	ErrTransport          errorKind = "problem: response write failed"
)

// DefinitionError identifies a zero-based position, never the rejected input.
// Index is -1 for a catalog-wide error.
type DefinitionError struct{ Index int }

func (e DefinitionError) Error() string {
	if e.Index < 0 {
		return ErrInvalidCatalog.Error()
	}
	return fmt.Sprintf("problem: invalid catalog definition at index %d", e.Index)
}
func (DefinitionError) Unwrap() error { return ErrInvalidCatalog }

type definition struct {
	details    Details
	fields     []fieldRule
	extensions map[string]extensionRule
}

// Catalog is immutable after NewCatalog. Its zero value contains no definitions.
type Catalog struct{ definitions map[string]definition }

var (
	codePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	urnPattern  = regexp.MustCompile(`^urn:([a-z0-9][a-z0-9-]{0,30}[a-z0-9]):[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?::[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)*$`)
	dnsLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	pathSegment = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._~-]*[a-z0-9])?$`)
	memberName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{2,31}$`)
)

func validType(typ string) bool {
	if len(typ) > 256 {
		return false
	}
	if m := urnPattern.FindStringSubmatch(typ); m != nil {
		return m[1] != "urn"
	}
	s, ok := strings.CutPrefix(typ, "https://")
	if !ok {
		return false
	}
	host, path, ok := strings.Cut(s, "/")
	if !ok || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	last := labels[len(labels)-1][0]
	if last < 'a' || last > 'z' {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if !pathSegment.MatchString(segment) {
			return false
		}
	}
	return true
}

func safeText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

func publicText(s string, max int) bool {
	return len(s) <= max && safeText(s) && strings.TrimSpace(s) == s
}

// NewCatalog validates and defensively copies the declarations.
func NewCatalog(defs []Definition) (*Catalog, error) {
	if len(defs) == 0 || len(defs) > MaxDefinitions {
		return nil, DefinitionError{Index: -1}
	}
	c := &Catalog{definitions: make(map[string]definition, len(defs))}
	types := make(map[string]struct{}, len(defs))
	for i, def := range defs {
		_, duplicateCode := c.definitions[def.Code]
		_, duplicateType := types[def.Type]
		if len(def.Code) > 64 || !codePattern.MatchString(def.Code) || def.Code == FallbackCode ||
			!validType(def.Type) || def.Status < 400 || def.Status > 599 || http.StatusText(def.Status) == "" ||
			def.Title == "" || !publicText(def.Title, 120) || !publicText(def.Detail, 512) ||
			duplicateCode || duplicateType {
			return nil, DefinitionError{Index: i}
		}
		fields, ok := compileFields(def.Fields)
		if !ok {
			return nil, DefinitionError{Index: i}
		}
		extensions, ok := compileExtensions(def.Extensions)
		if !ok {
			return nil, DefinitionError{Index: i}
		}
		types[def.Type] = struct{}{}
		c.definitions[def.Code] = definition{
			details: Details{Type: def.Type, Title: def.Title, Status: def.Status, Code: def.Code, Detail: def.Detail},
			fields:  fields, extensions: extensions,
		}
	}
	return c, nil
}

// Lookup returns a copy of the static public members for a declared code.
func (c *Catalog) Lookup(code string) (Details, bool) {
	if c == nil || len(code) > 64 {
		return Details{}, false
	}
	d, ok := c.definitions[code]
	return d.details, ok
}
