// Package openapi compiles an explicitly selected, bounded OpenAPI 3.1 contract.
// It does not inspect Go models, register handlers, enforce policy or perform I/O.
package openapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	Version          = "3.1.2"
	Dialect          = "https://spec.openapis.org/oas/3.1/dialect/base"
	MaxDocumentBytes = 1 << 20
	MaxOperations    = 128
)

var (
	ErrMetadata  = errors.New("openapi: invalid public metadata")
	ErrRoute     = errors.New("openapi: invalid or unmatched public route")
	ErrDuplicate = errors.New("openapi: duplicate or ambiguous declaration")
	ErrParameter = errors.New("openapi: invalid parameter")
	ErrSchema    = errors.New("openapi: invalid or unsupported schema")
	ErrResponse  = errors.New("openapi: invalid request or response representation")
	ErrReference = errors.New("openapi: invalid, missing or recursive local component reference")
	ErrSecurity  = errors.New("openapi: invalid documentary security requirement")
	ErrLimit     = errors.New("openapi: contract budget exceeded")
)

type Info struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
}

// Route represents an exact method and full-segment path template from the
// registration inventory. Public must be true for in-scope business routes.
type Route struct {
	Method, Path string
	Public       bool
}

type Operation struct {
	Method      string           `json:"-"`
	Path        string           `json:"-"`
	ID          string           `json:"operationId"`
	Summary     string           `json:"summary,omitempty"`
	Description string           `json:"description,omitempty"`
	Tags        []string         `json:"tags,omitempty"`
	Deprecated  bool             `json:"deprecated,omitempty"`
	Parameters  []Parameter      `json:"parameters,omitempty"`
	RequestBody *RequestBody     `json:"requestBody,omitempty"`
	Responses   map[int]Response `json:"responses"`
	// A list of named Bearer requirements (alternatives, not scopes).
	// Nil means no documentary requirement. It never changes enforcement.
	Bearer []string `json:"-"`
}

type Parameter struct {
	Name        string  `json:"name"`
	In          string  `json:"in"`
	Description string  `json:"description,omitempty"`
	Required    bool    `json:"required,omitempty"`
	Schema      *Schema `json:"schema"`
}

type Media struct {
	Schema *Schema `json:"schema"`
}

type RequestBody struct {
	Required bool             `json:"required,omitempty"`
	Content  map[string]Media `json:"content"`
}

type Response struct {
	Ref         string           `json:"$ref,omitempty"`
	Description string           `json:"description,omitempty"`
	Content     map[string]Media `json:"content,omitempty"`
}

type BearerMode string

const (
	JWT    BearerMode = "jwt"
	Opaque BearerMode = "opaque"
)

type Components struct {
	Schemas   map[string]*Schema
	Responses map[string]Response
	Bearer    map[string]BearerMode
}
type Contract struct {
	Info       Info
	Operations []Operation
	Components Components
}
type wireOperation struct {
	Operation
	Security []map[string][]string `json:"security,omitempty"`
}
type scheme struct {
	Type         string `json:"type"`
	Scheme       string `json:"scheme"`
	BearerFormat string `json:"bearerFormat,omitempty"`
	Description  string `json:"description"`
}
type wireComponents struct {
	Schemas         map[string]*Schema  `json:"schemas,omitempty"`
	Responses       map[string]Response `json:"responses,omitempty"`
	SecuritySchemes map[string]scheme   `json:"securitySchemes,omitempty"`
}

var identifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
var segment = regexp.MustCompile(`^[A-Za-z0-9_~.-]{1,100}$`)
var jsonMedia = regexp.MustCompile(`^application/(json|[a-z0-9][a-z0-9_.-]{0,63}\+json)$`)

func publicText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}
func methodOK(m string) bool {
	switch m {
	case "GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE":
		return true
	}
	return false
}
func routeParts(p string) ([]string, bool) {
	if p == "/" {
		return nil, true
	}
	if !strings.HasPrefix(p, "/") || len(p) > 512 {
		return nil, false
	}
	parts := strings.Split(p[1:], "/")
	if len(parts) > 20 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, x := range parts {
		if strings.HasPrefix(x, "{") && strings.HasSuffix(x, "}") {
			n := x[1 : len(x)-1]
			if !identifier.MatchString(n) || seen[n] {
				return nil, false
			}
			seen[n] = true
		} else if !segment.MatchString(x) || x == "." || x == ".." {
			return nil, false
		}
	}
	return parts, true
}
func overlapping(a, b string) bool {
	if a == b {
		return true
	}
	if !strings.Contains(a, "{") || !strings.Contains(b, "{") {
		return false
	}
	x, _ := routeParts(a)
	y, _ := routeParts(b)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] && !strings.HasPrefix(x[i], "{") && !strings.HasPrefix(y[i], "{") {
			return false
		}
	}
	return true
}

type routeKey struct{ method, path string }

// JSON checks the supplied registration inventory and compiles a canonical
// JSON artifact. Use only reviewed, declarative public metadata. This method
// never examines configuration, authenticates requests or fetches references.
func (c Contract) JSON(registered []Route) ([]byte, error) {
	if len(c.Operations) == 0 || len(c.Operations) > MaxOperations || len(registered) > 256 ||
		len(c.Components.Schemas) > 128 || len(c.Components.Responses) > 128 || len(c.Components.Bearer) > 16 {
		return nil, ErrLimit
	}
	if c.Info.Title == "" || c.Info.Version == "" || !publicText(c.Info.Title, 120) || !publicText(c.Info.Version, 64) || !publicText(c.Info.Description, 512) {
		return nil, ErrMetadata
	}
	routes := map[routeKey]bool{}
	for _, r := range registered {
		if _, ok := routeParts(r.Path); !ok || !methodOK(r.Method) {
			return nil, ErrRoute
		}
		k := routeKey{r.Method, r.Path}
		if _, dup := routes[k]; dup {
			return nil, ErrDuplicate
		}
		routes[k] = r.Public
	}
	v := validation{components: c.Components, active: map[string]bool{}, done: map[string]bool{}}
	for _, k := range keys(c.Components.Schemas) {
		if err := v.schemaRef("#/components/schemas/"+k, 0); err != nil {
			return nil, err
		}
	}
	for _, k := range keys(c.Components.Responses) {
		r := c.Components.Responses[k]
		if !identifier.MatchString(k) || r.Ref != "" {
			return nil, ErrReference
		}
		if _, err := v.response(r); err != nil {
			return nil, err
		}
	}
	schemes := map[string]scheme{}
	for _, k := range keys(c.Components.Bearer) {
		if !identifier.MatchString(k) {
			return nil, ErrSecurity
		}
		switch c.Components.Bearer[k] {
		case JWT:
			schemes[k] = scheme{"http", "bearer", "JWT", "Send a bearer access token; the service verifies JWTs."}
		case Opaque:
			schemes[k] = scheme{"http", "bearer", "", "Send a bearer access token; introspection is performed by the service, not the caller."}
		default:
			return nil, ErrSecurity
		}
	}
	paths := map[string]map[string]wireOperation{}
	ids := map[string]bool{}
	for _, op := range c.Operations {
		k := routeKey{op.Method, op.Path}
		if ids[op.ID] {
			return nil, ErrDuplicate
		}
		ids[op.ID] = true
		for p, methods := range paths {
			if p != op.Path && overlapping(p, op.Path) {
				return nil, ErrDuplicate
			}
			if p == op.Path {
				if _, ok := methods[strings.ToLower(op.Method)]; ok {
					return nil, ErrDuplicate
				}
			}
		}
		if !routes[k] {
			return nil, ErrRoute
		}
		delete(routes, k)
		if !identifier.MatchString(op.ID) || !publicText(op.Summary, 120) || !publicText(op.Description, 512) || len(op.Tags) > 16 {
			return nil, ErrMetadata
		}
		seen := map[string]bool{}
		for _, tag := range op.Tags {
			if !identifier.MatchString(tag) || seen[tag] {
				return nil, ErrMetadata
			}
			seen[tag] = true
		}
		parts, _ := routeParts(op.Path)
		if err := v.parameters(op.Parameters, parts); err != nil {
			return nil, err
		}
		if op.RequestBody != nil {
			switch op.Method {
			case "GET", "HEAD", "TRACE":
				return nil, ErrResponse
			}
			if len(op.RequestBody.Content) == 0 {
				return nil, ErrResponse
			}
			if err := v.content(op.RequestBody.Content); err != nil {
				return nil, err
			}
		}
		if len(op.Responses) == 0 || len(op.Responses) > 24 {
			return nil, ErrResponse
		}
		for _, status := range keys(op.Responses) {
			if status < 100 || status > 599 {
				return nil, ErrResponse
			}
			r, err := v.response(op.Responses[status])
			if err != nil {
				return nil, err
			}
			if len(r.Content) > 0 && (op.Method == http.MethodHead || status < 200 || status == 204 || status == 205 || status == 304) {
				return nil, ErrResponse
			}
		}
		if len(op.Bearer) > len(schemes) {
			return nil, ErrSecurity
		}
		seen = map[string]bool{}
		var security []map[string][]string
		for _, n := range op.Bearer {
			if _, ok := schemes[n]; !ok || seen[n] {
				return nil, ErrSecurity
			}
			seen[n] = true
			security = append(security, map[string][]string{n: {}})
		}
		if paths[op.Path] == nil {
			paths[op.Path] = map[string]wireOperation{}
		}
		paths[op.Path][strings.ToLower(op.Method)] = wireOperation{op, security}
	}
	for _, pub := range routes {
		if pub {
			return nil, ErrRoute
		}
	}
	out := struct {
		OpenAPI    string                              `json:"openapi"`
		Info       Info                                `json:"info"`
		Paths      map[string]map[string]wireOperation `json:"paths"`
		Components wireComponents                      `json:"components"`
	}{Version, c.Info, paths, wireComponents{c.Components.Schemas, c.Components.Responses, schemes}}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, ErrSchema
	}
	if len(b) >= MaxDocumentBytes {
		return nil, ErrLimit
	}
	return append(b, '\n'), nil
}
func keys[K ~int | ~string, V any](m map[K]V) []K {
	a := make([]K, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	slices.Sort(a)
	return a
}
func localName(ref, kind string) (string, bool) {
	s, ok := strings.CutPrefix(ref, "#/components/"+kind+"/")
	return s, ok && identifier.MatchString(s)
}
func (v *validation) response(r Response) (Response, error) {
	if r.Ref != "" {
		name, ok := localName(r.Ref, "responses")
		target, found := v.components.Responses[name]
		if !ok || !found || r.Description != "" || len(r.Content) != 0 || target.Ref != "" {
			return Response{}, ErrReference
		}
		return target, nil
	}
	if r.Description == "" || !publicText(r.Description, 256) {
		return Response{}, ErrResponse
	}
	if err := v.content(r.Content); err != nil {
		return Response{}, err
	}
	return r, nil
}
func (v *validation) content(m map[string]Media) error {
	if len(m) > 12 {
		return ErrLimit
	}
	for _, n := range keys(m) {
		if !jsonMedia.MatchString(n) {
			return ErrResponse
		}
		if err := v.schema(m[n].Schema, 0); err != nil {
			return err
		}
	}
	return nil
}
func (v *validation) parameters(params []Parameter, parts []string) error {
	if len(params) > 32 {
		return ErrLimit
	}
	path := map[string]bool{}
	for _, p := range parts {
		if strings.HasPrefix(p, "{") {
			path[p[1:len(p)-1]] = true
		}
	}
	seen := map[string]bool{}
	for _, p := range params {
		if !identifier.MatchString(p.Name) || !publicText(p.Description, 256) {
			return ErrParameter
		}
		n := p.Name
		switch p.In {
		case "path":
			if !path[n] || !p.Required {
				return ErrParameter
			}
			delete(path, n)
		case "query":
		case "header":
			n = strings.ToLower(n)
			switch n {
			case "x-correlation-id", "if-match", "if-none-match", "idempotency-key", "accept-language":
			default:
				return ErrParameter
			}
		default:
			return ErrParameter
		}
		k := p.In + ":" + n
		if seen[k] {
			return ErrDuplicate
		}
		seen[k] = true
		if err := v.schema(p.Schema, 0); err != nil {
			return err
		}
		if p.Schema.Ref != "" {
			return ErrParameter
		}
		switch p.Schema.Type {
		case "string", "integer", "number", "boolean":
		default:
			return ErrParameter
		}
	}
	if len(path) != 0 {
		return ErrParameter
	}
	return nil
}
