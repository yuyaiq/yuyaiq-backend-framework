// Package openapicheck verifies real HTTP responses in opt-in contract tests.
// It does not authorize requests, start a proxy, or resolve type URIs.
package openapicheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	maxOperations    = 128
	maxHeaders       = 24
	maxMedia         = 12
	maxResponseCases = 24
)

var (
	ErrDocument         = errors.New("invalid contract document")
	ErrSchemaDefinition = errors.New("invalid response schema definition")
	ErrSyntax           = errors.New("invalid or ambiguous document encoding")
	ErrProfile          = errors.New("feature outside supported contract profile")
	ErrReference        = errors.New("reference not permitted or unresolved")
	ErrLimit            = errors.New("contract verification resource limit exceeded")
	ErrRead             = errors.New("unable to read complete input")
	ErrCanceled         = errors.New("contract verification canceled")
	ErrOperation        = errors.New("request does not identify a documented operation")
	ErrAssociation      = errors.New("response is not associated with the supplied request")
	ErrStatus           = errors.New("undocumented response status")
	ErrMediaType        = errors.New("unexpected response media type")
	ErrHeader           = errors.New("missing or invalid contract response header")
	ErrBody             = errors.New("unexpected or missing response body")
	ErrSchema           = errors.New("response does not satisfy its documented schema")
	ErrProblemStatus    = errors.New("problem status does not match HTTP status")
)

// Error is a stable category plus a response status where available. It never
// contains traffic, URLs, header values or library diagnostics.
type Error struct {
	Category error
	Status   int
}

func (e *Error) Error() string {
	if e.Status == 0 {
		return e.Category.Error()
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Category)
}
func (e *Error) Unwrap() error { return e.Category }

type routeKey struct{ method, path string }
type responseCase struct {
	media   map[string]*jsonschema.Schema
	headers []headerRule
}
type headerRule struct {
	name, kind string
	required   bool
	schema     *jsonschema.Schema
}

// Contract is read-only after Load and safe to share across independent HTTP calls.
type Contract struct {
	router routers.Router
	ops    map[routeKey]map[string]responseCase
}

var segmentPattern = regexp.MustCompile(`^(?:[A-Za-z0-9_.~-]+|\{[A-Za-z0-9_.-]+\})$`)
var templatePart = regexp.MustCompile(`\{[^}]+\}`)
var headerPattern = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_\x60|~-]+$")

func validPath(path string, templates bool) bool {
	if path == "/" {
		return true
	}
	if len(path) > 512 || !strings.HasPrefix(path, "/") {
		return false
	}
	for part := range strings.SplitSeq(path[1:], "/") {
		if !segmentPattern.MatchString(part) || part == "." || part == ".." || (!templates && strings.HasPrefix(part, "{")) {
			return false
		}
	}
	return true
}

// Treat ambiguous overlaps between templated paths as a load error rather
// than relying on router insertion order. Exact paths still have priority.
func ambiguousTemplates(a, b string) bool {
	if !strings.Contains(a, "{") || !strings.Contains(b, "{") {
		return false
	}
	aa, bb := strings.Split(a, "/"), strings.Split(b, "/")
	if len(aa) != len(bb) {
		return false
	}
	for i, x := range aa {
		y := bb[i]
		if x != y && !strings.HasPrefix(x, "{") && !strings.HasPrefix(y, "{") {
			return false
		}
	}
	return true
}

func validateServers(ss openapi3.Servers) error {
	if len(ss) > 1 {
		return ErrProfile
	}
	for _, server := range ss {
		if server == nil || len(server.Variables) != 0 || strings.ContainsAny(server.URL, "{}") {
			return ErrProfile
		}
		u, err := url.Parse(server.URL)
		if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
			return ErrProfile
		}
		if u.IsAbs() {
			if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return ErrProfile
			}
		} else if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return ErrProfile
		}
		if p := strings.TrimSuffix(u.Path, "/"); p != "" && !validPath(p, false) {
			return ErrProfile
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Load reads at most MaxContractBytes from source, which stays caller-owned.
// It never opens files or URLs. Only a profile with explicit, local components
// and bounded, nonrecursive schemas can be used for response verification.
func Load(ctx context.Context, source io.Reader) (*Contract, error) {
	if ctx == nil || source == nil {
		return nil, ErrDocument
	}
	b, err := readBounded(ctx, source, MaxContractBytes)
	if err != nil {
		return nil, err
	}
	raw, err := parseContract(b)
	if err != nil {
		return nil, err
	}
	version, _ := raw["openapi"].(string)
	if version != "3.0.3" && version != "3.1.2" {
		return nil, ErrProfile
	}
	if len(get(raw, "paths")) > maxOperations {
		return nil, ErrLimit
	}
	refs := 0
	if err := safeRefs(raw, refDocument, version == "3.1.2", &refs); err != nil {
		return nil, err
	}
	normalized, err := json.Marshal(raw)
	if err != nil {
		return nil, ErrDocument
	}
	loader := openapi3.NewLoader()
	loader.Context = ctx
	loader.IsExternalRefsAllowed = false
	loader.ReadFromURIFunc = func(*openapi3.Loader, *url.URL) ([]byte, error) { return nil, ErrReference }
	doc, err := loader.LoadFromData(normalized)
	if ctx.Err() != nil {
		return nil, ErrCanceled
	}
	if err != nil {
		return nil, ErrDocument
	}
	if err := doc.Validate(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, ErrCanceled
		}
		return nil, ErrDocument
	}
	if err := validateServers(doc.Servers); err != nil {
		return nil, err
	}
	if doc.Paths == nil {
		return nil, ErrDocument
	}
	c := &Contract{ops: map[routeKey]map[string]responseCase{}}
	schemas := newCompiler(raw, version == "3.0.3")
	seen := map[string]bool{}
	shapeSeen := map[string]bool{}
	var shapes []string
	for _, path := range sortedKeys(doc.Paths.Map()) {
		if ctx.Err() != nil {
			return nil, ErrCanceled
		}
		item := doc.Paths.Value(path)
		if !validPath(path, true) || item == nil || item.Ref != "" {
			return nil, ErrProfile
		}
		shape := templatePart.ReplaceAllString(path, "{}")
		if shapeSeen[shape] {
			return nil, ErrProfile
		}
		for _, existing := range shapes {
			if ambiguousTemplates(existing, path) {
				return nil, ErrProfile
			}
		}
		shapes = append(shapes, path)
		shapeSeen[shape] = true
		if len(item.Servers) > 0 {
			return nil, ErrProfile
		}
		for _, method := range sortedKeys(item.Operations()) {
			op := item.GetOperation(method)
			if len(c.ops) >= maxOperations {
				return nil, ErrLimit
			}
			if op == nil || op.Servers != nil {
				return nil, ErrProfile
			}
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE":
			default:
				return nil, ErrProfile
			}
			if op.OperationID != "" {
				if seen[op.OperationID] {
					return nil, ErrDocument
				}
				seen[op.OperationID] = true
			}
			source := get(get(get(raw, "paths"), path), strings.ToLower(method))
			cases, err := compileResponses(schemas, get(source, "responses"))
			if err != nil {
				return nil, err
			}
			c.ops[routeKey{method, path}] = cases
		}
	}
	if len(c.ops) == 0 {
		return nil, ErrDocument
	}
	c.router, err = gorillamux.NewRouter(doc)
	if err != nil {
		return nil, ErrProfile
	}
	if ctx.Err() != nil {
		return nil, ErrCanceled
	}
	return c, nil
}

func (c *compiler) deref(m map[string]any, kind string) (map[string]any, error) {
	seen := map[string]bool{}
	for {
		if m == nil {
			return nil, ErrDocument
		}
		val, exists := m["$ref"]
		if !exists {
			return m, nil
		}
		ref, ok := val.(string)
		if !ok || len(m) != 1 || seen[ref] || len(seen) >= 24 {
			return nil, ErrReference
		}
		v, err := c.resolve(ref, kind)
		if err != nil {
			return nil, err
		}
		seen[ref] = true
		m, _ = v.(map[string]any)
	}
}
func exactStatus(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 100 && n <= 599 && len(s) == 3 && strconv.Itoa(n) == s
}
func rangeStatus(s string) bool { return len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1:] == "XX" }
func jsonMedia(s string) bool {
	return s == "application/json" || strings.HasPrefix(s, "application/") && strings.HasSuffix(s, "+json") && !strings.Contains(s, "*")
}

func compileResponses(c *compiler, responses map[string]any) (map[string]responseCase, error) {
	if len(responses) == 0 {
		return nil, ErrDocument
	}
	if len(responses) > maxResponseCases {
		return nil, ErrLimit
	}
	out := make(map[string]responseCase, len(responses))
	for _, key := range sortedKeys(responses) {
		if strings.HasPrefix(key, "x-") {
			continue
		}
		if key != "default" && !exactStatus(key) && !rangeStatus(key) {
			return nil, ErrProfile
		}
		spec, err := c.deref(get(responses, key), "responses")
		if err != nil {
			return nil, err
		}
		item := responseCase{}
		content := get(spec, "content")
		if len(content) > maxMedia {
			return nil, ErrLimit
		}
		if len(content) > 0 {
			item.media = map[string]*jsonschema.Schema{}
			for _, name := range sortedKeys(content) {
				mimeName, p, err := mime.ParseMediaType(name)
				if err != nil || len(p) != 0 || !jsonMedia(mimeName) {
					return nil, ErrProfile
				}
				if _, ok := item.media[mimeName]; ok {
					return nil, ErrDocument
				}
				raw, ok := get(content, name)["schema"]
				if !ok {
					return nil, ErrProfile
				}
				sc, err := c.compile(raw)
				if err != nil {
					return nil, err
				}
				item.media[mimeName] = sc
			}
		}
		headers := get(spec, "headers")
		if len(headers) > maxHeaders {
			return nil, ErrLimit
		}
		seen := map[string]bool{}
		for _, key := range sortedKeys(headers) {
			name := http.CanonicalHeaderKey(key)
			if !headerPattern.MatchString(key) || len(name) > 64 || name == "Content-Type" || seen[name] {
				return nil, ErrProfile
			}
			seen[name] = true
			h, err := c.deref(get(headers, key), "headers")
			if err != nil {
				return nil, err
			}
			for _, k := range []string{"style", "explode", "content"} {
				if _, ok := h[k]; ok {
					return nil, ErrProfile
				}
			}
			s := get(h, "schema")
			if _, ok := s["$ref"].(string); ok {
				if len(s) != 1 {
					return nil, ErrProfile
				}
				s, err = c.deref(s, "schemas")
				if err != nil {
					return nil, err
				}
			}
			kind, _ := s["type"].(string)
			switch kind {
			case "string", "integer", "number", "boolean":
			default:
				return nil, ErrProfile
			}
			v, err := c.compile(s)
			if err != nil {
				return nil, err
			}
			req, _ := h["required"].(bool)
			item.headers = append(item.headers, headerRule{name, kind, req, v})
		}
		out[key] = item
	}
	if len(out) == 0 {
		return nil, ErrDocument
	}
	return out, nil
}

func checkHeader(h http.Header, r headerRule) bool {
	values := h.Values(r.name)
	if len(values) == 0 {
		return !r.required
	}
	if len(values) != 1 || len(values[0]) > 1024 || strings.ContainsAny(values[0], "\r\n\x00") {
		return false
	}
	var v any = values[0]
	if r.kind != "string" {
		parsed, err := strictJSON([]byte(values[0]))
		if err != nil {
			return false
		}
		v = parsed
		if r.kind == "boolean" {
			if _, ok := v.(bool); !ok {
				return false
			}
		} else if _, ok := v.(json.Number); !ok {
			return false
		}
	}
	return r.schema.Validate(v) == nil
}

// CheckResponse owns and closes response.Body on every path. It returns a new
// response with an independent in-memory Body on success. Close that copy after
// consumption. Use the supplied request as passed to http.Client.Do (or
// explicitly pass the final request after redirect). It must be associated
// with the response; nothing is fetched or sent by this function.
func (c *Contract) CheckResponse(request *http.Request, response *http.Response) (*http.Response, error) {
	if response == nil {
		return nil, ErrAssociation
	}
	if response.Body != nil {
		defer response.Body.Close()
	}
	fail := func(category error) (*http.Response, error) { return nil, &Error{category, response.StatusCode} }
	if c == nil || request == nil || request.URL == nil || response.Request == nil || response.Request.URL == nil ||
		request.Method != response.Request.Method || request.Host != response.Request.Host || request.URL.String() != response.Request.URL.String() {
		return fail(ErrAssociation)
	}
	ctx := request.Context()
	if ctx.Err() != nil {
		return fail(ErrCanceled)
	}
	ep := request.URL.EscapedPath()
	if len(ep) > 2048 {
		return fail(ErrLimit)
	}
	for part := range strings.SplitSeq(ep, "/") {
		decoded, err := url.PathUnescape(part)
		if err != nil || !utf8.ValidString(decoded) || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, "/\\\x00\r\n") {
			return fail(ErrOperation)
		}
	}
	route, _, err := c.router.FindRoute(request)
	if err != nil {
		return fail(ErrOperation)
	}
	statuses, found := c.ops[routeKey{route.Method, route.Path}]
	if !found {
		return fail(ErrOperation)
	}
	status := response.StatusCode
	if status < 100 || status > 599 {
		return fail(ErrStatus)
	}
	spec, ok := statuses[strconv.Itoa(status)]
	if !ok {
		spec, ok = statuses[strconv.Itoa(status/100)+"XX"]
	}
	if !ok {
		spec, ok = statuses["default"]
	}
	if !ok {
		return fail(ErrStatus)
	}
	for _, hdr := range spec.headers {
		if !checkHeader(response.Header, hdr) {
			return fail(ErrHeader)
		}
	}
	var data []byte
	if len(spec.media) == 0 || status == http.StatusNoContent || status == http.StatusNotModified || request.Method == http.MethodHead {
		if response.Body != nil {
			data, err = readBounded(ctx, response.Body, 0)
			if errors.Is(err, ErrLimit) {
				return fail(ErrBody)
			}
			if err != nil {
				return fail(err)
			}
		}
	} else {
		ct := response.Header.Values("Content-Type")
		if len(ct) != 1 || len(ct[0]) > 512 {
			return fail(ErrMediaType)
		}
		media, params, err := mime.ParseMediaType(ct[0])
		if err != nil {
			return fail(ErrMediaType)
		}
		if charset, ok := params["charset"]; ok && !strings.EqualFold(charset, "utf-8") {
			return fail(ErrMediaType)
		}
		sc := spec.media[media]
		if sc == nil {
			return fail(ErrMediaType)
		}
		if response.Body == nil {
			return fail(ErrBody)
		}
		limit := int64(MaxResponseBytes)
		if media == "application/problem+json" {
			limit = MaxProblemBytes
		}
		data, err = readBounded(ctx, response.Body, limit)
		if err != nil {
			return fail(err)
		}
		if len(data) == 0 {
			return fail(ErrBody)
		}
		if response.ContentLength >= 0 && response.ContentLength != int64(len(data)) {
			return fail(ErrRead)
		}
		value, err := strictJSON(data)
		if err != nil {
			return fail(err)
		}
		if ctx.Err() != nil {
			return fail(ErrCanceled)
		}
		if sc.Validate(value) != nil {
			return fail(ErrSchema)
		}
		if media == "application/problem+json" {
			obj, ok := value.(map[string]any)
			if !ok {
				return fail(ErrSchema)
			}
			if ps, present := obj["status"]; present {
				n, ok := ps.(json.Number)
				if !ok {
					return fail(ErrProblemStatus)
				}
				// Only the literal HTTP integer is accepted in our Problem JSON profile.
				if n.String() != strconv.Itoa(status) {
					return fail(ErrProblemStatus)
				}
			}
		}
	}
	if ctx.Err() != nil {
		return fail(ErrCanceled)
	}
	copy := *response
	copy.Header = response.Header.Clone()
	copy.Trailer = response.Trailer.Clone()
	copy.Body = io.NopCloser(bytes.NewReader(data))
	return &copy, nil
}
