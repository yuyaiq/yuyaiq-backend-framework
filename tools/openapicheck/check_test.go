package openapicheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
)

const contractJSON = `{
 "openapi":"3.1.2","info":{"title":"Test","version":"1"},
 "servers":[{"url":"/v1"}],
 "paths":{"/records/{id}":{"get":{"operationId":"getRecord",
  "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
  "responses":{
   "200":{"description":"data","headers":{"X-Revision":{"required":true,"schema":{"type":"integer","minimum":1}}},"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Record"}}}},
   "204":{"description":"empty"},
   "2XX":{"description":"other success"},
   "default":{"$ref":"#/components/responses/Problem"}
  }
 }}},"components":{
  "schemas":{"Record":{"type":"object","required":["id","state","note"],"additionalProperties":false,"properties":{
    "id":{"type":"integer","maximum":9007199254740993,"minimum":9007199254740991},
    "state":{"type":"string","enum":["ready"],"default":"ready"},"note":{"type":["string","null"],"maxLength":4}
  }}},
  "responses":{"Problem":{"description":"failure","content":{"application/problem+json":{"schema":{"type":"object","required":["type","title","status","code"],"properties":{"type":{"type":"string"},"title":{"type":"string"},"status":{"type":"integer"},"code":{"type":"string"}}}}}}}
 }
}`
const record = `{"id":9007199254740993,"state":"ready","note":null}`
const problemJSON = `{"type":"about:blank","title":"Not found","status":404,"code":"NOT_FOUND"}`
const requestURL = "http://example.test/v1/records/12?fixture=do-not-reflect"
const yamlDoc = `
openapi: 3.0.3
info: {title: Test, version: '1'}
paths:
  /number:
    get:
      responses:
        '200':
          description: Nullable example
          content:
            application/json:
              schema:
                type: integer
                nullable: true
                minimum: 1
                exclusiveMinimum: true
                maximum: 9007199254740993
                default: 3
`

func loadTest(tb testing.TB, s string) *Contract {
	tb.Helper()
	c, err := Load(context.Background(), strings.NewReader(s))
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

type flaggedBody struct {
	io.Reader
	closed bool
}

func (b *flaggedBody) Close() error { b.closed = true; return nil }
func fixture(method, target string, status int, media, rev, body string) (*http.Request, *http.Response, *flaggedBody) {
	req, _ := http.NewRequest(method, target, nil)
	h := make(http.Header)
	if media != "" {
		h.Set("Content-Type", media)
	}
	if rev != "" {
		h.Set("X-Revision", rev)
	}
	b := &flaggedBody{Reader: strings.NewReader(body)}
	return req, &http.Response{StatusCode: status, Request: req, Header: h, Body: b, ContentLength: int64(len(body))}, b
}
func TestWireContract(t *testing.T) {
	c := loadTest(t, contractJSON)
	cases := []struct {
		name, method, target string
		status               int
		media, rev, body     string
		want                 error
	}{
		{"exact", "GET", requestURL, 200, "application/json; charset=UTF-8", "1", record, nil},
		{"range", "GET", requestURL, 202, "", "", "", nil},
		{"empty", "GET", requestURL, 204, "", "", "", nil},
		{"default", "GET", requestURL, 404, "application/problem+json", "", problemJSON, nil},
		{"wrong-method", "POST", requestURL, 200, "application/json", "1", record, ErrOperation},
		{"missing-prefix", "GET", "http://example.test/records/12", 200, "application/json", "1", record, ErrOperation},
		{"missing-route", "GET", "http://example.test/v1/other/12", 200, "application/json", "1", record, ErrOperation},
		{"wrong-state", "GET", requestURL, 201, "application/json", "1", record, ErrBody},
		{"missing-header", "GET", requestURL, 200, "application/json", "", record, ErrHeader},
		{"bad-header", "GET", requestURL, 200, "application/json", "0", record, ErrHeader},
		{"wrong-media", "GET", requestURL, 200, "text/plain", "1", record, ErrMediaType},
		{"wrong-charset", "GET", requestURL, 200, "application/json; charset=latin1", "1", record, ErrMediaType},
		{"missing-body", "GET", requestURL, 200, "application/json", "1", "", ErrBody},
		{"forbidden-body", "GET", requestURL, 204, "", "", "{}", ErrBody},
		{"required-not-defaulted", "GET", requestURL, 200, "application/json", "1", `{"id":9007199254740993,"note":null}`, ErrSchema},
		{"required-field-absent", "GET", requestURL, 200, "application/json", "1", `{"state":"ready","note":null}`, ErrSchema},
		{"number-precision", "GET", requestURL, 200, "application/json", "1", strings.Replace(record, "9007199254740993", "9007199254740994", 1), ErrSchema},
		{"nullable-only-note", "GET", requestURL, 200, "application/json", "1", strings.Replace(record, `"ready"`, "null", 1), ErrSchema},
		{"enum", "GET", requestURL, 200, "application/json", "1", strings.Replace(record, "ready", "closed", 1), ErrSchema},
		{"type", "GET", requestURL, 200, "application/json", "1", strings.Replace(record, "9007199254740993", `"9007199254740993"`, 1), ErrSchema},
		{"constraint", "GET", requestURL, 200, "application/json", "1", strings.Replace(record, "null", `"longer"`, 1), ErrSchema},
		{"unpaired-surrogate", "GET", requestURL, 200, "application/json", "1", strings.Replace(record, "null", `"\uD800"`, 1), ErrSyntax},
		{"invalid-utf8", "GET", requestURL, 200, "application/json", "1", strings.Replace(record, "null", "\"\xff\"", 1), ErrSyntax},
		{"duplicate", "GET", requestURL, 200, "application/json", "1", strings.TrimSuffix(record, "}") + `,"note":null}`, ErrSyntax},
		{"trailing", "GET", requestURL, 200, "application/json", "1", record + "{}", ErrSyntax},
		{"truncated-json", "GET", requestURL, 200, "application/json", "1", record[:len(record)-1], ErrSyntax},
		{"depth", "GET", requestURL, 200, "application/json", "1", strings.Repeat("[", 50) + "1" + strings.Repeat("]", 50), ErrLimit},
		{"number-budget", "GET", requestURL, 200, "application/json", "1", "1e257", ErrLimit},
		{"limit-body", "GET", requestURL, 200, "application/json", "1", strings.Repeat(" ", MaxResponseBytes+1), ErrLimit},
		{"wrong-problem-status", "GET", requestURL, 404, "application/problem+json", "", strings.Replace(problemJSON, "404", "409", 1), ErrProblemStatus},
		{"limit-problem", "GET", requestURL, 404, "application/problem+json", "", strings.Repeat(" ", MaxProblemBytes+1), ErrLimit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, r, b := fixture(tc.method, tc.target, tc.status, tc.media, tc.rev, tc.body)
			checked, err := c.CheckResponse(req, r)
			if !b.closed {
				t.Error("unclosed original body")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
			if err != nil {
				if checked != nil || strings.Contains(err.Error(), "do-not-reflect") {
					t.Fatal("unsanitized error or failed result exposed")
				}
				return
			}
			defer checked.Body.Close()
			payload, e := io.ReadAll(checked.Body)
			if e != nil || string(payload) != tc.body {
				t.Fatal("copy not byte-identical")
			}
		})
	}
}

func TestContractProfile(t *testing.T) {
	cases := []struct {
		name, doc string
		want      error
	}{
		{"external", strings.Replace(contractJSON, "#/components/schemas/Record", "https://example.invalid/other", 1), ErrReference},
		{"escape", strings.Replace(contractJSON, "#/components/schemas/Record", "#/components/schemas/../Record", 1), ErrReference},
		{"missing", strings.Replace(contractJSON, "#/components/schemas/Record", "#/components/schemas/Unknown", 1), ErrDocument},
		{"unsupported-dialect", strings.Replace(contractJSON, `"openapi":`, `"jsonSchemaDialect":"https://example.invalid/schema","openapi":`, 1), ErrProfile},
		{"unsupported-keyword", strings.Replace(contractJSON, `"additionalProperties":false`, `"additionalProperties":false,"dependentRequired":{"note":["id"]}`, 1), ErrProfile},
		{"duplicate-json", strings.Replace(contractJSON, `"openapi":`, `"openapi":"3.1.2","openapi":`, 1), ErrSyntax},
		{"duplicate-yaml", yamlDoc + "openapi: 3.0.3\n", ErrSyntax},
		{"multiple-yaml", yamlDoc + "---\n{}", ErrSyntax},
		{"yaml-anchor", strings.Replace(yamlDoc, `{title: Test`, `&meta {title: Test`, 1), ErrProfile},
		{"invalid-doc", `{"openapi":"3.0.3"}`, ErrDocument},
		{"limit-contract", strings.Repeat(" ", MaxContractBytes+1), ErrLimit},
		{"recursion", strings.Replace(contractJSON, `"maxLength":4`, `"maxLength":4,"not":{"$ref":"#/components/schemas/Record"}`, 1), ErrReference},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(context.Background(), strings.NewReader(tc.doc))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
		})
	}
}

func TestNullable30AndExclusive(t *testing.T) {
	c := loadTest(t, yamlDoc)
	for _, tc := range []struct {
		body string
		want error
	}{{"null", nil}, {"2", nil}, {"1", ErrSchema}, {"9007199254740993", nil}, {"9007199254740994", ErrSchema}, {"", ErrBody}} {
		t.Run(tc.body, func(t *testing.T) {
			q, r, _ := fixture("GET", "http://example.test/number", 200, "application/json", "", tc.body)
			checked, err := c.CheckResponse(q, r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
			if checked != nil {
				checked.Body.Close()
			}
		})
	}
	q, r, _ := fixture("GET", "http://example.test/number", 418, "application/json", "", "2")
	if _, err := c.CheckResponse(q, r); !errors.Is(err, ErrStatus) {
		t.Fatal(err)
	}
}

func TestTruncationCancellationAndConcurrentReuse(t *testing.T) {
	c := loadTest(t, contractJSON)
	q, r, b := fixture("GET", requestURL, 200, "application/json", "1", record)
	r.ContentLength++
	if _, err := c.CheckResponse(q, r); !errors.Is(err, ErrRead) || !b.closed {
		t.Fatalf("truncation got %v", err)
	}
	q, r, b = fixture("GET", requestURL, 200, "application/json", "1", record)
	ctx, cancel := context.WithCancel(q.Context())
	cancel()
	q = q.WithContext(ctx)
	if _, err := c.CheckResponse(q, r); !errors.Is(err, ErrCanceled) || !b.closed {
		t.Fatalf("canceled check got %v", err)
	}
	if _, err := Load(ctx, strings.NewReader(contractJSON)); !errors.Is(err, ErrCanceled) {
		t.Fatalf("canceled load got %v", err)
	}
	q, r, b = fixture("GET", requestURL, 200, "application/json", "1", record)
	other, _ := http.NewRequest("GET", "http://example.test/v1/records/13", nil)
	if _, err := c.CheckResponse(other, r); !errors.Is(err, ErrAssociation) || !b.closed {
		t.Fatalf("foreign request got %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Go(func() {
			q, r, _ := fixture("GET", requestURL, 200, "application/json", "1", record)
			checked, err := c.CheckResponse(q, r)
			if err != nil {
				t.Error(err)
				return
			}
			checked.Body.Close()
		})
	}
	wg.Wait()
}

func TestCanonicalDocumentsLoad(t *testing.T) {
	for _, path := range []string{"../../examples/products-api/openapi.yaml", "../../examples/shipment-summary/contract.openapi.json"} {
		t.Run(path, func(t *testing.T) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err = Load(context.Background(), f); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func BenchmarkChecker(b *testing.B) {
	equivalent31 := strings.NewReplacer("openapi: 3.0.3", "openapi: 3.1.2", "type: integer\n                nullable: true", "type: [integer, \"null\"]", "minimum: 1\n                exclusiveMinimum: true", "exclusiveMinimum: 1").Replace(yamlDoc)
	for _, tc := range []struct{ name, doc, url, body, header string }{
		{"30", yamlDoc, "http://example.test/number", "2", ""},
		{"31", equivalent31, "http://example.test/number", "2", ""},
	} {
		b.Run("load-"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				loadTest(b, tc.doc)
			}
		})
		b.Run("check-"+tc.name, func(b *testing.B) {
			c := loadTest(b, tc.doc)
			b.ReportAllocs()
			for b.Loop() {
				q, r, _ := fixture("GET", tc.url, 200, "application/json", tc.header, tc.body)
				checked, err := c.CheckResponse(q, r)
				if err != nil {
					b.Fatal(err)
				}
				checked.Body.Close()
			}
		})
		b.Run(fmt.Sprint("parallel-", tc.name), func(b *testing.B) {
			c := loadTest(b, tc.doc)
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					q, r, _ := fixture("GET", tc.url, 200, "application/json", tc.header, tc.body)
					checked, err := c.CheckResponse(q, r)
					if err != nil {
						b.Error(err)
						continue
					}
					checked.Body.Close()
				}
			})
		})
	}
}

func TestServerAndPathIdentity(t *testing.T) {
	source := strings.Replace(contractJSON, `"url":"/v1"`, `"url":"https://api.example.test/v1"`, 1)
	c := loadTest(t, source)
	for _, tc := range []struct {
		target string
		want   error
	}{
		{"https://api.example.test/v1/records/name", nil},
		{"https://api.example.test/v1/records/caf%C3%A9", nil},
		{"http://api.example.test/v1/records/name", ErrOperation},
		{"https://other.example.test/v1/records/name", ErrOperation},
		{"https://api.example.test/v1/records/a%2Fb", ErrOperation},
	} {
		t.Run(tc.target, func(t *testing.T) {
			q, r, _ := fixture("GET", tc.target, 200, "application/json", "1", record)
			checked, err := c.CheckResponse(q, r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
			if checked != nil {
				checked.Body.Close()
			}
		})
	}
	if !ambiguousTemplates("/a/{middle}/c", "/a/b/{end}") ||
		ambiguousTemplates("/a/b/c", "/a/b/{end}") ||
		ambiguousTemplates("/a/{middle}/c", "/a/{middle}/d") {
		t.Fatal("unexpected template ambiguity classification")
	}
}
