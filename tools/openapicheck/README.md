# OpenAPI response verification for YBF tests

Use the standalone module `github.com/yuyaiq/yuyaiq-backend-framework/tools/openapicheck`
where a test, laboratory or explicitly invoked tool must verify actual HTTP
responses independently from ogen. Nothing enables the verifier in a historical
profile, generator, application or runtime. This increment does not publish the
module. From a YBF checkout, use Go 1.27.5 and a local module replacement if
writing tests in another module.

```go
contract, err := openapicheck.Load(ctx, bytes.NewReader(canonicalOpenAPI))
if err != nil { return err }
response, err := client.Do(request)
if err != nil { return err }
checked, err := contract.CheckResponse(request, response)
if err != nil { return err }
defer checked.Body.Close()
// Optionally: return problemtest.Check(checked, catalog, code, occurrence)
```

The example uses seven executable statements (including three error guards,
excluding the optional semantic check). Load once per contract. Pin and supply
the original document explicitly, not a modified copy of the service's
published contract. Use a caller-owned HTTP client with deadlines. Request and
response must represent the same final method, URL and host. A redirect is not
silently validated as the original operation: explicitly select the final
request if that is the intended contract.

`CheckResponse` accepts and closes the original response body whether the
check passes or fails. The success value has a new reader over the exact read
bytes, a copied header map, and the same request metadata. Do not log the
snapshot: it can contain confidential data. To run more than one semantic
consumer, make independent readers from a deliberately retained byte slice.
Inspect safe categories with `errors.Is(err, openapicheck.ErrSchema)` (etc.);
no raw library error, input URL, body or request/response header is attached.

## Certified profile, not the whole specification

| Feature | Policy |
| --- | --- |
| OpenAPI | Exact 3.0.3, 3.1.2; JSON and JSON-compatible YAML without aliases, anchors, merge keys, non-string mapping keys or multiple documents. |
| References | Same-document `#/components/<kind>/<name>` only, validated by kin-openapi; response/schema/header references have no siblings in the supported profile. No external retrieval, file or network. Recursive expanded response schemas fail. |
| Operations | Method and case-sensitive, documented paths; full-segment templates; ambiguous overlaps rejected. Path identification is not validation of request bodies, query values or the schema of a path parameter. |
| Servers | Zero or one static server, root-relative or absolute HTTP(S). Nested overrides and variables rejected. No rewriting or discarding documented prefixes. |
| Status | Exact then class wildcard (`2XX`, etc.) then `default`. No status inference. |
| Headers | Required/optional, single scalar value and schema, bounded and case-insensitive. Arrays, objects, custom serialization and header content are rejected. |
| Bodies | Exact non-wildcard `application/json` or `application/*+json` types named in the contract; optional UTF-8 charset. Undocumented content, missing documented bodies and malformed or incomplete JSON fail. Bodyless status/method semantics: 204, 304 and HEAD cannot carry a body. |
| JSON Schema | Documented response subset of object/array/scalar types, required, properties, additionalProperties, item schema, bounds and lengths, enum, pattern (Go/RE2), bounded allOf/anyOf/oneOf/not, selected formats. 3.0 nullable and exclusive boolean bounds normalize without mutating the instance; 3.1 uses 2020-12 subset. Exact numbers use json.Number; defaults are annotations. |
| Formats | int32/int64 enforce exact signed width; float/double are descriptive; selected standard string formats are asserted. Other formats, dynamic references, external dialects, writeOnly=true and other non-profile response schema keywords are rejected rather than ignored. |
| Problem Details | `application/problem+json`, public typed fields from the service's schema and special status consistency if status is supplied. Use problemtest for the exact business meaning, field pointers, registered extensions, correlation ID and fallback code. No lookup of type or instance URIs. |
| Excluded | Authorization, request conformance, non-JSON payloads, custom schema vocabularies, production middleware, arbitrary charset/transcoding and full OpenAPI/JSON Schema breadth. |

The reference budget counts contract instructions, not instance data. A
property named `$ref` is a literal name; its schema is still checked for
actual references. Values in `example`, Example Object `value`, `enum`,
`default`, OpenAPI 3.1 `const` and schema `examples`, and recognized
`x-*` annotations do not trigger reference resolution. A Reference Object
in an OpenAPI `examples` map is still checked. These distinctions do not
relax the local-reference policy or the byte and depth limits.


Limits: 1 MiB input contract, 1 MiB body, 8192 bytes Problem Details, depth
48 and 16,384 tokens/nodes, numbers up to 128 bytes with exponents in
−256..256, 512 document references, 128 path entries and operations, 24 response cases per
operation, 12 media types per case, 24 headers per case, 1024 bytes per
header value, 2048 bytes per request path and bounded schema expansion (24
levels, 256 per schema, 8192 total). Cancellation is checked around bounded
reads and validation; a third-party reader that never returns cannot be
preempted by this package. Use timeouts with real HTTP and trusted, curated
contract documents; this is not a multi-tenant service for processing
arbitrary untrusted files.

## Run

```sh
cd tools/openapicheck
go test ./...
go test -race ./...
go test -run '^$' -bench . -benchmem
cd lab
go test -run TestRealHTTPAndProblemDetails -v
go run .
```

The LAB command prints a loopback URL on an ephemeral port and drains
through Foundation on SIGINT/SIGTERM. `lab/openapi.json` is its canonical
contract. The tests validate the genuine HTTP responses and include a
structurally valid conflict with the wrong expected business code.
The Products integration is opt-in: use a fresh isolated PostgreSQL cluster
bootstrapped with the repository's Products role fixture and set
`YBF_004G_PRODUCTS_MIGRATOR` and `YBF_004G_PRODUCTS_RUNTIME`. Never point it
at a shared or production database.

The checker pins `golang.org/x/text` to v0.44.0, a version already used in
YBF's Products and historical crosscheck modules. This avoids the advisory
versions pulled by the validator's default transitive graph. The pin is
exclusive to the new module; no existing dependency version was edited.
