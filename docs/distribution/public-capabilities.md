# Public capability references (local candidate)

These references identify existing contracts, not production certification. The Products IAM pilot and OpenAPI checker are source-only reference examples; not among the 17 distributable libraries. Historic runtime labs and internal specifications are intentionally excluded.

## extensible-problem-details

Existing distributed references: `core/problem/catalog.go`, `core/problem/write.go`, `core/problem/fields.go`, `core/problem/extensions.go`, `core/problem/problemtest/check.go`, `core/examples/extensible-problem-details/main.go`.
Historical lab/spec references are not bundled. Declare public codes, pointers and scalar extensions explicitly; never serialize internal causes. Validate one immutable per-service catalog at startup; reuse request correlation from httpx.

## openapi-enterprise

Existing distributed references: `core/openapi/contract.go`.
Historical lab/spec references are not bundled. Documentary Bearer only; no HTTP exposure or reference retrieval. Public metadata must be reviewed. Generate an OpenAPI 3.1.2 JSON artifact from the exact in-scope HTTP registration inventory; validate with the separate build-only verifier.

## openapi-contract-verification

Existing distributed references: `tools/openapicheck/README.md`, `tools/openapicheck/check.go`, `tools/openapicheck/check_test.go`, `tools/openapicheck/lab/openapi.json`.
Historical lab/spec references are not bundled. Opt-in test tooling only. Contracts and response checks use bounded input and never resolve remote or filesystem references. Load an immutable contract once, then check associated HTTP responses. CheckResponse closes the original body and returns a fresh body for semantic assertions.

## postgres

Existing distributed references: `core/postgres/pool.go`, `core/postgres/transaction.go`, `core/postgres/transaction_test.go`, `core/tenant/tenant.go`.
Historical lab/spec references are not bundled. Use RLS and trusted tenant scope; never blindly retry unknown commits. Bound the pool; close it after dependents.

## iam-products

Existing distributed references: `examples/products-api/iamclient/client.go`, `examples/products-api/iamclient/client_test.go`.
Historical lab/spec references are not bundled. Reuse the Products pilot adapter for its specific decision contract; operation and exact-resource authorization stay in IAM. Construct with explicit trusted roots and credential source; close idle connections.

## service-http

Existing distributed references: `core/svchttp/client.go`, `core/svchttp/ambiguity_test.go`.
Historical lab/spec references are not bundled. Do not retry ambiguous writes without idempotency. Close the bounded transport after users drain.

## postgres-outbox

Existing distributed references: `core/postgresevents/store.go`, `core/postgresevents/relay.go`.
Historical lab/spec references are not bundled. Keep business and Outbox or Inbox in the same transaction; deduplicate durable effects. Retain Inbox through the declared replay horizon.

## durable-jobs

Existing distributed references: `core/postgresjobs/contract.go`, `core/postgresjobs/migrations/00001_jobs.sql`, `core/postgresjobs/sql_security_test.go`.
Historical lab/spec references are not bundled. Separate work and recovery privileges; never automatically replay unsafe unknown outcomes. Claim by effective PostgreSQL queue and tenant, not by Kind or Version. Every worker that can claim from the same queue and tenant must support all definitions and versions that can be present. Isolate incompatible definitions in separate PostgreSQL queues; different pools, logins or worker names alone do not isolate a shared table and tenant. Keep older definitions while pending, recoverable or rerunnable jobs can still use them. Shipment Summary registers only its own definition. Static validation does not guarantee runtime queue compatibility. Stop and drain workers before closing their pool.

## valkey

Existing distributed references: `adapters/valkeycache/cache.go`, `adapters/valkeycache/cache_test.go`.
Historical lab/spec references are not bundled. Opt-in cache; optimized PostgreSQL remains authoritative. Configure bounded admission; close before dropping resources.

## jetstream

Existing distributed references: `adapters/eventnats/transport.go`.
Historical lab/spec references are not bundled. Use TLS, ACL and the declared durable recovery profile; at-least-once only. Close bounded client; reconcile before retiring a stream generation.

## openbao

Existing distributed references: `adapters/openbao/client.go`, `adapters/openbao/real_test.go`.
Historical lab/spec references are not bundled. Use a workload credential source and least privilege. Close the optional client independently.

## otel

Existing distributed references: `adapters/otel/runtime.go`, `adapters/otel/jobs.go`, `adapters/otel/jobs_test.go`.
Historical lab/spec references are not bundled. Opt in; no job IDs, tenant IDs or payloads in metric labels. Stop producing signals before shutting down the provider.

## dynamic-database-credentials

Existing distributed references: `core/postgres/config.go`, `adapters/openbao/database.go`.
Historical lab/spec references are not bundled. Use verified TLS by default. File passwords or per-pool dynamic principals are explicit; OpenBao is optional. Verify connectivity before binding. Drain requests, close pools, close sources, then close the shared OpenBao client.

## secure-configuration

Existing distributed references: `core/secureconfig/config.go`, `core/secureconfig/secret.go`, `core/secureconfig/transport.go`, `core/examples/secure-configuration/main.go`.
Historical lab/spec references are not bundled. Opt in to field-only diagnostics and restrict plaintext to loopback. Linux secret reads require a deployment-controlled local mount and reject all symlinks. Validate configuration and initialize required file credentials before binding with Foundation. No reload or secret cache.

## durable-audit

Existing distributed references: `core/audit/event.go`, `core/audit/store.go`.
Historical lab/spec references are not bundled. Use trusted tenant and authenticated identity; declare facts and finite metadata, never request payloads. Build immutable events; only a provider-confirmed receipt represents durability.

## durable-audit-postgres

Existing distributed references: `adapters/postgresaudit/store.go`, `adapters/postgresaudit/migrations/00001_audit.sql`.
Historical lab/spec references are not bundled. Use least-privilege roles and transaction-scoped trusted tenant. No public read API or silent fallback. Apply versioned migration as owner; verify schema and use bounded PostgreSQL pool and local transactions.

## optional

Existing distributed references: `core/foundation/run.go`, `tools/ybfctl/main_test.go`.
Historical lab/spec references are not bundled.  

## worker

Existing distributed references: `core/postgresjobs/contract.go`, `tools/ybfctl/worker.go`, `tools/ybfctl/worker_test.go`.
Historical lab/spec references are not bundled.  

## api-basic

Existing distributed references: `core/openapi/contract.go`, `core/httpx/server.go`, `tools/ybfctl/main_test.go`.
Historical lab/spec references are not bundled.  

## relational-resource-crud/1

Existing distributed references: `tools/ybfctl/backend-fixtures/relational-inventory.json`, `tools/ybfctl/backend-fixtures/relational-scheduling.json`, `tools/ybfctl/backend-fixtures/relational-boundary.json`.
Historical lab/spec references are not bundled.  
