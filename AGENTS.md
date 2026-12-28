# YuyaIQ Backend Framework - agent onboarding

Use the public README, release kit and exact Go 1.27.5 toolchain. The
published CLI is v0.1.1-preview.1; local source changes are not published
until separately authorized. The local toolchain-bootstrap candidate prepares
Ogen/SQLC automatically with locked checksums before public Backend
generation; use an existing absolute private YBF_TOOL_CACHE_ROOT for clean
validation, never an arbitrary executable directory. Worker needs neither.
Keep bootstrap and generation timings distinct and preserve the canonical
manifest. Use `ybfctl backend describe` and validate
the application declaration before generation. Generate with
`backend generate-release ROOT VERIFIED_PUBLIC_KIT` (or worker equivalent)
and stdin JSON, never with private or simulation coordinates by accident.

Keep application code separate from this framework. Verify the kit hashes,
generated manifest and exact dependency graph; never add replace directives,
disable checksum verification or bypass native output guards. Use supported,
empty, owner-controlled local output storage. Keep credentials out of logs,
Git and backups. Compose a trusted authority explicitly; generated servers
fail closed by default. Run focused tests and report PASS/FAIL/NOT_VERIFIED
with exact evidence; do not infer production readiness from local tests.
Never commit, push, merge, publish or modify runtimes without explicit scope.
