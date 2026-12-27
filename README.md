# YuyaIQ Backend Framework

Modular Go foundations and opt-in adapters for enterprise services. The Core
is independent of optional infrastructure. Go 1.27.5 is required.

The 17 library modules are publicly available at version
`v0.1.1-preview.1` with their corporate import paths. This preview is not a
stable production certification. The reproducible local simulation BOM is
`docs/distribution/public-module-bom.simulation.json`; its simulated metadata
is distinct from actual public Go Proxy metadata. Original private v0.1.0
artifacts and generator locks remain separate and unchanged.

## CLI

The same tools/ybfctl supports explicitly selected generation modes:

- `ybfctl backend generate ROOT PRIVATE_PROXY` (and `worker generate`):
  unchanged private v0.1.0 locks, verified local kit only.
- `ybfctl backend generate-public ROOT LOCAL_CANDIDATE_PROXY` (and
  `worker generate-public`): simulated public version using real checksum
  locks and a verified local module proxy. Corporate misses are terminal;
  public external dependencies keep Go checksum verification. Never query
  a public proxy for unpublished YuyaIQ coordinates.
- `ybfctl backend generate-release ROOT VERIFIED_PUBLIC_KIT` (and Worker
  equivalent): real public preview locks and verified release kit.
- `ybfctl audit REPO`: validate the catalog against the full source tree.

The Products API and OpenAPI checker are source-only examples/test tooling,
not additional distributable modules. See docs/distribution/public-capabilities.md.
The library modules have passed public resolution and import compilation;
production service interoperability is not certified.

Apache-2.0 applies to YuyaIQ-owned code as described in NOTICE. Third-party
rights remain preserved. Distribution requires review of exact license findings.

## Public release binding

The CLI candidate embeds the four authenticated public module records in
`tools/ybfctl/release-binding.json`. It requires an independently verified
local kit in standard Go proxy directory layout, with exact versioned
`.info`, `.mod` and `.zip` bytes for the four generator modules. The binding
pins their hashes, Go checksums, source commit, tag and timestamp. Obtain
the kit artifacts from the published module versions using Go with checksum
database verification; preserve the exact verified proxy .info bytes. The
generator rejects absent, modified or mismatched records and offers no
corporate-path network fallback. The private and simulation modes remain
separate.

The public CLI preview is available for Linux and Windows amd64 only
(macOS generation is unsupported). Install with the exact Go 1.27.5
toolchain (on PATH), or obtain the platform archive and public kit from
[the release](https://github.com/yuyaiq/yuyaiq-backend-framework/releases/tag/tools/ybfctl/v0.1.1-preview.1).
Verify archive SHA-256 against the release checksums before extraction:

```sh
go install github.com/yuyaiq/yuyaiq-backend-framework/tools/ybfctl@v0.1.1-preview.1
```

Extract the public kit intact; do not edit its proxy or manifest. The
generated app uses pinned public modules and verified external dependencies.
Create an existing, empty, owner-controlled output directory on supported
native storage (Windows NTFS; Linux ext-family, XFS, Btrfs, tmpfs or overlayfs
when the native security checks pass). Do not bypass the native checks.
The currently published preview uses a shared five-minute backend tool
deadline: first-use builds with empty caches can exceed it. The supported
prepared-tool route is available for the preview; it requires independently
verified pinned tools with the exact approved security identity.

Linux, using the extracted kit directory:

```sh
mkdir -m 700 out
ybfctl backend generate-release "$PWD/out" "$PWD/kit/proxy" < "$PWD/kit/examples/supplier.json"
```

Windows PowerShell (using cmd redirection for exact input bytes):

```powershell
New-Item -ItemType Directory out
cmd /c 'ybfctl backend generate-release out kit\proxy < kit\examples\supplier.json'
```

For this local source candidate, public Backend generation has a 20-minute
overall tool budget with separate Ogen (6m), SQLC (8m), tidy (8m), verify
(2m) and compile (6m) ceilings; Worker has a 14-minute overall budget.
The longer tidy ceiling allows bounded initial dependency downloads; the worker overall budget preserves its previous headroom. The backend overall deadline remains 20 minutes and can end a phase earlier. No automatic retries or
timeout overrides; cancellation and failure produce a sanitized phase
error. Owned subprocesses use Linux process groups or Windows job objects;
cleanup is bounded and does not signal unrelated processes. Linux zombies
adopted by the system reaper, or processes that deliberately leave their group,
are not a guarantee of synchronous reaping. These improvements are not yet
part of the published preview.
Cold builds need network access to the public Go proxy and signed SumDB
for external dependencies; corporate coordinates resolve exclusively from
the verified kit. Use the generated README to build with
`go test -mod=readonly ./...` and `go build -mod=readonly ./cmd/server`.
The generated authority intentionally fails closed until the application
composes a trusted identity/authorization provider; do not substitute
untrusted headers or disable tenant protection. PostgreSQL is needed for
the real application, not for the generator itself. Production IAM,
multi-host HA, cloud deployment and SLA certification remain separate.

The root simulation BOM is outside all module ZIP roots; it includes the CLI
hash without recursive self-reference. All simulation artifacts are local only.

For third-party attribution, see docs/distribution/third-party-licenses.json and
the exact Ogen and SQLC license texts in examples/products-api. Generated
applications are independently distributable works; preserve applicable
upstream template attribution and dependency license obligations. Distribution
of binaries requires its own notice and applicable source-availability checks.
