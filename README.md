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

Initial public CLI distribution targets Linux and Windows amd64 only.
macOS generation is unsupported. This candidate is not a published CLI until
its separately reviewed and authorized version tag exists. Following that
publication, the Go install path will be
`go install github.com/yuyaiq/yuyaiq-backend-framework/tools/ybfctl@v0.1.1-preview.1`.

The root simulation BOM is outside all module ZIP roots; it includes the CLI
hash without recursive self-reference. All simulation artifacts are local only.

For third-party attribution, see docs/distribution/third-party-licenses.json and
the exact Ogen and SQLC license texts in examples/products-api. Generated
applications are independently distributable works; preserve applicable
upstream template attribution and dependency license obligations. Distribution
of binaries requires its own notice and applicable source-availability checks.
