# YuyaIQ Backend Framework

Modular Go foundations and opt-in adapters for enterprise services. The Core
is independent of optional infrastructure. Go 1.27.5 is required.

This is an unpublished local distribution simulation, not a public release.
The 17 library modules retain their corporate import paths; the simulated
version is v0.1.1-preview.1. The public simulation BOM is
docs/distribution/public-module-bom.simulation.json. No public tag or
checksum-database entry is asserted. The original private v0.1.0 artifacts
and generator lock remain separate and unchanged.

## CLI

The same tools/ybfctl supports two explicitly selected generation modes:

- `ybfctl backend generate ROOT PRIVATE_PROXY` (and `worker generate`):
  unchanged private v0.1.0 locks, verified local kit only.
- `ybfctl backend generate-public ROOT LOCAL_CANDIDATE_PROXY` (and
  `worker generate-public`): simulated public version using real checksum
  locks and a verified local module proxy. Corporate misses are terminal;
  public external dependencies keep Go checksum verification. Never query
  a public proxy for unpublished YuyaIQ coordinates.
- `ybfctl audit REPO`: validate the catalog against the full source tree.

The Products API and OpenAPI checker are source-only examples/test tooling,
not additional distributable modules. See docs/distribution/public-capabilities.md.
Production service interoperability and actual remote public Go resolution are
not certified by this simulation. The public registry profile must be bound to
real published tags and metadata and verified in a later authorized release.

Apache-2.0 applies to YuyaIQ-owned code as described in NOTICE. Third-party
rights remain preserved. Distribution requires review of exact license findings.

## Deferred public release binding

`ybfctl backend generate-release ROOT VERIFIED_PUBLIC_KIT` (and the Worker
equivalent) is deliberately unavailable in this candidate. The embedded
`tools/ybfctl/release-binding.json` is disabled and contains no invented
records. The binding is part of the reviewed CLI source, never an untrusted
runtime override. The previously tested explicit simulation and private mode
remain separate.

After the 17 library tags are separately approved and public, reconcile exact
tag commits and source tree against the approved release, use a fresh anonymous
Go cache with the public checksum database enabled, and retrieve actual
`.info`, `.mod`, and `.zip` plus h1 checksums for each module. The released
CLI binding must contain the authenticated four generator library records with
matching reviewed source h1 and go.mod checksums; raw artifact hashes and
metadata come from those real downloads, not the simulation. Optional Origin
must agree with Git provenance when present. Only then review and enable the
embedded binding and separately publish the CLI tag. The generator consumes a
verified public kit of the pinned bytes; no direct registry fallback is provided
and no private/unpublished path may be sent to a public service. Validate actual
anonymous install and generation independently before release certification.

The root simulation BOM is outside all module ZIP roots; it includes the CLI
hash without recursive self-reference. All simulation artifacts are local only.

For third-party attribution, see docs/distribution/third-party-licenses.json and
the exact Ogen and SQLC license texts in examples/products-api. Generated
applications are independently distributable works; preserve applicable
upstream template attribution and dependency license obligations. Distribution
of binaries requires its own notice and applicable source-availability checks.
