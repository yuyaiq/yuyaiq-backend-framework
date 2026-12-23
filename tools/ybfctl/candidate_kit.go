package main

// Official v0.1.0 module pins, generated from docs/distribution/module-bom.candidate.json.
// InfoSHA is the sealed, normalized .info (contract ybf.module-info/v1); Commit is the
// tag commit of the published module, never the commit that carries these pins.
const coreVersion = "v0.1.0"
const otelVersion = coreVersion
const postgresModule = repo + "core/postgres"
const postgresJobsModule = repo + "core/postgresjobs"
const coreZipSHA = "f8152651b7d882e1f3f2129e937ae920b8fdbb17ce109c0144044a81615769e3"

var coreArtifact = backendModule{Path: "github.com/yuyaiq/yuyaiq-backend-framework/core", Version: "v0.1.0", SourceSHA: "f8152651b7d882e1f3f2129e937ae920b8fdbb17ce109c0144044a81615769e3",
	InfoSHA: "4d0b4602eb49078e6345ca74cf91754e59cde8d3e454492f8ceb6fd22eb9ade3", ModSHA: "923a33461e32f4128954de587ed17ba761d28ebc3922d930c361d59000e6e097", ZipSHA: "f8152651b7d882e1f3f2129e937ae920b8fdbb17ce109c0144044a81615769e3",
	Sum: "h1:8ZRXJbhMpYexKMfNfKLAXzQ6ikuPiW0TAAlJWcEfveA=", ModSum: "h1:UaCzXSy34/3jf8/OpDS1ixQXoBAi5hQjDPpfumF8c/0=",
	TagRef: "refs/tags/core/v0.1.0", Commit: "bc0fe6b014cdadb31bd93b8905f705f72ca90294", InfoTime: "2026-12-11T21:28:55Z"}
var postgresArtifact = backendModule{Path: "github.com/yuyaiq/yuyaiq-backend-framework/core/postgres", Version: "v0.1.0", SourceSHA: "30569579d36e034344a6e45b908339d1f07e941eaf04e9bfa9c06a6dcd450ed7",
	InfoSHA: "42f85335b072c26011e2660b8dd9d076d46a59fc6ff971e3571edc8f82268edd", ModSHA: "c0690b7b18298e66959d2288ba5c353bced8cbf2c4796be89570cddfdff90069", ZipSHA: "30569579d36e034344a6e45b908339d1f07e941eaf04e9bfa9c06a6dcd450ed7",
	Sum: "h1:ueq/mBNw7DacF4+mYkQ31xf4vaTppPaxbNOQ4KGmsVs=", ModSum: "h1:LgFWKrxAEPd71ek0/lGnTGi4SEuk2S901unmuLtxHvs=",
	TagRef: "refs/tags/core/postgres/v0.1.0", Commit: "bc0fe6b014cdadb31bd93b8905f705f72ca90294", InfoTime: "2026-12-11T21:28:55Z"}
var postgresJobsArtifact = backendModule{Path: "github.com/yuyaiq/yuyaiq-backend-framework/core/postgresjobs", Version: "v0.1.0", SourceSHA: "8c0e776251774bd7f85e6c264638c6c2f035da793d06962068b88e8249565bf4",
	InfoSHA: "1b202b0ddd4f16db98d1898b1d8031ae905c698f54d0a69712a0a0434ec75bac", ModSHA: "b8f549f4d734228cbd34ff38dc1b5fe69fdb60311563c026bb0286da62aad98e", ZipSHA: "8c0e776251774bd7f85e6c264638c6c2f035da793d06962068b88e8249565bf4",
	Sum: "h1:36bMEx1ZDoFLnGU/YO6+ocufUJBvoYWcmsz/Qyfa0bI=", ModSum: "h1:0sPT9fSdQldMfOMp8WPBykj3J8fTibRE0cWY796Vbbk=",
	TagRef: "refs/tags/core/postgresjobs/v0.1.0", Commit: "bc0fe6b014cdadb31bd93b8905f705f72ca90294", InfoTime: "2026-12-11T21:28:55Z"}
var otelArtifact = backendModule{Path: "github.com/yuyaiq/yuyaiq-backend-framework/adapters/otel", Version: "v0.1.0", SourceSHA: "96a7c3277ff04d3c614cb4dbba873f6d75aca710d70b10028dbffae8c199e5f4",
	InfoSHA: "ab6dfcab31e9dbf3542a1b1cd8c5a16403d5dc2594e6ad946bad000553a458c0", ModSHA: "5723656fee67adcc7d53db35d8104161eb2ec1530d3c36c29c2957777465288b", ZipSHA: "96a7c3277ff04d3c614cb4dbba873f6d75aca710d70b10028dbffae8c199e5f4",
	Sum: "h1:DJInG6vvdMI8z1pzO3D9I9K+HESYj/vElkjH+NXYzRs=", ModSum: "h1:HTPIrHOO/LyzTm2h8cvZNbIfCjtigM9XffpVbfM/OBM=",
	TagRef: "refs/tags/adapters/otel/v0.1.0", Commit: "bc0fe6b014cdadb31bd93b8905f705f72ca90294", InfoTime: "2026-12-11T21:28:55Z"}
