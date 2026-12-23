package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const officialTagCommit = "bc0fe6b014cdadb31bd93b8905f705f72ca90294"

// Bytes as produced by a Go "direct" download of the published tag.
func officialInfo(m backendModule) string {
	sub := strings.TrimPrefix(m.Path, repo)
	return `{"Version":"` + m.Version + `","Time":"` + m.InfoTime + `","Origin":{"VCS":"git","URL":"` + officialRepositoryURL +
		`","Subdir":"` + sub + `","Hash":"` + m.Commit + `","Ref":"refs/tags/` + sub + `/` + m.Version + `"}}`
}

// Pre-promotion local kit identity (increment 12, F01).
func legacyLocal(m backendModule) backendModule {
	m.InfoSHA = "ad73b12e07c043842219963c4449a2908816d62e148dd7ac0f8a9974db01f481"
	m.TagRef, m.Commit, m.InfoTime = "", "", ""
	return m
}

func TestF01LegacyLocalKitRejectsOfficialInfo(t *testing.T) {
	for _, m := range []backendModule{coreArtifact, postgresArtifact, postgresJobsArtifact, otelArtifact} {
		if _, e := sealedModuleInfo(legacyLocal(m), []byte(officialInfo(m))); e == nil {
			t.Fatalf("%s: local-only kit accepted foreign .info", m.Path)
		}
	}
}

func TestOfficialInfoAccepted(t *testing.T) {
	for _, m := range []backendModule{coreArtifact, postgresArtifact, postgresJobsArtifact, otelArtifact} {
		raw := officialInfo(m)
		if m.Commit != officialTagCommit || backendDigest([]byte(raw)) != m.InfoSHA {
			t.Fatalf("%s: kit pin is not the sealed official .info", m.Path)
		}
		if b, e := sealedModuleInfo(m, []byte(raw)); e != nil || string(b) != raw {
			t.Fatalf("%s: official .info rejected: %v", m.Path, e)
		}
		// Another toolchain may add cache fields or reformat; normalization restores the seal.
		variant := strings.Replace(raw, `"Ref"`, `"TagPrefix":"`+strings.TrimPrefix(m.Path, repo)+`/","TagSum":"t1:x","Ref"`, 1)
		variant = strings.ReplaceAll(variant, ",", ", ") + "\n"
		if b, e := sealedModuleInfo(m, []byte(variant)); e != nil || string(b) != raw {
			t.Fatalf("%s: legitimate transport metadata rejected: %v", m.Path, e)
		}
	}
}

func TestOfficialInfoContradictionsRejected(t *testing.T) {
	m := postgresArtifact
	raw := officialInfo(m)
	cases := map[string]string{
		"version":   strings.Replace(raw, `"Version":"v0.1.0"`, `"Version":"v0.1.1"`, 1),
		"time":      strings.Replace(raw, m.InfoTime, "2026-12-11T21:28:56Z", 1),
		"commit":    strings.Replace(raw, officialTagCommit, "5b5bf355bf0a6d14e311d65e52aee276e61cc23c", 1),
		"tag":       strings.Replace(raw, "refs/tags/core/postgres/v0.1.0", "refs/tags/core/v0.1.0", 1),
		"branch":    strings.Replace(raw, "refs/tags/core/postgres/v0.1.0", "refs/heads/main", 1),
		"url":       strings.Replace(raw, officialRepositoryURL, "https://github.com/legacy-owner/yuyaiq-backend-framework", 1),
		"subdir":    strings.Replace(raw, `"Subdir":"core/postgres"`, `"Subdir":"core"`, 1),
		"vcs":       strings.Replace(raw, `"VCS":"git"`, `"VCS":"hg"`, 1),
		"tagprefix": strings.Replace(raw, `"Ref"`, `"TagPrefix":"core/","Ref"`, 1),
		"duplicate": strings.Replace(raw, `{"Version":"v0.1.0"`, `{"Version":"v9.9.9","version":"v0.1.0"`, 1),
		"unknown":   strings.Replace(raw, `"Time"`, `"Note":"x","Time"`, 1),
		"no-origin": `{"Version":"v0.1.0","Time":"` + m.InfoTime + `"}`,
		"trailing":  raw + `{}`,
		"array":     `[` + raw + `]`,
	}
	for name, c := range cases {
		if _, e := sealedModuleInfo(m, []byte(c)); e == nil {
			t.Errorf("%s: contradictory metadata accepted", name)
		}
	}
}

func writeProxy(t *testing.T, m backendModule, info, mod, zip string) string {
	d := t.TempDir()
	for ext, b := range map[string]string{".info": info, ".mod": mod, ".zip": zip} {
		if e := writeBackendFile(d, m.Path+"/@v/"+m.Version+ext, []byte(b)); e != nil {
			t.Fatal(e)
		}
	}
	return d
}

func TestCopyBackendProxyOfficialIntegrity(t *testing.T) {
	m := coreArtifact
	mod, zip := "module "+strings.TrimSuffix(m.Path, "/")+"\n", "zip-bytes"
	m.ModSHA, m.ZipSHA = backendDigest([]byte(mod)), backendDigest([]byte(zip))
	info := officialInfo(m)
	if e := copyBackendProxy(writeProxy(t, m, info, mod, zip), t.TempDir(), []backendModule{m}); e != nil {
		t.Fatalf("official artifacts rejected: %v", e)
	}
	for name, p := range map[string]string{
		"mod":  writeProxy(t, m, info, mod+"// x\n", zip),
		"zip":  writeProxy(t, m, info, mod, zip+"x"),
		"info": writeProxy(t, m, strings.Replace(info, officialTagCommit, strings.Repeat("0", 40), 1), mod, zip),
	} {
		if e := copyBackendProxy(p, t.TempDir(), []backendModule{m}); e == nil {
			t.Errorf("altered %s accepted", name)
		}
	}
	wrongVersion := m
	wrongVersion.Version = "v0.1.1"
	if e := copyBackendProxy(writeProxy(t, m, info, mod, zip), t.TempDir(), []backendModule{wrongVersion}); e == nil {
		t.Error("wrong version accepted")
	}
	for _, mut := range []func(*backendModule){
		func(x *backendModule) { x.Commit = "5b5bf355bf0a6d14e311d65e52aee276e61cc23c" },
		func(x *backendModule) { x.TagRef = "refs/tags/core/v0.1.1" },
	} {
		x := m
		mut(&x)
		reformatted := strings.ReplaceAll(info, ",", ", ")
		if e := copyBackendProxy(writeProxy(t, m, reformatted, mod, zip), t.TempDir(), []backendModule{x}); e == nil {
			t.Error("incompatible tag or commit accepted")
		}
	}
	// A sealed local kit keeps exact .info hashing: no tolerance without official provenance.
	local := legacyLocal(m)
	if e := copyBackendProxy(writeProxy(t, local, info, mod, zip), t.TempDir(), []backendModule{local}); e == nil {
		t.Error("strict local kit accepted unsealed .info")
	}
}

func TestPinsPrivateSums(t *testing.T) {
	m := coreArtifact
	good := m.Path + " v0.1.0 " + m.Sum + "\n" + m.Path + " v0.1.0/go.mod " + m.ModSum + "\n"
	if pinsPrivateSums([]byte(good), []backendModule{m}) != nil {
		t.Fatal("official sums rejected")
	}
	for _, bad := range []string{
		strings.Replace(good, m.Sum, postgresArtifact.Sum, 1),
		strings.Replace(good, m.ModSum, postgresArtifact.ModSum, 1),
	} {
		if pinsPrivateSums([]byte(bad), []backendModule{m}) == nil {
			t.Error("incompatible Sum or GoModSum accepted")
		}
	}
}

func TestOfficialBOMMatchesKit(t *testing.T) {
	path := os.Getenv("YBF_PRIVATE_BOM")
	if path == "" {
		t.Skip("private historical BOM is not distributed; provide YBF_PRIVATE_BOM for continuity validation")
	}
	b, e := os.ReadFile(filepath.Clean(path))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(b), "5b5bf355") || strings.Contains(string(b), "local_unpublished") {
		t.Fatal("BOM keeps the historical local identity")
	}
	var bom struct {
		Official bool            `json:"official"`
		Modules  []backendModule `json:"modules"`
	}
	if e = json.Unmarshal(b, &bom); e != nil || !bom.Official || len(bom.Modules) != 17 {
		t.Fatalf("BOM shape: %v", e)
	}
	byPath := map[string]backendModule{}
	for _, m := range bom.Modules {
		sub := strings.TrimPrefix(m.Path, repo)
		if m.Version != "v0.1.0" || m.Commit != officialTagCommit || m.TagRef != "refs/tags/"+sub+"/v0.1.0" ||
			backendDigest([]byte(officialInfo(m))) != m.InfoSHA {
			t.Errorf("%s: BOM provenance not official", m.Path)
		}
		byPath[m.Path] = m
	}
	for _, k := range []backendModule{coreArtifact, postgresArtifact, postgresJobsArtifact, otelArtifact} {
		if byPath[k.Path] != k {
			t.Errorf("%s: generator pin differs from BOM", k.Path)
		}
	}
}
