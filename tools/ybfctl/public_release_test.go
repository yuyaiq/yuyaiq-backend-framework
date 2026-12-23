package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func syntheticRelease(t *testing.T) (releaseBinding, map[string]backendModule) {
	t.Helper()
	b := releaseBinding{Schema: "ybf.public-release-binding/v1", Enabled: true}
	for _, m := range publicPins {
		m.PublicSimulation = false
		m.PublicRelease = true
		m.Commit = strings.Repeat("a", 40)
		m.TagRef = "refs/tags/" + strings.TrimPrefix(m.Path, repo) + "/" + m.Version
		m.InfoTime = "2026-01-01T00:00:00Z"
		raw, _ := json.Marshal(moduleInfo{Version: m.Version, Time: m.InfoTime})
		m.InfoSHA = backendDigest(raw)
		b.Modules = append(b.Modules, m)
	}
	raw, _ := json.Marshal(b)
	p, e := parseReleaseBinding(raw, publicPins)
	if e != nil {
		t.Fatal(e)
	}
	return b, p
}
func TestReleaseBindingFailClosed(t *testing.T) {
	if _, e := parseReleaseBinding(releaseBindingBytes, publicPins); e == nil {
		t.Fatal("unpublished binding enabled")
	}
	b, _ := syntheticRelease(t)
	for _, mutate := range []func(*releaseBinding){
		func(x *releaseBinding) { x.Enabled = false },
		func(x *releaseBinding) { x.Modules = x.Modules[:1] },
		func(x *releaseBinding) { x.Modules[0].PublicSimulation = true },
		func(x *releaseBinding) { x.Modules[0].Version = coreVersion },
		func(x *releaseBinding) { x.Modules[0].Sum = "h1:" + strings.Repeat("A", 43) + "=" },
		func(x *releaseBinding) { x.Modules[0].TagRef = "refs/heads/main" },
		func(x *releaseBinding) { x.Modules[0].Commit = strings.Repeat("0", 40) },
		func(x *releaseBinding) { x.Modules[0].InfoSHA = publicPins[x.Modules[0].Path].InfoSHA },
		func(x *releaseBinding) { x.Modules[0].InfoTime = publicPins[x.Modules[0].Path].InfoTime },
		func(x *releaseBinding) { x.Modules[0].Path = "example.invalid/other" },
		func(x *releaseBinding) { x.Modules[0] = x.Modules[1] },
	} {
		c := b
		c.Modules = append([]backendModule(nil), b.Modules...)
		mutate(&c)
		raw, _ := json.Marshal(c)
		if _, e := parseReleaseBinding(raw, publicPins); e == nil {
			t.Fatalf("accepted mutated binding %s", raw)
		}
	}
	raw, _ := json.Marshal(b)
	if _, e := parseReleaseBinding(append(raw, []byte("{}")...), publicPins); e == nil {
		t.Fatal("accepted trailing JSON")
	}
}
func TestReleaseInfoOptionalOrigin(t *testing.T) {
	_, p := syntheticRelease(t)
	m := p[coreModule]
	origin := &moduleInfoOrigin{VCS: "git", URL: officialRepositoryURL, Subdir: "core", Hash: m.Commit, Ref: m.TagRef}
	for _, o := range []*moduleInfoOrigin{nil, origin} {
		raw, _ := json.Marshal(moduleInfo{Version: m.Version, Time: m.InfoTime, Origin: o})
		m.InfoSHA = backendDigest(raw)
		got, e := releaseModuleInfo(m, raw)
		if e != nil || !bytes.Equal(got, raw) {
			t.Fatal(e)
		}
		if _, e = releaseModuleInfo(m, append(raw, ' ')); e == nil {
			t.Fatal("accepted changed bytes")
		}
	}
	for _, o := range []*moduleInfoOrigin{{VCS: "git", URL: "https://example.invalid/other", Subdir: "core", Hash: m.Commit, Ref: m.TagRef}, {VCS: "git", URL: officialRepositoryURL, Subdir: "core", Hash: strings.Repeat("b", 40), Ref: m.TagRef}, {VCS: "git", URL: officialRepositoryURL, Subdir: "core", Hash: m.Commit, Ref: "refs/heads/main"}} {
		raw, _ := json.Marshal(moduleInfo{Version: m.Version, Time: m.InfoTime, Origin: o})
		m.InfoSHA = backendDigest(raw)
		if _, e := releaseModuleInfo(m, raw); e == nil {
			t.Fatal("accepted wrong origin")
		}
	}
}
func TestReleasePlanAndLocks(t *testing.T) {
	_, binding := syntheticRelease(t)
	var r registry
	if e := decode(bytes.NewReader(catalog), &r); e != nil {
		t.Fatal(e)
	}
	s, p, e := readBackend(r, strings.NewReader(sampleSpec(t)))
	if e != nil {
		t.Fatal(e)
	}
	old := makeBackendPlan(s, p)
	if _, e := releaseBackendPlan(old); e == nil {
		t.Fatal("disabled real release plan accepted")
	}
	old = makeBackendPlan(s, p)
	old.PrivateModules, e = releasePins(old.PrivateModules, old.Dependencies, binding)
	if e != nil {
		t.Fatal(e)
	}
	old.Distribution = publicRelease
	old.CoreVersion = binding[coreModule].Version
	old.CoreZipSHA256 = binding[coreModule].ZipSHA
	f, e := renderBackend(old)
	if e != nil {
		t.Fatal(e)
	}
	if e = pinsPrivateSums(f["go.sum"], old.PrivateModules); e != nil {
		t.Fatal(e)
	}
}
