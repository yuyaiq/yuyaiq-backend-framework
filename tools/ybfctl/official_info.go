package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const officialRepositoryURL = "https://github.com/yuyaiq/yuyaiq-backend-framework"

// Contract ybf.module-info/v1. A sealed kit serves .info bytes whose SHA-256
// is the BOM value and they are used unchanged. An official module transport
// (Go "direct" download of the published tag) carries Origin/Time metadata
// whose bytes depend on the Go toolchain; it is accepted only when every field
// agrees with the BOM (version, time, repository, subdirectory, tag, commit),
// and it is then normalized to the canonical encoding, which must still hash
// to the sealed value. Origin is never proof by itself: the expected tag and
// commit come from the BOM, reconciled against authenticated Git refs.
type moduleInfoOrigin struct {
	VCS       string `json:"VCS"`
	URL       string `json:"URL"`
	Subdir    string `json:"Subdir"`
	Hash      string `json:"Hash"`
	Ref       string `json:"Ref"`
	TagPrefix string `json:"TagPrefix,omitempty"`
	TagSum    string `json:"TagSum,omitempty"`
	RepoSum   string `json:"RepoSum,omitempty"`
}
type moduleInfo struct {
	Version string            `json:"Version"`
	Time    string            `json:"Time"`
	Origin  *moduleInfoOrigin `json:"Origin"`
}
type canonicalOrigin struct{ VCS, URL, Subdir, Hash, Ref string }
type canonicalInfo struct {
	Version string
	Time    string
	Origin  canonicalOrigin
}

var errModuleInfo = errors.New("module info metadata contradicts the approved source")

func sealedModuleInfo(m backendModule, raw []byte) ([]byte, error) {
	if m.PublicRelease {
		return releaseModuleInfo(m, raw)
	}
	if m.PublicSimulation {
		return publicModuleInfo(m, raw)
	}
	if backendDigest(raw) == m.InfoSHA {
		return raw, nil // sealed kit: exact bytes
	}
	if m.TagRef == "" || m.Commit == "" || m.InfoTime == "" {
		return nil, errModuleInfo // local-only kit: no metadata tolerance
	}
	if e := rejectDuplicateKeys(raw); e != nil {
		return nil, errModuleInfo
	}
	var v moduleInfo
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(json.RawMessage)) != io.EOF || v.Origin == nil {
		return nil, errModuleInfo
	}
	subdir := strings.TrimPrefix(m.Path, repo)
	o := *v.Origin
	if v.Version != m.Version || v.Time != m.InfoTime || subdir == m.Path || o.VCS != "git" ||
		o.URL != officialRepositoryURL || o.Subdir != subdir || o.Hash != m.Commit ||
		o.Ref != m.TagRef || m.TagRef != "refs/tags/"+subdir+"/"+m.Version ||
		(o.TagPrefix != "" && o.TagPrefix != subdir+"/") {
		return nil, errModuleInfo
	}
	b, e := json.Marshal(canonicalInfo{v.Version, v.Time, canonicalOrigin{o.VCS, o.URL, o.Subdir, o.Hash, o.Ref}})
	if e != nil || backendDigest(b) != m.InfoSHA {
		return nil, errModuleInfo
	}
	return b, nil
}

func rejectDuplicateKeys(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, e := d.Token()
		if e != nil {
			return e
		}
		if t != json.Delim('{') {
			if t == json.Delim('[') {
				return errModuleInfo
			}
			return nil
		}
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			key, _ := k.(string)
			if seen[strings.ToLower(key)] {
				return errModuleInfo
			}
			seen[strings.ToLower(key)] = true
			if e = walk(); e != nil {
				return e
			}
		}
		_, e = d.Token()
		return e
	}
	return walk()
}
