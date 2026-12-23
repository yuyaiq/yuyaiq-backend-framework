package main

// The binding is compiled into the reviewed CLI, not supplied by untrusted
// consumers. It remains disabled until real library tags, anonymous Go sumdb
// verification and approved remote artifact records are available.
import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

const publicRelease = "public-release"

//go:embed release-binding.json
var releaseBindingBytes []byte

type releaseBinding struct {
	Schema  string          `json:"schema"`
	Enabled bool            `json:"enabled"`
	Modules []backendModule `json:"modules"`
}

var errReleaseBinding = errors.New("public release binding missing or invalid; no generation performed")
var releaseHex = regexp.MustCompile("^[a-f0-9]{64}$")
var releaseCommit = regexp.MustCompile("^[a-f0-9]{40}$")

func validReleaseH1(v string) bool {
	if !strings.HasPrefix(v, "h1:") {
		return false
	}
	b, e := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(v, "h1:"))
	return e == nil && len(b) == 32
}
func parseReleaseBinding(raw []byte, expected map[string]backendModule) (map[string]backendModule, error) {
	if rejectReleaseDuplicateKeys(raw) != nil {
		return nil, errReleaseBinding
	}
	var b releaseBinding
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || d.Decode(new(json.RawMessage)) != io.EOF || b.Schema != "ybf.public-release-binding/v1" || !b.Enabled || len(b.Modules) != len(expected) {
		return nil, errReleaseBinding
	}
	result := map[string]backendModule{}
	for _, m := range b.Modules {
		p, ok := expected[m.Path]
		subdir := strings.TrimPrefix(m.Path, repo)
		_, duplicate := result[m.Path]
		timestamp, e := time.Parse(time.RFC3339, m.InfoTime)
		if !ok || duplicate || !strings.HasPrefix(m.Path, repo) || subdir == "" || !m.PublicRelease || m.PublicSimulation ||
			m.Version != p.Version || m.Version == coreVersion || m.Sum != p.Sum || m.ModSum != p.ModSum || !validReleaseH1(m.Sum) || !validReleaseH1(m.ModSum) ||
			!releaseHex.MatchString(m.InfoSHA) || !releaseHex.MatchString(m.ModSHA) || !releaseHex.MatchString(m.ZipSHA) || m.SourceSHA != m.ZipSHA ||
			m.ModSHA != p.ModSHA || m.TagRef != "refs/tags/"+subdir+"/"+m.Version || !releaseCommit.MatchString(m.Commit) ||
			e != nil || timestamp.IsZero() || m.InfoTime == p.InfoTime || m.InfoSHA == p.InfoSHA {
			return nil, errReleaseBinding
		}
		// A claimed real record must never have an all-zero placeholder identity.
		for _, h := range []string{m.InfoSHA, m.ModSHA, m.ZipSHA, m.Commit} {
			v, _ := hex.DecodeString(h)
			if bytes.Equal(v, make([]byte, len(v))) {
				return nil, errReleaseBinding
			}
		}
		result[m.Path] = m
	}
	return result, nil
}
func releasePins(old []backendModule, dependencies map[string]string, binding map[string]backendModule) ([]backendModule, error) {
	out := make([]backendModule, len(old))
	for i, m := range old {
		v, ok := binding[m.Path]
		if !ok || dependencies[m.Path] != m.Version {
			return nil, errReleaseBinding
		}
		out[i] = v
	}
	for _, m := range out {
		dependencies[m.Path] = m.Version
	}
	return out, nil
}
func releaseBackendPlan(p backendPlan) (backendPlan, error) {
	b, e := parseReleaseBinding(releaseBindingBytes, publicPins)
	if e != nil {
		return p, e
	}
	p.PrivateModules, e = releasePins(p.PrivateModules, p.Dependencies, b)
	if e != nil {
		return p, e
	}
	p.Distribution = publicRelease
	p.CoreVersion = b[coreModule].Version
	p.CoreZipSHA256 = b[coreModule].ZipSHA
	return p, nil
}
func releaseWorkerPlan(p workerPlan) (workerPlan, error) {
	b, e := parseReleaseBinding(releaseBindingBytes, publicPins)
	if e != nil {
		return p, e
	}
	p.PrivateModules, e = releasePins(p.PrivateModules, p.Dependencies, b)
	if e != nil {
		return p, e
	}
	p.Distribution = publicRelease
	return p, nil
}

// Preserve exact authenticated .info bytes. Origin absent/null is legitimate;
// when present it must identify the same peeled tag in the approved repository.
func releaseModuleInfo(m backendModule, raw []byte) ([]byte, error) {
	if !m.PublicRelease || m.PublicSimulation || backendDigest(raw) != m.InfoSHA || rejectDuplicateKeys(raw) != nil {
		return nil, errModuleInfo
	}
	var v moduleInfo
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(json.RawMessage)) != io.EOF || v.Version != m.Version || v.Time != m.InfoTime {
		return nil, errModuleInfo
	}
	if _, e := time.Parse(time.RFC3339, v.Time); e != nil {
		return nil, errModuleInfo
	}
	if o := v.Origin; o != nil {
		subdir := strings.TrimPrefix(m.Path, repo)
		if subdir == m.Path || o.VCS != "git" || o.URL != officialRepositoryURL || o.Subdir != subdir || o.Hash != m.Commit || o.Ref != m.TagRef || (o.TagPrefix != "" && o.TagPrefix != subdir+"/") {
			return nil, errModuleInfo
		}
	}
	return raw, nil
}

// The legacy info validator intentionally refuses arrays. The release manifest
// contains an array of records, so walk both containers while rejecting
// case-insensitive duplicate keys and trailing JSON.
func rejectReleaseDuplicateKeys(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		v, e := d.Token()
		if e != nil {
			return e
		}
		switch v {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := k.(string)
				s = strings.ToLower(s)
				if !ok || seen[s] {
					return errReleaseBinding
				}
				seen[s] = true
				if e = walk(); e != nil {
					return e
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return errReleaseBinding
			}
		case json.Delim('['):
			for d.More() {
				if e = walk(); e != nil {
					return e
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return errReleaseBinding
			}
		}
		return nil
	}
	if e := walk(); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return errReleaseBinding
	}
	return nil
}
