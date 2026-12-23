package main

// Public distribution simulation uses the same generator and exact module locks.
// No corporate path may leave the local resolver before publication.
import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const publicSimulation = "public-simulation"

var publicPins = map[string]backendModule{
	"github.com/yuyaiq/yuyaiq-backend-framework/core":              {Path: "github.com/yuyaiq/yuyaiq-backend-framework/core", Version: "v0.1.1-preview.1", SourceSHA: "0d50346b6a85d07d984c37466a007143a21666951e03b1491526b1c5ff05d63e", InfoSHA: "31d5750691ef4460b942fc3beeaf96c2e1c0d7266a80e090e315c55bf612f3fe", InfoTime: "2026-12-23T03:31:00Z", ModSHA: "445d4fc389f627a1ff72ce71415a56a625b9bd232828824698abf91f42ba6bbb", ZipSHA: "0d50346b6a85d07d984c37466a007143a21666951e03b1491526b1c5ff05d63e", Sum: "h1:OZhyrINER6bAwbInyRV7q6Fw/1Dzi4ETndeKuPtiGPM=", ModSum: "h1:wlr+zMulpETBf2pCogtrCCB30Vabz1ak3Op14ycH/XQ=", PublicSimulation: true},
	"github.com/yuyaiq/yuyaiq-backend-framework/adapters/otel":     {Path: "github.com/yuyaiq/yuyaiq-backend-framework/adapters/otel", Version: "v0.1.1-preview.1", SourceSHA: "ffa2dce540cb37b1f346843f0fbf4721a6257f20625dac92d2861fea64f9ef57", InfoSHA: "31d5750691ef4460b942fc3beeaf96c2e1c0d7266a80e090e315c55bf612f3fe", InfoTime: "2026-12-23T03:31:00Z", ModSHA: "5bda4c85f89c2b91a7692b258d0ce549c6ef0be5bf78efb5e2a710961d93576c", ZipSHA: "ffa2dce540cb37b1f346843f0fbf4721a6257f20625dac92d2861fea64f9ef57", Sum: "h1:gKE5k0DUHtqiWOmdCI70pI56C6cwLacCPiosMyKLbK4=", ModSum: "h1:C0VNLEI/xvS/z/w7YIv9WhWsRA2r+ZZpUC4rHGQcBTQ=", PublicSimulation: true},
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres":     {Path: "github.com/yuyaiq/yuyaiq-backend-framework/core/postgres", Version: "v0.1.1-preview.1", SourceSHA: "c296825b38805e2cb5c0f2f04e4619449ac96b433f28d72507e326609a6bd112", InfoSHA: "31d5750691ef4460b942fc3beeaf96c2e1c0d7266a80e090e315c55bf612f3fe", InfoTime: "2026-12-23T03:31:00Z", ModSHA: "6e98dda487c605d9d0a4ec360b7415d440022df43bc61ee012af3372a3aa3842", ZipSHA: "c296825b38805e2cb5c0f2f04e4619449ac96b433f28d72507e326609a6bd112", Sum: "h1:/AbTjTi0m3FbFs3tykfYlMLG5ox8s8ymRSP++S8clIE=", ModSum: "h1:EMOoQa/jQV6yVOiSaz+vY4LT5Tqo8QDCT1okc+XebDk=", PublicSimulation: true},
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgresjobs": {Path: "github.com/yuyaiq/yuyaiq-backend-framework/core/postgresjobs", Version: "v0.1.1-preview.1", SourceSHA: "eb3647f1d5299ba0f17afdaa73ecaa79a65efb2ed66b5bc055b3560821c26486", InfoSHA: "31d5750691ef4460b942fc3beeaf96c2e1c0d7266a80e090e315c55bf612f3fe", InfoTime: "2026-12-23T03:31:00Z", ModSHA: "005b68020d88028006bb60871fb842eb719bcf70d027b715d126fa588a9dbd7d", ZipSHA: "eb3647f1d5299ba0f17afdaa73ecaa79a65efb2ed66b5bc055b3560821c26486", Sum: "h1:16ffvwueMGtGFLBM9PqibiqX0GdtPtekaiC7Bckb7fI=", ModSum: "h1:jcUYQaxXJD576Vi1esd1uIpMW+ifcw54R53osA6JFvA=", PublicSimulation: true},
}

func simulationPins(old []backendModule, dependencies map[string]string) ([]backendModule, error) {
	out := make([]backendModule, len(old))
	for i, m := range old {
		v, ok := publicPins[m.Path]
		if !ok || dependencies[m.Path] != m.Version {
			return nil, errors.New("unapproved simulation dependency")
		}
		out[i] = v
		dependencies[m.Path] = v.Version
	}
	return out, nil
}
func publicBackendPlan(p backendPlan) (backendPlan, error) {
	var e error
	p.PrivateModules, e = simulationPins(p.PrivateModules, p.Dependencies)
	if e != nil {
		return p, e
	}
	p.Distribution = publicSimulation
	p.CoreVersion = publicPins[coreModule].Version
	p.CoreZipSHA256 = publicPins[coreModule].ZipSHA
	return p, nil
}
func publicWorkerPlan(p workerPlan) (workerPlan, error) {
	var e error
	p.PrivateModules, e = simulationPins(p.PrivateModules, p.Dependencies)
	if e != nil {
		return p, e
	}
	p.Distribution = publicSimulation
	return p, nil
}

// Keep existing private locks byte-identical; derive new locks only from the
// approved simulated public artifact records, without changing external pins.
func publicLocks(files map[string][]byte, pins []backendModule) error {
	mod, sum := string(files["go.mod"]), string(files["go.sum"])
	for _, p := range pins {
		if p.PublicSimulation == p.PublicRelease {
			return errors.New("mixed distribution pins")
		}
		old := p.Path + " " + coreVersion
		if strings.Count(mod, old) != 1 {
			return errors.New("missing exact private lock")
		}
		mod = strings.Replace(mod, old, p.Path+" "+p.Version, 1)
		lines := strings.Split(sum, "\n")
		n := 0
		for i, l := range lines {
			if strings.HasPrefix(l, old+" ") {
				lines[i] = p.Path + " " + p.Version + " " + p.Sum
				n++
			}
			if strings.HasPrefix(l, old+"/go.mod ") {
				lines[i] = p.Path + " " + p.Version + "/go.mod " + p.ModSum
				n++
			}
		}
		if n != 2 {
			return errors.New("missing exact checksum lock")
		}
		sum = strings.Join(lines, "\n")
	}
	// For the three public profiles whose graph selects x/net, apply only the
	// verified Go get/tidy delta. The historical private templates remain exact.
	const oldNet = "golang.org/x/net v0.63.0"
	const newNet = "golang.org/x/net v0.64.0"
	if strings.Contains(mod, oldNet) {
		if strings.Count(mod, oldNet) != 1 {
			return errors.New("ambiguous x/net lock")
		}
		mod = strings.Replace(mod, oldNet, newNet, 1)
		for _, pair := range [][2]string{
			{"golang.org/x/net v0.63.0 h1:HCoTmNh9EpD1PpK8gBNFY4gcTY4N+KQEO8ylfIKqFJ0=\n", "golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=\n"},
			{"golang.org/x/net v0.63.0/go.mod h1:15JLg3IX1bLjHK264EZQEbIpTiR/KVLuo9CTRWd0pig=\n", "golang.org/x/net v0.64.0/go.mod h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc=\n"},
		} {
			if strings.Count(sum, pair[0]) != 1 {
				return errors.New("missing exact x/net checksum lock")
			}
			sum = strings.Replace(sum, pair[0], pair[1], 1)
		}
	}
	files["go.mod"] = []byte(mod)
	files["go.sum"] = []byte(sum)
	return nil
}

// Public Go proxy metadata need not contain Origin. Simulated metadata is
// neither a Git tag nor a publication time assertion.
func publicModuleInfo(m backendModule, raw []byte) ([]byte, error) {
	if rejectDuplicateKeys(raw) != nil {
		return nil, errModuleInfo
	}
	var v moduleInfo
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || v.Origin != nil || v.Version != m.Version || v.Time != m.InfoTime {
		return nil, errModuleInfo
	}
	if _, e := time.Parse(time.RFC3339, v.Time); e != nil {
		return nil, errModuleInfo
	}
	if !json.Valid(raw) {
		return nil, errModuleInfo
	}
	b, e := json.Marshal(struct{ Version, Time string }{v.Version, v.Time})
	if e != nil || backendDigest(b) != m.InfoSHA {
		return nil, errModuleInfo
	}
	return b, nil
}
