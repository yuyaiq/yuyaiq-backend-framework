package httpsecurity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

// ErrInvalidResponse describes an incompatible response without exposing its content.
// It is unavailable to Core; direct adapter clients may distinguish it.
var ErrInvalidResponse = fmt.Errorf("httpsecurity: invalid response: %w", security.ErrUnavailable)

type wireResponse struct {
	status      int
	contentType []string
	body        []byte
}

func (r wireResponse) empty() bool { return len(r.body) == 0 }

func (r wireResponse) json() bool {
	if len(r.contentType) != 1 {
		return false
	}
	media, params, err := mime.ParseMediaType(r.contentType[0])
	return err == nil && media == "application/json" && (len(params) == 0 || (len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")))
}

func (r wireResponse) identity(authority string) (security.Identity, error) {
	fields, ok := objectStrings(r.body, "authority", "subject", "tenant", "kind")
	if !ok || fields["authority"] != authority || !identifier(fields["subject"]) {
		return security.Identity{}, ErrInvalidResponse
	}
	if tenant, exists := fields["tenant"]; exists && !identifier(tenant) {
		return security.Identity{}, ErrInvalidResponse
	}
	var kind security.PrincipalKind
	switch v, exists := fields["kind"]; {
	case !exists || v == "unspecified":
	case v == "human":
		kind = security.Human
	case v == "workload":
		kind = security.Workload
	default:
		return security.Identity{}, ErrInvalidResponse
	}
	id, err := security.NewIdentity(security.SubjectKey{Authority: authority, Subject: fields["subject"]}, fields["tenant"], kind)
	if err != nil {
		return security.Identity{}, ErrInvalidResponse
	}
	return id, nil
}

func (r wireResponse) decision(format DecisionFormat) (security.Decision, error) {
	switch format {
	case JSONDecision:
		if r.status == http.StatusOK && r.json() {
			f, ok := objectStrings(r.body, "decision")
			if ok {
				switch f["decision"] {
				case "allow":
					return security.Allow, nil
				case "deny":
					return security.Deny, nil
				}
			}
		}
		if r.status == http.StatusOK {
			return security.Unavailable, ErrInvalidResponse
		}
	case StatusDecision:
		if r.empty() {
			switch r.status {
			case http.StatusOK:
				return security.Allow, nil
			case http.StatusForbidden:
				return security.Deny, nil
			}
		}
		if r.status == http.StatusOK || r.status == http.StatusForbidden {
			return security.Unavailable, ErrInvalidResponse
		}
	}
	return security.Unavailable, security.ErrUnavailable
}

// objectStrings enforces the exact field vocabulary and scalar types. A
// decoding target struct alone would accept duplicates and case-folded names.
func objectStrings(body []byte, allowed ...string) (map[string]string, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if t, e := d.Token(); e != nil || t != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]string, len(allowed))
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return nil, false
		}
		name, ok := key.(string)
		if !ok {
			return nil, false
		}
		matched := false
		for _, candidate := range allowed {
			if name == candidate {
				matched = true
				break
			}
		}
		if _, dup := fields[name]; !matched || dup {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || len(value) == 0 || value[0] != '"' {
			return nil, false
		}
		var s string
		if json.Unmarshal(value, &s) != nil || strings.ContainsRune(s, utf8.RuneError) {
			return nil, false
		}
		fields[name] = s
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, false
	}
	return fields, true
}
