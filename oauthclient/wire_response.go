package oauthclient

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func invalidResponse() Failure { return NewFailure(InvalidProviderResponse, AmbiguousOutcome) }

func readOAuthBody(r *http.Response, limit int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
	closeErr := r.Body.Close()
	if e != nil {
		return nil, e
	} // HTTPS already sanitizes body errors.
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(b)) > limit {
		return nil, invalidResponse()
	}
	return b, nil
}

func jsonMedia(r *http.Response) bool {
	values := r.Header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	m, p, e := mime.ParseMediaType(values[0])
	return e == nil && m == "application/json" && (p["charset"] == "" || strings.EqualFold(p["charset"], "utf-8"))
}

func responseFields(body []byte) (map[string]json.RawMessage, bool) {
	return readResponseFields(body, false)
}

func readResponseFields(body []byte, exchange bool) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, false
	}
	result := make(map[string]json.RawMessage)
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return nil, false
		}
		k, ok := key.(string)
		if !ok {
			return nil, false
		}
		var v json.RawMessage
		if e := d.Decode(&v); e != nil {
			return nil, false
		}
		if k == "issued_token_type" && exchange {
			if _, exists := result[k]; exists {
				return nil, false
			}
			result[k] = v
		}
		switch k {
		case "access_token", "refresh_token", "id_token", "token_type", "expires_in", "scope", "error", "error_description", "error_uri":
			if _, exists := result[k]; exists {
				return nil, false
			}
			result[k] = v
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, false
	}
	return result, true
}

func stringField(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func bearerValue(s string) bool {
	trimmed := strings.TrimRight(s, "=")
	if trimmed == "" {
		return false
	}
	for i := range len(trimmed) {
		c := trimmed[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~+/", rune(c))) {
			return false
		}
	}
	return true
}

func parseToken(body []byte, started time.Time, ttl time.Duration) (TokenResponse, error) {
	return parseTokenProfile(body, started, ttl, false)
}

func parseTokenProfile(body []byte, started time.Time, ttl time.Duration, oidc bool) (TokenResponse, error) {
	invalid := invalidResponse()
	f, ok := responseFields(body)
	if !ok || f["error"] != nil || f["error_uri"] != nil || f["error_description"] != nil || (f["id_token"] != nil) != oidc {
		return TokenResponse{}, invalid
	}
	at, atOK := stringField(f["access_token"])
	kind, kindOK := stringField(f["token_type"])
	if !atOK || !bearerValue(at) || !kindOK || !strings.EqualFold(kind, "Bearer") {
		return TokenResponse{}, invalid
	}
	r := TokenResponse{AccessToken: NewSecret(at), Type: Bearer}
	if oidc {
		id, ok := stringField(f["id_token"])
		if !ok || !validWireCredential(id) {
			return TokenResponse{}, invalid
		}
		r.IDToken = NewSecret(id)
	}
	if raw := f["refresh_token"]; raw != nil {
		rt, ok := stringField(raw)
		if !ok || !validWireCredential(rt) {
			return TokenResponse{}, invalid
		}
		r.RefreshToken = NewSecret(rt)
	}
	if raw := f["scope"]; raw != nil {
		s, ok := stringField(raw)
		if !ok {
			return TokenResponse{}, invalid
		}
		r.Scopes = ScopeField{Present: true, Values: strings.Split(s, " ")}
	}
	expires, ok := parseExpiry(f["expires_in"], started, ttl)
	if !ok {
		return TokenResponse{}, invalid
	}
	r.ExpiresAt = expires
	return r, nil
}

func parseExpiry(raw json.RawMessage, started time.Time, ttl time.Duration) (time.Time, bool) {
	if raw != nil {
		seconds, e := strconv.ParseUint(string(raw), 10, 64)
		if e != nil || seconds == 0 || seconds > uint64(ttl/time.Second) || started.IsZero() {
			return time.Time{}, false
		}
		expires := started.Add(time.Duration(seconds) * time.Second)
		if !expires.After(started) || expires.Year() < 1 || expires.Year() > 9999 {
			return time.Time{}, false
		}
		return expires, true
	}
	return time.Time{}, true
}

func providerFailure(res *http.Response, body []byte, revoke bool, auth AuthMethod) Failure {
	return classifyProviderFailure(res, body, revoke, auth, false)
}

func classifyProviderFailure(res *http.Response, body []byte, revoke bool, auth AuthMethod, exchange bool) Failure {
	status := res.StatusCode
	if status == http.StatusTooManyRequests || status >= 500 {
		return NewFailure(ProviderUnavailable, AmbiguousOutcome)
	}
	if !jsonMedia(res) || (status != http.StatusBadRequest && status != http.StatusUnauthorized) {
		return invalidResponse()
	}
	f, ok := readResponseFields(body, exchange)
	if !ok {
		return invalidResponse()
	}
	for _, k := range []string{"access_token", "refresh_token", "id_token", "token_type", "scope", "expires_in", "issued_token_type"} {
		if f[k] != nil {
			return invalidResponse()
		}
	}
	for _, k := range []string{"error_description", "error_uri"} {
		if f[k] != nil {
			if _, ok := stringField(f[k]); !ok {
				return invalidResponse()
			}
		}
	}
	label, ok := stringField(f["error"])
	if !ok {
		return invalidResponse()
	}
	if label == "invalid_client" {
		if auth == ClientSecretBasic {
			basic := false
			for _, challenge := range res.Header.Values("WWW-Authenticate") {
				scheme := strings.Fields(challenge)
				if len(scheme) > 0 && strings.EqualFold(scheme[0], "Basic") {
					basic = true
					break
				}
			}
			if status != http.StatusUnauthorized || !basic {
				return invalidResponse()
			}
		}
		return NewFailure(InvalidCredentials, ProviderRejected)
	}
	if status == http.StatusUnauthorized {
		return invalidResponse()
	}
	switch label {
	case "invalid_target":
		if exchange {
			return NewFailure(InvalidTarget, ProviderRejected)
		}
		if !revoke {
			return NewFailure(InvalidGrant, ProviderRejected)
		}
	case "invalid_request":
		return NewFailure(InvalidGrant, ProviderRejected)
	case "unsupported_token_type":
		if revoke {
			return NewFailure(InvalidGrant, ProviderRejected)
		}
	case "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope":
		if !revoke {
			return NewFailure(InvalidGrant, ProviderRejected)
		}
	}
	return invalidResponse()
}
