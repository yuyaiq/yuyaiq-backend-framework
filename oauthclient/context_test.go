package oauthclient

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const fixtureRedirect = "https://client.example/callback?label=%61&flow=web"
const fixtureAlternate = "https://client.example/alternate"

func codeRequest(t *testing.T, c Config, scopes []string, resource string) AcquisitionRequest {
	t.Helper()
	a, err := c.BindAuthorization(fixtureRedirect, scopes, resource)
	if err != nil {
		t.Fatal(err)
	}
	return AcquisitionRequest{Grant: AuthorizationCode, Code: NewSecret("fixture-code"), PKCEVerifier: NewSecret(strings.Repeat("a", 43)), RedirectURI: fixtureRedirect, Authorization: a, Scopes: scopes, Resource: resource}
}
func originalGrant(t *testing.T, c Config, scopes []string) GrantedScopes {
	t.Helper()
	ctx, err := c.AcquisitionResponseContext(codeRequest(t, c, scopes, ""))
	if err != nil {
		t.Fatal(err)
	}
	out := TokenResponse{AccessToken: NewSecret("fixture-access"), RefreshToken: NewSecret("fixture-refresh"), Type: Bearer, ProviderID: c.Profile().ID(), ClientID: c.Identity().ID}
	if c.Profile().Protocol() == OIDC {
		out.IDToken = NewSecret("fixture-id")
	}
	g, err := c.ValidateResponse(ctx, out)
	if err != nil {
		t.Fatal(err)
	}
	return g
}
func TestR1RedirectIdentity(t *testing.T) {
	s := profileSpec(OAuth2)
	c := withConfig(t, s, ClientSecretBasic, time.Second)
	scopes := []string{"read"}
	valid := codeRequest(t, c, scopes, "urn:inventory")
	if err := c.ValidateAcquisition(valid); err != nil {
		t.Fatal(err)
	}
	for name, uri := range map[string]string{
		"alternate-registered-not-original": fixtureAlternate,
		"unregistered-path":                 "https://client.example/callback-other?label=%61&flow=web",
		"host":                              "https://other.example/callback?label=%61&flow=web",
		"host-case":                         "https://CLIENT.EXAMPLE/callback?label=%61&flow=web",
		"port":                              "https://client.example:443/callback?label=%61&flow=web",
		"query-value":                       "https://client.example/callback?label=%61&flow=other",
		"query-order":                       "https://client.example/callback?flow=web&label=%61",
		"encoding":                          "https://client.example/callback?label=a&flow=web",
		"scheme":                            "http://client.example/callback?label=%61&flow=web",
		"arbitrary":                         "https://third.example/something",
	} {
		t.Run(name, func(t *testing.T) {
			r := valid
			r.RedirectURI = uri
			needKind(t, c.ValidateAcquisition(r), TrustPolicyViolation)
			if uri != fixtureAlternate {
				_, e := c.BindAuthorization(uri, scopes, "urn:inventory")
				needKind(t, e, TrustPolicyViolation)
			}
		})
	}
	t.Run("alternate-is-valid-when-original", func(t *testing.T) {
		r := valid
		r.RedirectURI = fixtureAlternate
		var e error
		r.Authorization, e = c.BindAuthorization(fixtureAlternate, scopes, "urn:inventory")
		if e != nil || c.ValidateAcquisition(r) != nil {
			t.Fatal("exact alternate failed")
		}
	})
	t.Run("missing-redirect", func(t *testing.T) {
		r := valid
		r.RedirectURI = ""
		needKind(t, c.ValidateAcquisition(r), InvalidGrant)
	})
	t.Run("missing-original", func(t *testing.T) {
		r := valid
		r.Authorization = AuthorizationContext{}
		needKind(t, c.ValidateAcquisition(r), InvalidGrant)
	})
	t.Run("short-verifier", func(t *testing.T) {
		r := valid
		r.PKCEVerifier = NewSecret("short")
		needKind(t, c.ValidateAcquisition(r), InvalidGrant)
	})
	t.Run("other-config-same-ID", func(t *testing.T) {
		other := withConfig(t, s, ClientSecretBasic, time.Second)
		needKind(t, other.ValidateAcquisition(valid), TrustPolicyViolation)
	})
	t.Run("machine-no-redirect", func(t *testing.T) {
		r := AcquisitionRequest{Grant: ClientCredentials, Scopes: scopes}
		if e := c.ValidateAcquisition(r); e != nil {
			t.Fatal(e)
		}
		r.RedirectURI = fixtureRedirect
		needKind(t, c.ValidateAcquisition(r), InvalidGrant)
		r.RedirectURI = ""
		r.Authorization = valid.Authorization
		needKind(t, c.ValidateAcquisition(r), InvalidGrant)
	})
	t.Run("copy-registration-and-scope", func(t *testing.T) {
		id := c.Identity()
		clone, e := NewConfig(c.Profile(), id, c.Auth(), c.Timeout())
		if e != nil {
			t.Fatal(e)
		}
		id.RedirectURIs[0] = "https://foreign.example/"
		_, e = clone.BindAuthorization(id.RedirectURIs[0], scopes, "")
		needKind(t, e, TrustPolicyViolation)
		copy := clone.Identity()
		copy.RedirectURIs[0] = id.RedirectURIs[0]
		_, e = clone.BindAuthorization(copy.RedirectURIs[0], scopes, "")
		needKind(t, e, TrustPolicyViolation)
		scopes[0] = "forged"
		needKind(t, c.ValidateAcquisition(valid), TrustPolicyViolation)
	})
	t.Run("invalid-registered-values", func(t *testing.T) {
		for _, cb := range []string{"http://client.example/cb", "https://user@client.example/cb", "https://client.example/cb#fragment", "https://client.example/cb?x=%00", "https://client.example/cb?x=%qq", "https://client.example/%5cfoo", "https://client.example:0/cb", ""} {
			_, e := NewConfig(c.Profile(), ClientIdentity{ID: "consumer", RedirectURIs: []string{cb}}, c.Auth(), c.Timeout())
			needKind(t, e, InvalidConfiguration)
		}
		_, e := NewConfig(c.Profile(), ClientIdentity{ID: "consumer"}, c.Auth(), c.Timeout())
		needKind(t, e, InvalidConfiguration)
	})
}

func TestR1AcquisitionResponseScopes(t *testing.T) {
	s := profileSpec(OAuth2)
	s.Scopes = []string{"read", "write"}
	c := withConfig(t, s, ClientSecretBasic, time.Second)
	requested := []string{"read"}
	ctx, err := c.AcquisitionResponseContext(AcquisitionRequest{Grant: ClientCredentials, Scopes: requested})
	if err != nil {
		t.Fatal(err)
	}
	requested[0] = "write"
	full, err := c.AcquisitionResponseContext(AcquisitionRequest{Grant: ClientCredentials, Scopes: []string{"read", "write"}})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := c.AcquisitionResponseContext(AcquisitionRequest{Grant: ClientCredentials})
	if err != nil {
		t.Fatal(err)
	}
	out := TokenResponse{AccessToken: NewSecret("fixture"), Type: Bearer, ProviderID: c.Profile().ID(), ClientID: c.Identity().ID}
	for _, tc := range []struct {
		name   string
		ctx    ResponseContext
		scopes ScopeField
		want   []string
	}{
		{"exact", ctx, ScopeField{true, []string{"read"}}, []string{"read"}},
		{"subset", full, ScopeField{true, []string{"write"}}, []string{"write"}},
		{"within-profile-but-not-requested", ctx, ScopeField{true, []string{"read", "write"}}, nil},
		{"outside-profile", ctx, ScopeField{true, []string{"third"}}, nil},
		{"omitted-known", ctx, ScopeField{}, []string{"read"}},
		{"omitted-unknown-default", unknown, ScopeField{}, nil},
		{"explicit-unknown-default", unknown, ScopeField{true, []string{"read"}}, nil},
		{"omitted-zero-context", ResponseContext{}, ScopeField{}, nil},
		{"explicit-empty", ctx, ScopeField{true, []string{}}, nil},
		{"explicit-invalid", ctx, ScopeField{true, []string{"read write"}}, nil},
		{"duplicates", ctx, ScopeField{true, []string{"read", "read"}}, nil},
		{"contradictory-presence", ctx, ScopeField{false, []string{"read"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := out
			r.Scopes = tc.scopes
			g, e := c.ValidateResponse(tc.ctx, r)
			if tc.want == nil {
				needKind(t, e, InvalidProviderResponse)
				return
			}
			if e != nil || !slices.Equal(g.Effective(), tc.want) {
				t.Fatalf("got %v, %v", g.Effective(), e)
			}
			got := g.Effective()
			got[0] = "forged"
			if !slices.Equal(g.Effective(), tc.want) {
				t.Fatal("mutable response")
			}
		})
	}
	t.Run("reject-cross-config-context", func(t *testing.T) {
		other := withConfig(t, s, ClientSecretBasic, time.Second)
		_, e := other.ValidateResponse(ctx, out)
		needKind(t, e, InvalidProviderResponse)
	})
}

func TestR1RefreshScopeAuthority(t *testing.T) {
	s := profileSpec(OIDC)
	s.Scopes = []string{"openid", "read", "write", "admin"}
	c := withConfig(t, s, ClientSecretBasic, time.Second)
	g := originalGrant(t, c, []string{"openid", "read", "write"})
	out := TokenResponse{AccessToken: NewSecret("fixture"), Type: Bearer, ProviderID: c.Profile().ID(), ClientID: c.Identity().ID}
	for _, tc := range []struct {
		name      string
		original  GrantedScopes
		requested []string
		scopes    ScopeField
		want      []string
		before    ErrorKind
	}{
		{"original", g, []string{"openid", "read", "write"}, ScopeField{true, []string{"openid", "read", "write"}}, []string{"openid", "read", "write"}, 0},
		{"reduce-omitted", g, []string{"read"}, ScopeField{}, []string{"read"}, 0},
		{"reduce-explicit", g, []string{"read"}, ScopeField{true, []string{"read"}}, []string{"read"}, 0},
		{"request-expansion", g, []string{"read", "admin"}, ScopeField{}, nil, TrustPolicyViolation},
		{"response-exceeds-request", g, []string{"read"}, ScopeField{true, []string{"read", "write"}}, nil, 0},
		{"response-exceeds-original", g, nil, ScopeField{true, []string{"read", "admin"}}, nil, 0},
		{"omitted-original", g, nil, ScopeField{}, []string{"openid", "read", "write"}, 0},
		{"empty-non-nil-request", g, []string{}, ScopeField{}, nil, InvalidGrant},
		{"missing-original", GrantedScopes{}, nil, ScopeField{}, nil, TrustPolicyViolation},
		{"cross-config-original", originalGrant(t, withConfig(t, s, ClientSecretBasic, time.Second), []string{"openid", "read"}), nil, ScopeField{}, nil, TrustPolicyViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, e := c.RefreshResponseContext(RefreshRequest{RefreshToken: NewSecret("fixture"), OriginalGrant: tc.original, Scopes: tc.requested})
			if tc.before != 0 {
				needKind(t, e, tc.before)
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			r := out
			r.Scopes = tc.scopes
			next, e := c.ValidateResponse(ctx, r)
			if tc.want == nil {
				needKind(t, e, InvalidProviderResponse)
				return
			}
			if e != nil || !slices.Equal(next.Effective(), tc.want) {
				t.Fatalf("scope mismatch: %v %v", next.Effective(), e)
			}
			legacy, e := c.RefreshResponseContext(RefreshRequest{RefreshToken: NewSecret("fixture"), OriginalGrant: next})
			if e != nil || !slices.Equal(legacy.budget, []string{"openid", "read", "write"}) {
				t.Fatal("effective access scope corrupted the original refresh-token ceiling")
			}
		})
	}
}

func FuzzRedirectURI(f *testing.F) {
	for _, s := range []string{fixtureRedirect, fixtureAlternate, "http://client.example/cb", "https://x/cb?x=%0a", "https://x/cb#x", "https://x/cb?x=%61"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if !validRedirectURI(raw) {
			return
		}
		c := withConfig(t, profileSpec(OAuth2), ClientSecretBasic, time.Second)
		id := c.Identity()
		id.RedirectURIs = []string{raw}
		c, e := NewConfig(c.Profile(), id, c.Auth(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		a, e := c.BindAuthorization(raw, []string{"read"}, "")
		if e != nil || a.redirectURI != raw {
			t.Fatal("registered bytes modified")
		}
		_, e = c.BindAuthorization(raw+"#x", []string{"read"}, "")
		needKind(t, e, TrustPolicyViolation)
	})
}
