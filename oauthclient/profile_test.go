package oauthclient

import (
	"fmt"
	"testing"
	"time"
)

func profileSpec(proto Protocol) ProfileSpec {
	s := ProfileSpec{ID: "enterprise", Protocol: proto, TokenURL: "https://token.example/connect/token",
		AllowedOrigins:   []string{"https://token.example", "https://authorize.example", "https://issuer.example"},
		AuthorizationURL: "https://authorize.example/authorize", Grants: []Grant{AuthorizationCode, RefreshToken, ClientCredentials},
		ClientAuthentication: []AuthMethod{PublicClient, ClientSecretBasic}, Scopes: []string{"read"},
		Resources: []string{"urn:inventory"}, PKCES256: true}
	if proto == OIDC {
		s.Issuer = "https://issuer.example/tenant"
		s.DiscoveryURL = "https://issuer.example/tenant/.well-known/openid-configuration"
		s.Scopes = append(s.Scopes, "openid")
	}
	return s
}
func needKind(t *testing.T, err error, want ErrorKind) {
	t.Helper()
	f, ok := err.(Failure)
	if !ok || f.Kind() != want {
		t.Fatalf("wanted class %d, got %v", want, err)
	}
}
func withConfig(t *testing.T, s ProfileSpec, method AuthMethod, timeout time.Duration) Config {
	t.Helper()
	p, err := NewProfile(s)
	if err != nil {
		t.Fatal(err)
	}
	a := ClientAuth{Method: method}
	if method == ClientSecretBasic {
		a.Credential, err = NewCredentialRef("vault-ref")
		if err != nil {
			t.Fatal(err)
		}
	}
	id := ClientIdentity{ID: "consumer"}
	if p.SupportsGrant(AuthorizationCode) {
		id.RedirectURIs = []string{fixtureRedirect, fixtureAlternate}
	}
	c, err := NewConfig(p, id, a, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestProfiles(t *testing.T) {
	for _, tc := range []struct {
		name     string
		protocol Protocol
		machine  bool
		revoke   bool
	}{
		{"oauth-code-refresh", OAuth2, false, false},
		{"oauth-revocation", OAuth2, false, true},
		{"oauth-machine-only", OAuth2, true, false},
		{"oidc-cross-origin", OIDC, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := profileSpec(tc.protocol)
			if tc.machine {
				s.AuthorizationURL = ""
				s.PKCES256 = false
				s.Grants = []Grant{ClientCredentials}
				s.ClientAuthentication = []AuthMethod{ClientSecretBasic}
			}
			if tc.revoke {
				s.RevocationURL = "https://token.example/revoke"
			}
			c := withConfig(t, s, ClientSecretBasic, time.Second)
			p := c.Profile()
			if p.Protocol() != tc.protocol || p.Issuer() != s.Issuer || p.SupportsGrant(RefreshToken) == tc.machine {
				t.Fatal("declarations differ")
			}
			_, rev := p.Endpoint(RevocationEndpoint)
			if rev != tc.revoke {
				t.Fatal("incorrect revocation declaration")
			}
			r := TokenResponse{AccessToken: NewSecret("local-fixture"), Type: Bearer, ProviderID: p.ID(), ClientID: c.Identity().ID}
			if tc.machine {
				needKind(t, c.ValidateRefresh(RefreshRequest{}), UnsupportedCapability)
				ctx, err := c.AcquisitionResponseContext(AcquisitionRequest{Grant: ClientCredentials, Scopes: []string{"read"}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = c.ValidateResponse(ctx, r); err != nil {
					t.Fatal("optional fields required:", err)
				}
			} else {
				req := codeRequest(t, c, s.Scopes, "urn:inventory")
				if err := c.ValidateAcquisition(req); err != nil {
					t.Fatal(err)
				}
				g := originalGrant(t, c, s.Scopes)
				rr := RefreshRequest{RefreshToken: NewSecret("fake-refresh"), OriginalGrant: g}
				if err := c.ValidateRefresh(rr); err != nil {
					t.Fatal(err)
				}
				ctx, err := c.RefreshResponseContext(rr)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = c.ValidateResponse(ctx, r); err != nil {
					t.Fatal("optional fields required:", err)
				}
			}
		})
	}
}
func TestInvalidProfiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*ProfileSpec)
		kind ErrorKind
	}{
		{"missing-id", func(s *ProfileSpec) { s.ID = "" }, InvalidConfiguration},
		{"missing-token", func(s *ProfileSpec) { s.TokenURL = "" }, InvalidConfiguration},
		{"unsupported-grant", func(s *ProfileSpec) { s.Grants = []Grant{99} }, InvalidConfiguration},
		{"duplicate-grant", func(s *ProfileSpec) { s.Grants = append(s.Grants, RefreshToken) }, InvalidConfiguration},
		{"refresh-alone", func(s *ProfileSpec) { s.Grants = []Grant{RefreshToken} }, InvalidConfiguration},
		{"no-pkce", func(s *ProfileSpec) { s.PKCES256 = false }, InvalidConfiguration},
		{"oidc-no-issuer", func(s *ProfileSpec) { s.Issuer = "" }, InvalidConfiguration},
		{"oidc-no-scope", func(s *ProfileSpec) { s.Scopes = []string{"read"} }, InvalidConfiguration},
		{"oauth-with-openid", func(s *ProfileSpec) { s.Protocol = OAuth2 }, InvalidConfiguration},
		{"incompatible-auth", func(s *ProfileSpec) { s.ClientAuthentication = []AuthMethod{PublicClient} }, InvalidConfiguration},
		{"bad-auth", func(s *ProfileSpec) { s.ClientAuthentication = []AuthMethod{98} }, InvalidConfiguration},
		{"insecure-url", func(s *ProfileSpec) { s.TokenURL = "http://token.example/token" }, InvalidConfiguration},
		{"userinfo", func(s *ProfileSpec) { s.TokenURL = "https://user@token.example/token" }, InvalidConfiguration},
		{"fragment", func(s *ProfileSpec) { s.TokenURL += " #anchor" }, InvalidConfiguration},
		{"query", func(s *ProfileSpec) { s.TokenURL += "?x=1" }, InvalidConfiguration},
		{"bad-path", func(s *ProfileSpec) { s.TokenURL = "https://token.example/a/../token" }, InvalidConfiguration},
		{"malformed", func(s *ProfileSpec) { s.TokenURL = "https://[broken" }, InvalidConfiguration},
		{"unknown-origin", func(s *ProfileSpec) { s.TokenURL = "https://untrusted.example/token" }, TrustPolicyViolation},
		{"unknown-port", func(s *ProfileSpec) { s.TokenURL = "https://token.example:8443/token" }, TrustPolicyViolation},
		{"duplicate-origin", func(s *ProfileSpec) { s.AllowedOrigins = append(s.AllowedOrigins, "https://TOKEN.EXAMPLE:443/") }, InvalidConfiguration},
		{"duplicated-endpoint", func(s *ProfileSpec) { s.RevocationURL = s.TokenURL }, InvalidConfiguration},
		{"invalid-scope", func(s *ProfileSpec) { s.Scopes = append(s.Scopes, "two scopes") }, InvalidConfiguration},
		{"invalid-resource", func(s *ProfileSpec) { s.Resources = []string{"relative"} }, InvalidConfiguration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := profileSpec(OIDC)
			tc.edit(&s)
			_, err := NewProfile(s)
			needKind(t, err, tc.kind)
		})
	}
}
func TestConfigAndCapabilities(t *testing.T) {
	s := profileSpec(OAuth2)
	c := withConfig(t, s, PublicClient, time.Second)
	p := c.Profile()
	g := originalGrant(t, c, []string{"read"})
	rr := RefreshRequest{RefreshToken: NewSecret("fixture"), OriginalGrant: g}
	ctx, err := c.RefreshResponseContext(rr)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(r TokenResponse) error { _, err := c.ValidateResponse(ctx, r); return err }
	s.Scopes[0] = "forged"
	for _, tc := range []struct {
		name string
		err  error
		kind ErrorKind
	}{
		{"public-m2m", c.ValidateAcquisition(AcquisitionRequest{Grant: ClientCredentials}), UnsupportedCapability},
		{"refresh-as-acquisition", c.ValidateAcquisition(AcquisitionRequest{Grant: RefreshToken}), UnsupportedCapability},
		{"missing-code", c.ValidateAcquisition(AcquisitionRequest{Grant: AuthorizationCode}), InvalidGrant},
		{"no-revocation", c.ValidateRevocation(RevocationRequest{Token: NewSecret("fixture")}), UnsupportedCapability},
		{"not-allowed-scope", c.ValidateRefresh(RefreshRequest{RefreshToken: NewSecret("fixture"), Scopes: []string{"forged"}}), TrustPolicyViolation},
		{"wrong-resource", c.ValidateRefresh(RefreshRequest{RefreshToken: NewSecret("fixture"), Resource: "urn:other"}), TrustPolicyViolation},
		{"wrong-context", validate(TokenResponse{AccessToken: NewSecret("fixture"), Type: Bearer, ProviderID: p.ID(), ClientID: "another"}), InvalidProviderResponse},
		{"oauth-id-token", validate(TokenResponse{AccessToken: NewSecret("fixture"), IDToken: NewSecret("fixture"), Type: Bearer, ProviderID: p.ID(), ClientID: c.Identity().ID}), InvalidProviderResponse},
	} {
		t.Run(tc.name, func(t *testing.T) { needKind(t, tc.err, tc.kind) })
	}
	if err := c.ValidateRefresh(RefreshRequest{RefreshToken: NewSecret("fixture"), OriginalGrant: g, Scopes: []string{"read"}}); err != nil {
		t.Fatal("caller mutated profile", err)
	}
	for _, d := range []time.Duration{0, -time.Second, 3 * time.Minute} {
		_, err := NewConfig(p, c.Identity(), c.Auth(), d)
		needKind(t, err, InvalidConfiguration)
	}
	_, err = NewConfig(p, c.Identity(), ClientAuth{Method: ClientSecretBasic}, time.Second)
	needKind(t, err, InvalidConfiguration)
	_, err = NewConfig(Profile{}, c.Identity(), c.Auth(), time.Second)
	needKind(t, err, InvalidConfiguration)
	for i, s := range []string{"", "..", "path/to/secret", "https://store", "wrong id", "x\n"} {
		t.Run(fmt.Sprint("credential-", i), func(t *testing.T) { _, err := NewCredentialRef(s); needKind(t, err, InvalidConfiguration) })
	}
}
func FuzzEndpointURL(f *testing.F) {
	for _, s := range []string{"https://issuer.example/token", "https://[::1]:8443/token", "https://issuer.example/%2F", "https://x@issuer.example/token", "http://x/", "https://x/a/../b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, o, ok := endpointURL(s)
		if !ok {
			return
		}
		v, p, ok := endpointURL(u.String())
		if !ok || v.String() != u.String() || o != p || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			t.Fatal("unsafe canonical URL")
		}
	})
}
