package oidcsecurity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestKeycloakPayloadProfile(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config := defaultConfig()
	strict, err := NewIDTokenVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	opt, err := NewKeycloakIDTokenVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []*IDTokenVerifier{strict, opt} {
		t.Cleanup(v.Close)
		v.keys.snapshot = &keySet{keys: map[string]verificationKey{"exact-key": {algorithm: "RS256", public: &key.PublicKey}}, until: time.Now().Add(time.Minute)}
	}
	cases := []struct {
		name, kind, joseType, payloadType string
		optIn, valid                      bool
		change                            func(map[string]any)
	}{
		{"default ID", "id", "JWT", "", false, true, nil},
		{"default Logout", "logout", "logout+jwt", "", false, true, nil},
		{"opt-in ID", "id", "JWT", "ID", true, true, nil},
		{"opt-in Logout", "logout", "logout+jwt", "Logout", true, true, nil},
		{"default typed ID remains rejected", "id", "JWT", "ID", false, false, nil},
		{"default typed Logout remains rejected", "logout", "JWT", "Logout", false, false, nil},
		{"opt-in ID requires type", "id", "JWT", "", true, false, nil},
		{"opt-in Logout requires type", "logout", "JWT", "", true, false, nil},
		{"non-ID purpose not accepted", "id", "JWT", "Bearer", true, false, nil},
		{"non-Logout purpose not accepted", "logout", "JWT", "ID", true, false, nil},
		{"JOSE type remains independent", "id", "at+jwt", "ID", true, false, nil},
		{"audience remains exact", "id", "JWT", "ID", true, false, func(m map[string]any) { m["aud"] = "other" }},
		{"issuer remains exact", "logout", "JWT", "Logout", true, false, func(m map[string]any) { m["iss"] = "https://other.example" }},
		{"ID nonce still required", "id", "JWT", "ID", true, false, func(m map[string]any) { delete(m, "nonce") }},
		{"Logout events still required", "logout", "JWT", "Logout", true, false, func(m map[string]any) { delete(m, "events") }},
		{"Logout still requires expiry", "logout", "JWT", "Logout", true, false, func(m map[string]any) { delete(m, "exp") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			now := time.Now().Unix()
			claims := map[string]any{"iss": config.Issuer, "aud": config.Audience, "sid": "lab-session", "sub": "lab-user", "iat": now - 1, "exp": now + 60}
			if c.kind == "id" {
				claims["nonce"] = "lab-nonce"
			} else {
				claims["events"] = map[string]any{logoutEvent: map[string]any{}}
				claims["jti"] = "lab-event"
			}
			if c.payloadType != "" {
				claims["typ"] = c.payloadType
			}
			if c.change != nil {
				c.change(claims)
			}
			raw, e := json.Marshal(claims)
			if e != nil {
				t.Fatal(e)
			}
			signed := signJWT(t, key, jose.RS256, c.joseType, raw)
			v := strict
			if c.optIn {
				v = opt
			}
			var sid string
			if c.kind == "id" {
				_, sid, e = v.VerifyFederatedLogin(t.Context(), signed, "lab-nonce", "lab-access")
			} else {
				sid, _, _, e = v.VerifyLogout(t.Context(), signed)
			}
			if c.valid {
				if e != nil || sid != "lab-session" {
					t.Fatal("valid profile not accepted")
				}
			} else if e == nil {
				t.Fatal("outside profile unexpectedly accepted")
			}
		})
	}
}
