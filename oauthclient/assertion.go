package oauthclient

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"
)

// ClientAssertionSigner signs an RS256 JWS signing input using the deployment's
// backend-held key for a logical credential reference. It must be concurrency
// safe and must not retain or log the input. It returns only the raw signature.
type ClientAssertionSigner interface {
	SignRS256(context.Context, CredentialRef, []byte) ([]byte, error)
}

func (a AuthMethod) confidentialRefresh() bool {
	return a == ClientSecretBasic || a == PrivateKeyJWT
}

func (o *Operations) clientAssertion(ctx context.Context) (Secret, error) {
	if err := ctx.Err(); err != nil {
		return Secret{}, wireFailure(err, NotDispatched)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return Secret{}, NewFailure(ProviderUnavailable, NotDispatched)
	}
	encode := base64.RawURLEncoding.EncodeToString
	now := o.now()
	head, err := json.Marshal(struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
		KeyID     string `json:"kid"`
	}{"RS256", "client-authentication+jwt", o.keyID})
	if err != nil {
		return Secret{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	exp := now.Add(30 * time.Second)
	claims, err := json.Marshal(struct {
		Issuer   string `json:"iss"`
		Subject  string `json:"sub"`
		Audience string `json:"aud"`
		ID       string `json:"jti"`
		Issued   int64  `json:"iat"`
		Expires  int64  `json:"exp"`
	}{o.cfg.identity.ID, o.cfg.identity.ID, o.cfg.profile.issuer, encode(id), now.Unix(), exp.Unix()})
	if err != nil {
		return Secret{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	input := encode(head) + "." + encode(claims)
	sig, err := o.sign.SignRS256(ctx, o.cfg.auth.Credential, []byte(input))
	if ctx.Err() != nil {
		return Secret{}, wireFailure(ctx.Err(), NotDispatched)
	}
	if err != nil || len(sig) < 256 || len(sig) > 1024 || !o.now().Before(exp) {
		// Do not expose signer errors or assertion material and never try Basic.
		return Secret{}, NewFailure(ProviderUnavailable, NotDispatched)
	}
	return NewSecret(input + "." + encode(sig)), nil
}
