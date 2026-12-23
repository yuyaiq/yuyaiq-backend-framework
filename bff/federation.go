package bff

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

// OP session IDs never serve as browser handles. Secret fields must not be
// projected outside the store/verified-provider boundary.
type FederatedIdentity struct {
	Issuer, Client string
	SID, Subject   oauthclient.Secret
}

type FederatedClosure struct {
	Session           Session
	Client            string
	Linked, Revocable bool
}

// FederatedStore is an opt-in extension. ReplaceFederated and InvalidateFederated
// are ordered with Admit. EndFederated may return protected material only after
// local invalidation is confirmed; it must not return material a second time.
type FederatedStore interface {
	EnterpriseStore
	FederationReady() bool
	ReplaceFederated(context.Context, string, string, Session, time.Time, FederatedIdentity) error
	EndFederated(context.Context, string, string, time.Time) (FederatedClosure, error)
	InvalidateFederated(context.Context, FederatedIdentity, oauthclient.Secret) error
}

type LogoutTokenVerifier interface {
	Issuer() string
	Audience() string
	VerifyLogout(context.Context, string) (sid, subject, eventID string, err error)
}

// ProviderLogout is explicitly composed with the RP for this issuer/client.
// RevokeAccess selects the same RP client’s revoker for its original access
// credential only. EndSessionEndpoint is a pinned
// HTTPS endpoint that supports client_id without an ID token hint.
type ProviderLogout struct {
	Verifier           LogoutTokenVerifier
	RevokeAccess       bool
	revoker            oauthclient.Revoker
	EndSessionEndpoint string
}

type federation struct {
	store    FederatedStore
	profiles map[string]ProviderLogout
}

// NewFederated retains the existing Enterprise and Store/Memory contracts.
func NewFederated(c Config, e EnterpriseOptions, profiles map[string]ProviderLogout) (*Handler, error) {
	store, ok := e.Store.(FederatedStore)
	if !ok || !store.FederationReady() || len(profiles) == 0 {
		return nil, ErrConfig
	}
	h, err := NewEnterprise(c, e)
	if err != nil {
		return nil, err
	}
	h.federation = &federation{store: store, profiles: make(map[string]ProviderLogout, len(profiles))}
	for name, p := range profiles {
		provider, ok := h.c.Providers[name]
		if !ok || !provider.RP.SupportsFederatedLogin() ||
			(p.Verifier == nil && !p.RevokeAccess && p.EndSessionEndpoint == "") ||
			(p.Verifier != nil && (p.Verifier.Issuer() != provider.RP.Issuer() || p.Verifier.Audience() != provider.RP.ClientID())) {
			return nil, ErrConfig
		}
		if p.EndSessionEndpoint != "" {
			u, ok := https(p.EndSessionEndpoint)
			if !ok || u.Path == "" {
				return nil, ErrConfig
			}
		}
		if p.RevokeAccess {
			var ok bool
			p.revoker, ok = provider.RP.AccessRevoker()
			if !ok {
				return nil, ErrConfig
			}
		}
		h.federation.profiles[name] = p
	}
	return h, nil
}

const logoutCookie = "__Host-ybf-logout"
const logoutReturn = "/logout-return"

type logoutResult struct {
	Local      string `json:"local"`
	Revocation string `json:"revocation"`
	Provider   string `json:"provider"`
	Next       string `json:"next,omitempty"`
}

func (h *Handler) federatedLogout(w http.ResponseWriter, r *http.Request, proof string) {
	x, err := h.federation.store.EndFederated(r.Context(), cookie(r, sessionCookie), proof, h.now())
	if err != nil {
		w.WriteHeader(403)
		return
	}
	set(w, sessionCookie, "", http.SameSiteStrictMode, time.Time{})
	h.record(r.Context(), x.Session, "session.logout-local")
	res := logoutResult{Local: "closed", Revocation: "not_configured", Provider: "not_configured"}
	if x.Linked {
		for name, p := range h.federation.profiles {
			rp := h.c.Providers[name].RP
			if rp.Issuer() != x.Session.Issuer || rp.ClientID() != x.Client {
				continue
			}
			if p.revoker != nil {
				res.Revocation = "not_applicable"
				if x.Revocable {
					res.Revocation = h.revokeAccess(r.Context(), p.revoker, x.Session)
				}
			}
			if p.EndSessionEndpoint != "" {
				res.Provider = "not_started"
				if next, ok := h.beginProviderLogout(w, r, name, rp.ClientID(), p.EndSessionEndpoint); ok {
					res.Provider, res.Next = "navigation_required", next
				}
			}
			break
		}
	}
	clear(x.Session.SealedAccess)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (h *Handler) revokeAccess(ctx context.Context, revoker oauthclient.Revoker, s Session) string {
	plain, err := h.c.Protector.Open(ctx, aad(s, h.c.PublicOrigin, h.c.UpstreamURL), s.SealedAccess)
	defer clear(plain)
	if err != nil || len(plain) == 0 {
		return "not_dispatched"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err = revoker.Revoke(ctx, oauthclient.RevocationRequest{Token: oauthclient.NewSecret(string(plain)), Hint: oauthclient.HintAccess})
	if err != nil {
		if f, ok := err.(oauthclient.Failure); ok && f.Outcome() == oauthclient.NotDispatched {
			return "not_dispatched"
		}
		return "unconfirmed"
	}
	return "acknowledged"
}

func (h *Handler) logoutAAD(state, proof string) []byte {
	data, _ := json.Marshal([]string{"yuyaiq.bff.logout.v1", h.c.PublicOrigin, h.enterprise.ProfileVersion, state, proof})
	return data
}

func (h *Handler) beginProviderLogout(w http.ResponseWriter, r *http.Request, name, client, endpoint string) (string, bool) {
	state, proof := random(), random()
	if state == "" || proof == "" {
		return "", false
	}
	until := h.now().Add(3 * time.Minute)
	sealed, err := h.enterprise.TransactionProtector.Protect(r.Context(), h.logoutAAD(state, proof), []byte(name))
	if err != nil || h.federation.store.BeginSealed(r.Context(), state, proof, sealed, until) != nil {
		return "", false
	}
	u, _ := url.Parse(endpoint)
	u.RawQuery = url.Values{"client_id": {client}, "post_logout_redirect_uri": {h.c.PublicOrigin + logoutReturn}, "state": {state}}.Encode()
	set(w, logoutCookie, proof, http.SameSiteLaxMode, until)
	return u.String(), true
}

func (h *Handler) providerLogoutReturn(w http.ResponseWriter, r *http.Request) {
	q, ok := query(r, "state", "error")
	state, proof := q.Get("state"), cookie(r, logoutCookie)
	if !ok || !validHandle(state) || proof == "" {
		w.WriteHeader(400)
		return
	}
	sealed, err := h.federation.store.TakeSealed(r.Context(), state, proof)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	name, err := h.enterprise.TransactionProtector.Open(r.Context(), h.logoutAAD(state, proof), sealed)
	defer clear(name)
	_, exists := h.federation.profiles[string(name)]
	if err != nil || !exists {
		w.WriteHeader(400)
		return
	}
	set(w, logoutCookie, "", http.SameSiteLaxMode, time.Time{})
	result := "return_correlated"
	if q.Has("error") {
		result = "unconfirmed"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(logoutResult{Local: "closed", Revocation: "not_reported_on_return", Provider: result})
}

func (h *Handler) backChannelLogout(w http.ResponseWriter, r *http.Request) {
	q, ok := query(r, "provider")
	p, enabled := h.federation.profiles[q.Get("provider")]
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if !ok || !enabled || p.Verifier == nil || err != nil || media != "application/x-www-form-urlencoded" {
		w.WriteHeader(400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32768)
	data, err := io.ReadAll(r.Body)
	defer clear(data)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	form, err := url.ParseQuery(string(data))
	if err != nil || len(form) != 1 || len(form["logout_token"]) != 1 || form.Get("logout_token") == "" {
		w.WriteHeader(400)
		return
	}
	sid, sub, jti, err := p.Verifier.VerifyLogout(r.Context(), form.Get("logout_token"))
	if err != nil || sid == "" || jti == "" {
		w.WriteHeader(400)
		return
	}
	ref := FederatedIdentity{Issuer: p.Verifier.Issuer(), Client: p.Verifier.Audience(), SID: oauthclient.NewSecret(sid), Subject: oauthclient.NewSecret(sub)}
	if h.federation.store.InvalidateFederated(r.Context(), ref, oauthclient.NewSecret(jti)) != nil {
		w.WriteHeader(503)
		return
	}
	w.WriteHeader(200)
}
