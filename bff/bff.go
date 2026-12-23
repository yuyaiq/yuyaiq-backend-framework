// Package bff composes an opt-in, server-side federated browser session.
// It is not an OP, a PDP, a general proxy or a distributed session runtime.
package bff

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/audit"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/observe"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/svchttp"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

const sessionCookie = "__Host-ybf-session"
const transactionCookie = "__Host-ybf-login"

var ErrConfig = errors.New("bff: invalid composition")

type Provider struct {
	RP       *oauthclient.OIDCRelyingParty
	Scopes   []string
	Resource string
}

// UpstreamResultPolicy selects the public, bodyless result of the pinned GET
// operation. Neither policy grants access; the upstream PEPs own authorization.
type UpstreamResultPolicy uint8

const (
	// DefaultUpstreamResult preserves the original 2xx-to-204 projection.
	DefaultUpstreamResult UpstreamResultPolicy = iota
	// ExactResourceReadResult is for a governed GET with an exact 200 success
	// contract. It preserves 503 as unavailable, distinct from denial. It must
	// only be composed with operation/resource PEPs; it does not implement them.
	ExactResourceReadResult
)

type Config struct {
	AuditFailure func(error) // receives a sanitized informational audit failure, never request credentials
	// PublicOrigin is a fixed HTTPS origin. Mount the handler at root. The
	// only redirect callback registered in each RP must be Origin+/callback.
	PublicOrigin, DefaultReturn, UpstreamURL    string
	Returns                                     []string
	Providers                                   map[string]Provider
	TransactionTTL, Idle, Absolute, RotateAfter time.Duration
	Store                                       Store
	Protector                                   oauthclient.KeyProtector
	// Resolve maps verified issuer/subject to application-owned tenant scope.
	Resolve func(context.Context, string, string) (tenant.Scope, error)
	// AuthorizeAPI is a trusted application gate. The upstream still decides
	// authorization using the access credential at its own PEP.
	AuthorizeAPI   func(context.Context, string, string) bool
	Upstream       *svchttp.Client
	UpstreamResult UpstreamResultPolicy
	Audit          *audit.Recorder
	AuditStore     audit.Store
	Observe        *observe.HTTPConfig
}

type Handler struct {
	c                Config
	public, upstream *url.URL
	handler          http.Handler
	now              func() time.Time
	enterprise       *EnterpriseOptions
	federation       *federation
}

func New(c Config) (*Handler, error) {
	public, ok := https(c.PublicOrigin)
	up, upOK := https(c.UpstreamURL)
	if !ok || public.Path != "" || !upOK || up.Path == "" || !safeRoute(c.DefaultReturn) ||
		!slices.Contains(c.Returns, c.DefaultReturn) || !bounds(c.TransactionTTL, time.Minute*10) ||
		!bounds(c.Absolute, time.Hour*24) || !bounds(c.Idle, c.Absolute) || c.RotateAfter < 0 ||
		c.RotateAfter > c.Absolute || c.Store == nil || c.Protector == nil || c.Resolve == nil ||
		c.AuthorizeAPI == nil || c.Upstream == nil || c.UpstreamResult > ExactResourceReadResult || len(c.Providers) == 0 || len(c.Providers) > 16 ||
		(c.Audit == nil) != (c.AuditStore == nil) || (c.AuditStore != nil && c.AuditFailure == nil) {
		return nil, ErrConfig
	}
	c.Returns = slices.Clone(c.Returns)
	for _, r := range c.Returns {
		if !safeRoute(r) {
			return nil, ErrConfig
		}
	}
	providers := make(map[string]Provider, len(c.Providers))
	issuers := map[string]bool{}
	for name, v := range c.Providers {
		if !validName(name) || v.RP == nil || issuers[v.RP.Issuer()] {
			return nil, ErrConfig
		}
		// Validate registered callback and scopes at composition time, no I/O.
		s := strings.Repeat("a", 43)
		z := sha256.Sum256([]byte(s))
		if _, _, err := v.RP.AuthorizationURL(c.PublicOrigin+"/callback", v.Scopes, v.Resource, s, s, base64.RawURLEncoding.EncodeToString(z[:])); err != nil {
			return nil, ErrConfig
		}
		issuers[v.RP.Issuer()] = true
		v.Scopes = slices.Clone(v.Scopes)
		providers[name] = v
	}
	c.Providers = providers
	h := &Handler{c: c, public: public, upstream: up, now: time.Now}
	m := http.NewServeMux()
	m.HandleFunc("GET /login", h.login)
	m.HandleFunc("GET /callback", h.callback)
	m.HandleFunc("GET /session", h.session)
	m.HandleFunc("GET /api", h.api)
	m.HandleFunc("POST /logout", h.logout)
	m.HandleFunc("POST /context", h.contextChange)
	m.HandleFunc("GET /logout-return", h.providerLogoutReturn)
	m.HandleFunc("POST /backchannel-logout", h.backChannelLogout)
	h.handler = m
	if c.Observe != nil {
		h.handler = observe.HTTP(*c.Observe, m)
	}
	return h, nil
}
func bounds(d, max time.Duration) bool { return d > 0 && d <= max }
func https(raw string) (*url.URL, bool) {
	u, e := url.Parse(raw)
	return u, e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Opaque == "" && u.Fragment == "" && u.RawQuery == "" && !u.ForceQuery && u.RawPath == "" && !strings.ContainsAny(raw, "#\\\r\n\t")
}
func validName(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func safeRoute(s string) bool {
	if s == "" || !strings.HasPrefix(s, "/") || strings.Contains(s, "//") || len(s) > 240 {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/-_.", c)) {
			return false
		}
	}
	return true
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if r.Host != h.public.Host || r.URL.EscapedPath() != r.URL.Path || len(r.URL.RawQuery) > 8192 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Reject noncanonical path before ServeMux can redirect it with a raw query.
	switch r.URL.Path {
	case "/logout-return", "/backchannel-logout":
		if h.federation == nil {
			w.WriteHeader(404)
			return
		}
	case "/context":
		if h.enterprise == nil || h.enterprise.AuthorizeContext == nil {
			w.WriteHeader(404)
			return
		}
	case "/login", "/callback", "/session", "/api", "/logout":
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	want := http.MethodGet
	if r.URL.Path == "/logout" || r.URL.Path == "/context" || r.URL.Path == "/backchannel-logout" {
		want = http.MethodPost
	}
	if r.Method != want {
		w.Header().Set("Allow", want)
		w.WriteHeader(405)
		return
	}
	h.handler.ServeHTTP(w, r)
}
func random() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func cookie(r *http.Request, name string) string {
	var s string
	for _, c := range r.Cookies() {
		if c.Name == name {
			if s != "" || len(c.Value) != 43 {
				return ""
			}
			s = c.Value
		}
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(s); err != nil {
		return ""
	}
	return s
}
func set(w http.ResponseWriter, name, value string, same http.SameSite, until time.Time) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: same, Expires: until}
	if value == "" {
		c.MaxAge = -1
		c.Expires = time.Unix(1, 0).UTC()
	}
	http.SetCookie(w, c)
}
func query(r *http.Request, allowed ...string) (url.Values, bool) {
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		return nil, false
	}
	for k, v := range q {
		if !slices.Contains(allowed, k) || len(v) != 1 || v[0] == "" {
			return nil, false
		}
	}
	return q, true
}
func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	q, ok := query(r, "provider", "return_to")
	if !ok {
		w.WriteHeader(400)
		return
	}
	p, ok := h.c.Providers[q.Get("provider")]
	to := q.Get("return_to")
	if to == "" {
		to = h.c.DefaultReturn
	}
	if !ok || !slices.Contains(h.c.Returns, to) {
		w.WriteHeader(400)
		return
	}
	state, browser, nonce, verifier := random(), random(), random(), random()
	if state == "" || browser == "" || nonce == "" || verifier == "" {
		w.WriteHeader(503)
		return
	}
	challenge := sha256.Sum256([]byte(verifier))
	target, binding, err := p.RP.AuthorizationURL(h.c.PublicOrigin+"/callback", p.Scopes, p.Resource, state, nonce, base64.RawURLEncoding.EncodeToString(challenge[:]))
	if err != nil {
		w.WriteHeader(503)
		return
	}
	now := h.now()
	until := now.Add(h.c.TransactionTTL)
	previous := cookie(r, sessionCookie)
	if previous != "" {
		if _, _, err := h.c.Store.Use(r.Context(), previous, "", now, h.c.Idle, 0); err != nil {
			previous = ""
		}
	}
	t := Transaction{Provider: q.Get("provider"), ReturnTo: to, Previous: oauthclient.NewSecret(previous),
		BrowserProof: oauthclient.NewSecret(browser), Nonce: oauthclient.NewSecret(nonce), Verifier: oauthclient.NewSecret(verifier), Binding: binding, Until: until}
	if h.enterprise != nil {
		err = h.beginPortable(r.Context(), state, browser, target, t)
	} else {
		err = h.c.Store.Begin(r.Context(), state, t, now)
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	set(w, transactionCookie, browser, http.SameSiteLaxMode, until)
	http.Redirect(w, r, target, http.StatusSeeOther)
}
func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	q, ok := query(r, "state", "code", "iss", "error", "error_description", "error_uri")
	if !ok || len(q.Get("state")) != 43 {
		w.WriteHeader(400)
		return
	}
	var t Transaction
	var err error
	if h.enterprise != nil {
		t, err = h.takePortable(r.Context(), q.Get("state"), cookie(r, transactionCookie))
	} else {
		t, err = h.c.Store.Take(r.Context(), q.Get("state"), cookie(r, transactionCookie), h.now())
	}
	if err != nil {
		w.WriteHeader(401)
		return
	}
	set(w, transactionCookie, "", http.SameSiteLaxMode, time.Time{})
	p, ok := h.c.Providers[t.Provider]
	if !ok || q.Get("iss") != p.RP.Issuer() || q.Get("code") == "" || q.Has("error") || q.Has("error_description") || q.Has("error_uri") {
		w.WriteHeader(401)
		return
	}
	req := oauthclient.AcquisitionRequest{Grant: oauthclient.AuthorizationCode,
		Authorization: t.Binding, Code: oauthclient.NewSecret(q.Get("code")), PKCEVerifier: t.Verifier,
		RedirectURI: h.c.PublicOrigin + "/callback", Scopes: p.Scopes, Resource: p.Resource}
	var out oauthclient.OIDCLogin
	var opSID string
	federated := false
	if h.federation != nil {
		_, federated = h.federation.profiles[t.Provider]
	}
	if federated {
		out, opSID, err = p.RP.CompleteFederated(r.Context(), req, t.Nonce.Reveal())
	} else {
		out, err = p.RP.Complete(r.Context(), req, t.Nonce.Reveal())
	}
	if err != nil {
		w.WriteHeader(401)
		return
	}
	scope, err := h.c.Resolve(r.Context(), out.Issuer, out.Subject)
	if err != nil || scope.TenantID <= 0 || scope.CallerID == "" || len(scope.CallerID) > 256 {
		w.WriteHeader(403)
		return
	}
	now := h.now()
	s := Session{ID: random(), Issuer: out.Issuer, Subject: out.Subject, Scope: scope, CSRF: oauthclient.NewSecret(random()),
		Absolute: now.Add(h.c.Absolute), IdleExpiry: now.Add(h.c.Idle), AccessExpiry: out.ExpiresAt, Rotated: now}
	sid := random()
	if sid == "" || s.ID == "" || s.CSRF.Empty() {
		w.WriteHeader(503)
		return
	}
	plain := []byte(out.AccessToken.Reveal())
	defer clear(plain)
	s.SealedAccess, err = h.c.Protector.Protect(r.Context(), aad(s, h.c.PublicOrigin, h.c.UpstreamURL), plain)
	if err != nil || len(s.SealedAccess) == 0 || len(s.SealedAccess) > 512<<10 {
		w.WriteHeader(503)
		return
	}
	if federated {
		ref := FederatedIdentity{Issuer: out.Issuer, Client: p.RP.ClientID(), SID: oauthclient.NewSecret(opSID), Subject: oauthclient.NewSecret(out.Subject)}
		err = h.federation.store.ReplaceFederated(r.Context(), t.Previous.Reveal(), sid, s, h.now(), ref)
	} else {
		err = h.c.Store.Replace(r.Context(), t.Previous.Reveal(), sid, s, h.now())
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	set(w, sessionCookie, sid, http.SameSiteStrictMode, s.Absolute)
	h.record(r.Context(), s, "session.login")
	http.Redirect(w, r, t.ReturnTo, http.StatusSeeOther)
}
func aad(s Session, origin, target string) []byte {
	b, _ := json.Marshal(struct {
		Domain, Origin, Target, ID, Issuer, Subject string
		Tenant                                      tenant.Scope
	}{"yuyaiq.bff.access-session.v1", origin, target, s.ID, s.Issuer, s.Subject, s.Scope})
	return b
}
func (h *Handler) load(w http.ResponseWriter, r *http.Request, issueRotation bool) (Session, string, bool) {
	id := cookie(r, sessionCookie)
	if id == "" || r.URL.RawQuery != "" {
		w.WriteHeader(401)
		return Session{}, "", false
	}
	fresh := random()
	if fresh == "" {
		w.WriteHeader(503)
		return Session{}, "", false
	}
	s, rotated, err := h.c.Store.Use(r.Context(), id, fresh, h.now(), h.c.Idle, h.c.RotateAfter)
	if err != nil {
		w.WriteHeader(401)
		return Session{}, "", false
	}
	if rotated {
		if issueRotation {
			set(w, sessionCookie, fresh, http.SameSiteStrictMode, s.Absolute)
		}
		id = fresh
	}
	return s, id, true
}
func (h *Handler) session(w http.ResponseWriter, r *http.Request) {
	s, _, ok := h.load(w, r, true)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Authenticated bool   `json:"authenticated"`
		CSRF          string `json:"csrf"`
	}{true, s.CSRF.Reveal()})
}
func (h *Handler) api(w http.ResponseWriter, r *http.Request) {
	s, sid, ok := h.load(w, r, h.enterprise == nil)
	if !ok {
		return
	}
	ctx := tenant.WithTrustedScope(r.Context(), s.Scope)
	if !h.c.AuthorizeAPI(ctx, s.Issuer, s.Subject) {
		w.WriteHeader(403)
		return
	}
	plain, err := h.c.Protector.Open(ctx, aad(s, h.c.PublicOrigin, h.c.UpstreamURL), s.SealedAccess)
	defer clear(plain)
	if err != nil || len(plain) == 0 || expired(s, h.now()) {
		w.WriteHeader(401)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.upstream.String(), nil)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	req.Header.Set("Authorization", "Bearer "+string(plain))
	if h.enterprise != nil {
		if h.enterprise.Store.Admit(ctx, s.ID, sid) != nil {
			w.WriteHeader(401)
			return
		}
		if sid != cookie(r, sessionCookie) {
			set(w, sessionCookie, sid, http.SameSiteStrictMode, s.Absolute)
		}
	}
	// This is remote dispatch, not the BFF admission point. The resource
	// and its authorization authorities still decide whether to allow it.
	res, err := h.c.Upstream.Do(req)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	defer res.Body.Close()
	// Never proxy headers, redirects or arbitrary provider bodies to a browser.
	w.WriteHeader(projectUpstreamStatus(h.c.UpstreamResult, res.StatusCode))
}

func projectUpstreamStatus(policy UpstreamResultPolicy, status int) int {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return status
	case http.StatusOK:
		return http.StatusNoContent
	case http.StatusServiceUnavailable:
		if policy == ExactResourceReadResult {
			return http.StatusServiceUnavailable
		}
	default:
		if policy == DefaultUpstreamResult && status >= 200 && status < 300 {
			return http.StatusNoContent
		}
	}
	return http.StatusBadGateway
}
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	orig := r.Header.Values("Origin")
	proof := r.Header.Values("X-CSRF-Token")
	if len(orig) != 1 || orig[0] != h.c.PublicOrigin || len(proof) != 1 || len(proof[0]) != 43 ||
		r.URL.RawQuery != "" || r.ContentLength != 0 {
		w.WriteHeader(403)
		return
	}
	if h.federation != nil {
		h.federatedLogout(w, r, proof[0])
		return
	}
	s, err := h.c.Store.End(r.Context(), cookie(r, sessionCookie), proof[0], h.now())
	if err != nil {
		w.WriteHeader(403)
		return
	}
	set(w, sessionCookie, "", http.SameSiteStrictMode, time.Time{})
	h.record(r.Context(), s, "session.logout-local")
	w.WriteHeader(204)
}
func (h *Handler) record(ctx context.Context, s Session, action string) {
	if h.c.Audit == nil {
		return
	}
	ctx = tenant.WithTrustedScope(security.WithoutIdentity(ctx), tenant.Scope{TenantID: s.Scope.TenantID, CallerID: "bff"})
	id := random()
	if id == "" {
		return
	}
	e, err := h.c.Audit.Internal(ctx, audit.Declaration{ID: "event-" + id, Action: action, ObjectType: "session", ObjectID: "session-" + s.ID,
		OccurredAt: h.now(), Outcome: audit.Completed}, "bff")
	if err == nil {
		_, _ = audit.Informational(ctx, h.c.AuditStore, e, h.c.AuditFailure)
	} else {
		h.c.AuditFailure(audit.ErrValidation)
	}
}
