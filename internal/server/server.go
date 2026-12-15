// Package server is the broker's HTTP API: Handler on its tailnet listener,
// PublicHandler on its public listener.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/authz"
	"github.com/Les-Sherpas/sesame/internal/awssts"
	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/identity"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/stepup"
	"github.com/Les-Sherpas/sesame/internal/workload"
)

// RequestIDHeader carries the request's ID on every response; the audit line of the
// request has it as request_id, and a refusal of an upstream error names it.
const RequestIDHeader = "Sesame-Request-Id"

// Body limits: an API request is a few hundred bytes; an apt Release file is at most
// aptsign.MaxRelease, base64-encoded in JSON.
const (
	maxBody     = 4096
	maxSignBody = 3 << 20
)

type GitHubMinter interface {
	Mint(ctx context.Context, key *rsa.PrivateKey, repo string, perms map[string]string) (*github.Token, error)
	VerifyRelease(ctx context.Context, key *rsa.PrivateKey, repo, tag, commit string) (*github.Release, error)
}

type AWSVendor interface {
	Assume(ctx context.Context, key material.AWSKey, role registry.AWSRole, client string, seconds int32, requestID string) (*awssts.Creds, error)
}

type Server struct {
	Store  *material.Store
	WhoIs  identity.WhoIser
	GitHub GitHubMinter
	AWS    AWSVendor
	Audit  *audit.Logger
	Owner  string
	Now    func() time.Time
	// UI serves the read-only web interface under /ui/ (internal/ui).
	UI http.Handler
	// StepUp checks the step-up of a break-glass request (internal/stepup).
	StepUp *stepup.Verifier
	// Limits caps each client's credential requests (CODE-6).
	Limits *RateLimits
	// Workload authenticates the public listener's callers.
	Workload *workload.Verifier
}

// RateLimits is a token bucket per client: Burst requests at once, then one every Every.
// A client over it gets 429 until the bucket refills.
type RateLimits struct {
	Every time.Duration
	Burst int

	mu sync.Mutex
	m  map[string]*rate.Limiter
}

// DefaultRateLimits: 30 credentials a minute per client, 20 at once. A release pipeline
// asks for a handful; a loop draining the App's GitHub quota is cut short.
func DefaultRateLimits() *RateLimits { return &RateLimits{Every: 2 * time.Second, Burst: 20} }

func (l *RateLimits) Allow(client string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	lim, ok := l.m[client]
	if !ok {
		if l.m == nil {
			l.m = map[string]*rate.Limiter{}
		}
		lim = rate.NewLimiter(rate.Every(l.Every), l.Burst)
		l.m[client] = lim
	}
	return lim.AllowN(now, 1)
}

type requestIDKey struct{}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func requestID(r *http.Request) string {
	id, _ := r.Context().Value(requestIDKey{}).(string)
	return id
}

// authenticator names the caller and reads its body (at most limit bytes), or writes and
// audits the refusal. The tailnet and the public listener differ only in theirs.
type authenticator func(w http.ResponseWriter, r *http.Request, engine, target string, limit int64) (*call, bool)

// Handler serves the tailnet listener: the vending routes, apt signing, whoami, the
// registry and the web UI, for CI handles and operators.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.vend(mux, s.authenticate)
	mux.HandleFunc("GET /v1/whoami", s.whoami)
	mux.HandleFunc("GET /v1/registry", s.registryView)
	mux.Handle("GET /ui/", s.UI)
	mux.Handle("GET /{$}", http.RedirectHandler("/ui/", http.StatusFound))
	return s.wrap(mux, false)
}

// PublicHandler serves the public listener: the vending routes, apt signing and whoami,
// for workloads only. Nothing an operator reads is routed here.
func (s *Server) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	s.vend(mux, s.authenticateWorkload)
	mux.HandleFunc("GET /v1/whoami", s.workloadWhoami)
	return s.wrap(mux, true)
}

func (s *Server) vend(mux *http.ServeMux, auth authenticator) {
	mux.HandleFunc("POST /v1/github/token", func(w http.ResponseWriter, r *http.Request) { s.githubToken(w, r, auth) })
	mux.HandleFunc("POST /v1/aws/creds", func(w http.ResponseWriter, r *http.Request) { s.awsCreds(w, r, auth) })
	mux.HandleFunc("GET /v1/secret/{name}", func(w http.ResponseWriter, r *http.Request) { s.secret(w, r, auth) })
	mux.HandleFunc("POST /v1/apt/sign", func(w http.ResponseWriter, r *http.Request) { s.aptSign(w, r, auth) })
}

// wrap gives every request an ID and sets Cache-Control: no-store on every response
// (the UI handler relaxes it for its hashed assets), including the 404 and 405 that
// ServeMux writes itself, and audits those too: every request to an unknown route leaves
// one audit line.
func (s *Server) wrap(mux *http.ServeMux, public bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := newRequestID()
		r = r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set(RequestIDHeader, id)
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(rec, r)
		ev := audit.Event{Event: "deny", Request: id, Peer: r.RemoteAddr, Engine: "route", Target: r.Method + " " + r.URL.Path, Status: rec.status, Reason: http.StatusText(rec.status)}
		if public {
			ev.Listener = PublicListener
			ev.Target = clip(ev.Target)
			ev.ForwardedFor = clip(r.Header.Get("X-Forwarded-For"))
		}
		s.Audit.Log(ev)
	})
}

// statusRecorder keeps the status ServeMux writes for a route it answers itself.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// call is one authenticated request: the snapshot it is judged against, the caller, its
// body, whether a step-up verified, and the audit event being built for it.
type call struct {
	snap   *material.Snapshot
	client *registry.Client
	body   []byte
	stepUp bool
	event  audit.Event
	// proof is what a workload's proof established; zero on the tailnet.
	proof workload.Identity
}

// authenticate names the caller, reads the body (at most limit bytes) and checks a
// step-up if the request carries one. A step-up that does not verify is refused, never
// treated as a request without one.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, engine, target string, limit int64) (*call, bool) {
	snap := s.Store.Get()
	id := requestID(r)
	peer, err := identity.Lookup(r.Context(), s.WhoIs, r.RemoteAddr)
	if err != nil {
		s.refuse(w, audit.Event{Request: id, Peer: r.RemoteAddr, Engine: engine, Target: target}, http.StatusForbidden, "peer identity unavailable")
		return nil, false
	}
	ev := audit.Event{Request: id, Peer: peer.Addr, Node: peer.Node, NodeKey: peer.NodeKey, Tags: peer.Tags, Login: peer.Login, Engine: engine, Target: target}
	client, err := identity.Resolve(peer, r.Header.Get("Authorization"), snap)
	if err != nil {
		d := denied(err)
		s.refuse(w, ev, d.Status, d.Reason)
		return nil, false
	}
	ev.Client = client.Name
	c := &call{snap: snap, client: client, event: ev}
	if !s.readBody(w, r, c, limit) {
		return nil, false
	}
	if stepup.Present(r.Header) {
		if client.Kind != registry.KindOperator || client.BreakGlass == nil {
			s.refuse(w, c.event, http.StatusForbidden, "a step-up is for an operator with a break_glass entry")
			return nil, false
		}
		fp, err := s.StepUp.Verify(r, c.body, client.BreakGlass.StepUpKeys)
		if err != nil {
			s.refuse(w, c.event, http.StatusForbidden, err.Error())
			return nil, false
		}
		c.stepUp, c.event.StepUp = true, fp
	}
	return c, true
}

// readBody reads the call's body, at most limit bytes.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, c *call, limit int64) bool {
	var err error
	if c.body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit)); err != nil {
		s.refuse(w, c.event, http.StatusBadRequest, fmt.Sprintf("bad request: the body is unreadable or over %d bytes", limit))
		return false
	}
	return true
}

// denied returns the refusal err carries, a 403 for any other error.
func denied(err error) *identity.Denied {
	var d *identity.Denied
	if !errors.As(err, &d) {
		d = &identity.Denied{Status: http.StatusForbidden, Reason: err.Error()}
	}
	return d
}

// PublicListener is the audit listener of every public-listener event, so that alerts
// tell internet noise from the tailnet's refusals.
const PublicListener = "public"

func workloadEvent(r *http.Request, id workload.Identity) audit.Event {
	return audit.Event{Request: requestID(r), Peer: r.RemoteAddr, Listener: PublicListener, ForwardedFor: clip(r.Header.Get("X-Forwarded-For")), Auth: id.Auth, Issuer: id.Issuer, Subject: id.Subject}
}

// unauthorizedBody is the one answer to a public caller the verifier refused, whatever
// the reason: the reason would tell an internet caller which issuers, workloads and roles
// the registry holds, so it goes to the audit line only.
var unauthorizedBody = map[string]string{"error": "unauthorized"}

// clip cuts a value an internet caller chose to 256 bytes before it reaches the audit
// log: the public listener allows 64 KiB of headers.
func clip(s string) string {
	const limit = 256
	if len(s) > limit {
		return s[:limit] + "…"
	}
	return s
}

// authenticateWorkload verifies a public caller's proof. A workload has no break-glass
// entry, so a step-up header is refused rather than ignored.
func (s *Server) authenticateWorkload(w http.ResponseWriter, r *http.Request, engine, target string, limit int64) (*call, bool) {
	snap := s.Store.Get()
	client, id, err := s.Workload.Resolve(r, snap)
	ev := workloadEvent(r, id)
	ev.Engine, ev.Target = engine, clip(target)
	if err != nil {
		ev.Event, ev.Status, ev.Reason = "deny", http.StatusUnauthorized, denied(err).Reason
		s.Audit.Log(ev)
		writeJSON(w, http.StatusUnauthorized, unauthorizedBody)
		return nil, false
	}
	ev.Client = client.Name
	c := &call{snap: snap, client: client, event: ev, proof: id}
	if !s.readBody(w, r, c, limit) {
		return nil, false
	}
	if stepup.Present(r.Header) {
		s.refuse(w, c.event, http.StatusForbidden, "a step-up is for an operator with a break_glass entry")
		return nil, false
	}
	return c, true
}

// throttle refuses a credential request over the client's rate limit.
func (s *Server) throttle(w http.ResponseWriter, c *call) bool {
	if s.Limits == nil || s.Limits.Allow(c.client.Name, s.Now()) {
		return true
	}
	s.refuse(w, c.event, http.StatusTooManyRequests, fmt.Sprintf("rate limit: client %s asked for more than %d credentials at once or one every %s", c.client.Name, s.Limits.Burst, s.Limits.Every))
	return false
}

// upstreamError refuses with a generic message, naming the request so the operator finds
// the detail, which goes to the audit line only: GitHub's and STS's errors name the
// installation, the IAM user and the account (CODE-10).
func (s *Server) upstreamError(w http.ResponseWriter, c *call, upstream string, err error) {
	c.event.Event, c.event.Status, c.event.Reason = "error", http.StatusBadGateway, err.Error()
	s.Audit.Log(c.event)
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("%s refused the request: see the broker's audit log, request_id %s", upstream, c.event.Request)})
}

func (s *Server) refuse(w http.ResponseWriter, ev audit.Event, status int, reason string) {
	ev.Event = "deny"
	if status >= 500 {
		ev.Event = "error"
	}
	ev.Status, ev.Reason = status, reason
	s.Audit.Log(ev)
	writeJSON(w, status, map[string]string{"error": reason})
}

func (s *Server) grant(w http.ResponseWriter, ev audit.Event, body any) {
	ev.Event, ev.Status = "grant", http.StatusOK
	s.Audit.Log(ev)
	writeJSON(w, http.StatusOK, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decode reads the body of an authenticated call; a bad body is refused and audited
// like any other refusal.
func (s *Server) decode(w http.ResponseWriter, c *call, v any) bool {
	d := json.NewDecoder(bytes.NewReader(c.body))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		s.refuse(w, c.event, http.StatusBadRequest, "bad request: "+err.Error())
		return false
	}
	return true
}

func (s *Server) githubToken(w http.ResponseWriter, r *http.Request, auth authenticator) {
	c, ok := auth(w, r, "github", "", maxBody)
	if !ok {
		return
	}
	var in struct {
		Repo        string            `json:"repo"`
		Permissions map[string]string `json:"permissions"`
	}
	if !s.decode(w, c, &in) {
		return
	}
	c.event.Target = in.Repo
	if !registry.ValidRepo(in.Repo) {
		s.refuse(w, c.event, http.StatusBadRequest, "invalid repository name")
		return
	}
	perms, err := authz.GitHub(c.client, c.stepUp, in.Repo, in.Permissions)
	if err != nil {
		s.refuse(w, c.event, http.StatusForbidden, err.Error())
		return
	}
	c.event.Scope = perms
	if !s.throttle(w, c) {
		return
	}
	if c.snap.AppKey == nil {
		s.refuse(w, c.event, http.StatusServiceUnavailable, "the App key is not loaded")
		return
	}
	tok, err := s.GitHub.Mint(r.Context(), c.snap.AppKey, in.Repo, perms)
	if err != nil {
		s.upstreamError(w, c, "GitHub", err)
		return
	}
	sum := sha256.Sum256([]byte(tok.Token))
	c.event.ExpiresAt, c.event.TokenSHA256 = &tok.ExpiresAt, hex.EncodeToString(sum[:8])
	s.grant(w, c.event, map[string]any{
		"token": tok.Token, "expires_at": tok.ExpiresAt,
		"repo": s.Owner + "/" + in.Repo, "permissions": tok.Permissions,
	})
}

func (s *Server) awsCreds(w http.ResponseWriter, r *http.Request, auth authenticator) {
	c, ok := auth(w, r, "aws", "", maxBody)
	if !ok {
		return
	}
	var in struct {
		Role            string `json:"role"`
		DurationSeconds int32  `json:"duration_seconds"`
	}
	if !s.decode(w, c, &in) {
		return
	}
	c.event.Target = in.Role
	if err := authz.AWS(c.client, c.stepUp, in.Role); err != nil {
		s.refuse(w, c.event, http.StatusForbidden, err.Error())
		return
	}
	role, ok := c.snap.Registry.Role(in.Role)
	if !ok {
		s.refuse(w, c.event, http.StatusForbidden, fmt.Sprintf("aws role %q is not in the registry", in.Role))
		return
	}
	if !awssts.ValidDuration(*role, in.DurationSeconds) {
		s.refuse(w, c.event, http.StatusBadRequest, fmt.Sprintf("duration_seconds %d: want 0 (the maximum) or 900..%d for role %s", in.DurationSeconds, role.MaxSessionSeconds, role.Name))
		return
	}
	if !s.throttle(w, c) {
		return
	}
	if c.snap.AWSKey == nil {
		s.refuse(w, c.event, http.StatusServiceUnavailable, "the broker's AWS key is not loaded")
		return
	}
	creds, err := s.AWS.Assume(r.Context(), *c.snap.AWSKey, *role, c.client.Name, in.DurationSeconds, c.event.Request)
	if err != nil {
		s.upstreamError(w, c, "AWS STS", err)
		return
	}
	c.event.ExpiresAt, c.event.AssumedRoleID = &creds.ExpiresAt, creds.AssumedRoleID
	c.event.DurationSeconds = in.DurationSeconds
	if c.event.DurationSeconds == 0 {
		c.event.DurationSeconds = role.MaxSessionSeconds
	}
	s.grant(w, c.event, creds)
}

type secretResponse struct {
	Value     string     `json:"value"`
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	RotateBy  string     `json:"rotate_by"`
}

func (s *Server) secret(w http.ResponseWriter, r *http.Request, auth authenticator) {
	name := r.PathValue("name")
	c, ok := auth(w, r, "static", name, maxBody)
	if !ok {
		return
	}
	// Authorization comes first, so a refused caller learns nothing about which secrets exist.
	st, known := c.snap.Registry.Static(name)
	if !known {
		st = &registry.StaticSecret{Name: name}
	}
	if err := authz.Static(c.client, c.stepUp, st); err != nil {
		s.refuse(w, c.event, http.StatusForbidden, err.Error())
		return
	}
	if !s.throttle(w, c) {
		return
	}
	if !known {
		s.refuse(w, c.event, http.StatusForbidden, fmt.Sprintf("static secret %q is not in the registry", name))
		return
	}
	value, ok := c.snap.Static[name]
	if !ok {
		s.refuse(w, c.event, http.StatusServiceUnavailable, fmt.Sprintf("static secret %q has no value loaded", name))
		return
	}
	out := secretResponse{Value: value, RotateBy: st.RotateBy}
	if t, ok := c.snap.RotatedAt[name]; ok {
		out.RotatedAt = &t
	}
	s.grant(w, c.event, out)
}

type whoamiResponse struct {
	identity.Peer
	Client string `json:"client,omitempty"`
	Denied string `json:"denied,omitempty"`
}

// whoami tells a caller how the broker sees it, including why it would be refused:
// `sesame whoami` prints the login an operator must register.
func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	snap := s.Store.Get()
	peer, err := identity.Lookup(r.Context(), s.WhoIs, r.RemoteAddr)
	if err != nil {
		s.refuse(w, audit.Event{Request: requestID(r), Peer: r.RemoteAddr, Engine: "whoami"}, http.StatusForbidden, "peer identity unavailable")
		return
	}
	out := whoamiResponse{Peer: peer}
	ev := audit.Event{Event: "whoami", Request: requestID(r), Peer: peer.Addr, Node: peer.Node, NodeKey: peer.NodeKey, Tags: peer.Tags, Login: peer.Login, Engine: "whoami", Status: http.StatusOK}
	if c, err := identity.Resolve(peer, r.Header.Get("Authorization"), snap); err != nil {
		out.Denied, ev.Reason = err.Error(), err.Error()
	} else {
		out.Client, ev.Client = c.Name, c.Name
	}
	s.Audit.Log(ev)
	writeJSON(w, http.StatusOK, out)
}

type workloadWhoamiResponse struct {
	workload.Identity
	Client string `json:"client"`
}

// workloadWhoami tells a public caller which client its proof names. A refused proof
// gets the generic 401 of every other route; its reason is in the audit line, under the
// request ID the response carries.
func (s *Server) workloadWhoami(w http.ResponseWriter, r *http.Request) {
	client, id, err := s.Workload.Resolve(r, s.Store.Get())
	ev := workloadEvent(r, id)
	ev.Event, ev.Engine = "whoami", "whoami"
	if err != nil {
		ev.Status, ev.Reason = http.StatusUnauthorized, denied(err).Reason
		s.Audit.Log(ev)
		writeJSON(w, http.StatusUnauthorized, unauthorizedBody)
		return
	}
	ev.Status, ev.Client = http.StatusOK, client.Name
	s.Audit.Log(ev)
	writeJSON(w, http.StatusOK, workloadWhoamiResponse{Identity: id, Client: client.Name})
}

// CheckRotation logs one rotate_by_breach event per registry entry past its rotate_by.
// The broker calls it hourly; Grafana alerts on the events (Task 19).
func (s *Server) CheckRotation(now time.Time) {
	for _, name := range s.Store.Get().Registry.Breaches(now) {
		s.Audit.Log(audit.Event{Event: "rotate_by_breach", Target: name, Reason: "rotate_by has passed"})
	}
}

// Heartbeat logs one heartbeat event at once and then every interval until ctx ends,
// carrying the node's tailnet name and backend state as status reports them; a failed
// status is an error event. Grafana alerts when no heartbeat from sesame.* arrives for
// 15 minutes (Task 19): a hung, partitioned or renamed node logs none.
func (s *Server) Heartbeat(ctx context.Context, every time.Duration, status func(context.Context) (node, state string, err error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for ctx.Err() == nil {
		node, state, err := status(ctx)
		if err != nil {
			s.Audit.Log(audit.Event{Event: "error", Engine: "tailnet", Reason: "heartbeat: " + err.Error()})
		} else {
			s.Audit.Log(audit.Event{Event: "heartbeat", Node: node, Reason: state})
		}
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}
