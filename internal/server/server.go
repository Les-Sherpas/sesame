// Package server is the broker's HTTP API: Handler on its tailnet listener,
// PublicHandler on its public listener.
package server

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/authz"
	"github.com/Les-Sherpas/sesame/internal/awssts"
	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/identity"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/workload"
)

type GitHubMinter interface {
	Mint(ctx context.Context, key *rsa.PrivateKey, repo string, perms map[string]string) (*github.Token, error)
}

type AWSVendor interface {
	Assume(ctx context.Context, key material.AWSKey, role registry.AWSRole, client string, seconds int32) (*awssts.Creds, error)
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
	// Workload authenticates the public listener's callers.
	Workload *workload.Verifier
}

// authenticator turns a request into an authenticated call, or writes and audits its
// refusal. The tailnet and the public listener differ only in theirs.
type authenticator func(w http.ResponseWriter, r *http.Request, engine, target string) (*call, bool)

// Handler serves the tailnet listener: the vending routes, whoami, the registry and the
// web UI, for CI handles and operators.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.vend(mux, s.authenticate)
	mux.HandleFunc("GET /v1/whoami", s.whoami)
	mux.HandleFunc("GET /v1/registry", s.registryView)
	mux.Handle("GET /ui/", s.UI)
	mux.Handle("GET /{$}", http.RedirectHandler("/ui/", http.StatusFound))
	return s.wrap(mux, false)
}

// PublicHandler serves the public listener: the vending routes and whoami, for workloads
// only. Nothing an operator reads is routed here.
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
}

// wrap sets Cache-Control: no-store on every response (the UI handler relaxes it for its
// hashed assets), including the 404 and 405 that ServeMux writes itself, and audits
// those too: every request to an unknown route leaves one audit line.
func (s *Server) wrap(mux *http.ServeMux, public bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(rec, r)
		ev := audit.Event{Event: "deny", Peer: r.RemoteAddr, Engine: "route", Target: r.Method + " " + r.URL.Path, Status: rec.status, Reason: http.StatusText(rec.status)}
		if public {
			ev.ForwardedFor = r.Header.Get("X-Forwarded-For")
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

// call is one authenticated request: the snapshot it is judged against, the caller and
// the audit event being built for it.
type call struct {
	snap   *material.Snapshot
	client *registry.Client
	event  audit.Event
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, engine, target string) (*call, bool) {
	snap := s.Store.Get()
	peer, err := identity.Lookup(r.Context(), s.WhoIs, r.RemoteAddr)
	if err != nil {
		s.refuse(w, audit.Event{Peer: r.RemoteAddr, Engine: engine, Target: target}, http.StatusForbidden, "peer identity unavailable")
		return nil, false
	}
	ev := audit.Event{Peer: peer.Addr, Node: peer.Node, NodeKey: peer.NodeKey, Tags: peer.Tags, Login: peer.Login, Engine: engine, Target: target}
	client, err := identity.Resolve(peer, r.Header.Get("Authorization"), snap)
	if err != nil {
		d := denied(err)
		s.refuse(w, ev, d.Status, d.Reason)
		return nil, false
	}
	ev.Client = client.Name
	return &call{snap: snap, client: client, event: ev}, true
}

// denied returns the refusal err carries, a 403 for any other error.
func denied(err error) *identity.Denied {
	var d *identity.Denied
	if !errors.As(err, &d) {
		d = &identity.Denied{Status: http.StatusForbidden, Reason: err.Error()}
	}
	return d
}

func workloadEvent(r *http.Request, id workload.Identity) audit.Event {
	return audit.Event{Peer: r.RemoteAddr, ForwardedFor: r.Header.Get("X-Forwarded-For"), Auth: id.Auth, Issuer: id.Issuer, Subject: id.Subject}
}

func (s *Server) authenticateWorkload(w http.ResponseWriter, r *http.Request, engine, target string) (*call, bool) {
	snap := s.Store.Get()
	client, id, err := s.Workload.Resolve(r, snap)
	ev := workloadEvent(r, id)
	ev.Engine, ev.Target = engine, target
	if err != nil {
		d := denied(err)
		s.refuse(w, ev, d.Status, d.Reason)
		return nil, false
	}
	ev.Client = client.Name
	return &call{snap: snap, client: client, event: ev}, true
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
func (s *Server) decode(w http.ResponseWriter, r *http.Request, c *call, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		s.refuse(w, c.event, http.StatusBadRequest, "bad request: "+err.Error())
		return false
	}
	return true
}

func (s *Server) githubToken(w http.ResponseWriter, r *http.Request, auth authenticator) {
	c, ok := auth(w, r, "github", "")
	if !ok {
		return
	}
	var in struct {
		Repo        string            `json:"repo"`
		Permissions map[string]string `json:"permissions"`
	}
	if !s.decode(w, r, c, &in) {
		return
	}
	c.event.Target = in.Repo
	if !registry.ValidRepo(in.Repo) {
		s.refuse(w, c.event, http.StatusBadRequest, "invalid repository name")
		return
	}
	perms, err := authz.GitHub(c.client, in.Repo, in.Permissions)
	if err != nil {
		s.refuse(w, c.event, http.StatusForbidden, err.Error())
		return
	}
	c.event.Scope = perms
	if c.snap.AppKey == nil {
		s.refuse(w, c.event, http.StatusServiceUnavailable, "the App key is not loaded")
		return
	}
	tok, err := s.GitHub.Mint(r.Context(), c.snap.AppKey, in.Repo, perms)
	if err != nil {
		s.refuse(w, c.event, http.StatusBadGateway, err.Error())
		return
	}
	s.grant(w, c.event, map[string]any{
		"token": tok.Token, "expires_at": tok.ExpiresAt,
		"repo": s.Owner + "/" + in.Repo, "permissions": tok.Permissions,
	})
}

func (s *Server) awsCreds(w http.ResponseWriter, r *http.Request, auth authenticator) {
	c, ok := auth(w, r, "aws", "")
	if !ok {
		return
	}
	var in struct {
		Role            string `json:"role"`
		DurationSeconds int32  `json:"duration_seconds"`
	}
	if !s.decode(w, r, c, &in) {
		return
	}
	c.event.Target = in.Role
	if err := authz.AWS(c.client, in.Role); err != nil {
		s.refuse(w, c.event, http.StatusForbidden, err.Error())
		return
	}
	role, ok := c.snap.Registry.Role(in.Role)
	if !ok {
		s.refuse(w, c.event, http.StatusForbidden, fmt.Sprintf("aws role %q is not in the registry", in.Role))
		return
	}
	if c.snap.AWSKey == nil {
		s.refuse(w, c.event, http.StatusServiceUnavailable, "the broker's AWS key is not loaded")
		return
	}
	creds, err := s.AWS.Assume(r.Context(), *c.snap.AWSKey, *role, c.client.Name, in.DurationSeconds)
	if err != nil {
		s.refuse(w, c.event, http.StatusBadGateway, err.Error())
		return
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
	c, ok := auth(w, r, "static", name)
	if !ok {
		return
	}
	if err := authz.Static(c.client, name); err != nil {
		s.refuse(w, c.event, http.StatusForbidden, err.Error())
		return
	}
	st, ok := c.snap.Registry.Static(name)
	if !ok {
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
		s.refuse(w, audit.Event{Peer: r.RemoteAddr, Engine: "whoami"}, http.StatusForbidden, "peer identity unavailable")
		return
	}
	out := whoamiResponse{Peer: peer}
	ev := audit.Event{Event: "whoami", Peer: peer.Addr, Node: peer.Node, NodeKey: peer.NodeKey, Tags: peer.Tags, Login: peer.Login, Engine: "whoami", Status: http.StatusOK}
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
	Client string `json:"client,omitempty"`
	Denied string `json:"denied,omitempty"`
}

// workloadWhoami tells a public caller how its proof verifies, including why it would be
// refused.
func (s *Server) workloadWhoami(w http.ResponseWriter, r *http.Request) {
	client, id, err := s.Workload.Resolve(r, s.Store.Get())
	ev := workloadEvent(r, id)
	ev.Event, ev.Engine, ev.Status = "whoami", "whoami", http.StatusOK
	out := workloadWhoamiResponse{Identity: id}
	if err != nil {
		out.Denied, ev.Reason = err.Error(), err.Error()
	} else {
		out.Client, ev.Client = client.Name, client.Name
	}
	s.Audit.Log(ev)
	writeJSON(w, http.StatusOK, out)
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
