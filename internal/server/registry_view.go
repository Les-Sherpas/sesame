package server

import (
	"maps"
	"net/http"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/stepup"
)

// The read-only registry view the web UI renders. It carries names, grants, rotation
// dates and whether each piece of material is loaded, never a credential or a handle.
// Its JSON shape is mirrored by the Zod schemas of web/src/api/schemas.ts; the golden
// files under web/src/api/fixtures pin it on both sides.

type registryResponse struct {
	GeneratedAt    time.Time          `json:"generated_at"`
	Snapshot       string             `json:"snapshot"`
	AppKeyLoaded   bool               `json:"app_key_loaded"`
	AWSKeyLoaded   bool               `json:"aws_key_loaded"`
	AppPermissions map[string]string  `json:"app_permissions"`
	Clients        []clientView       `json:"clients"`
	StaticSecrets  []staticSecretView `json:"static_secrets"`
	AWSRoles       []awsRoleView      `json:"aws_roles"`
	Registered     []registeredView   `json:"registered"`
}

// clientView holds headscale_login, node_keys (public WireGuard keys) and the fingerprints of
// the step-up keys for an operator only, handle_events and handle_loaded for a CI client
// only, and federation for a workload only.
type clientView struct {
	Name           string           `json:"name"`
	Kind           string           `json:"kind"`
	Owner          string           `json:"owner,omitempty"`
	HeadscaleLogin string           `json:"headscale_login,omitempty"`
	Role           string           `json:"role,omitempty"`
	NodeKeys       []string         `json:"node_keys,omitempty"`
	StepUpKeys     []string         `json:"step_up_keys,omitempty"`
	HandleEvents   []string         `json:"handle_events,omitempty"`
	HandleLoaded   *bool            `json:"handle_loaded,omitempty"`
	Federation     []federationView `json:"federation,omitempty"`
	Allow          []grantView      `json:"allow"`
}

// federationView is one identity of a workload, tagged by type: oidc carries issuer
// (the issuer's name), subject, claims and workflow, aws carries role_arn, key carries
// public_key.
type federationView struct {
	Type      string            `json:"type"`
	Issuer    string            `json:"issuer,omitempty"`
	Subject   string            `json:"subject,omitempty"`
	Claims    map[string]string `json:"claims,omitempty"`
	Workflow  string            `json:"workflow,omitempty"`
	RoleARN   string            `json:"role_arn,omitempty"`
	PublicKey string            `json:"public_key,omitempty"`
}

func federationViews(fs []registry.Federation) []federationView {
	out := make([]federationView, 0, len(fs))
	for _, f := range fs {
		switch {
		case f.OIDC != nil:
			out = append(out, federationView{Type: "oidc", Issuer: f.OIDC.Issuer, Subject: f.OIDC.Subject, Claims: maps.Clone(f.OIDC.Claims), Workflow: f.OIDC.Workflow})
		case f.AWS != nil:
			out = append(out, federationView{Type: "aws", RoleARN: f.AWS.RoleARN})
		case f.Key != nil:
			out = append(out, federationView{Type: "key", PublicKey: f.Key.PublicKey})
		}
	}
	return out
}

// grantView is one allow entry, tagged by type: github carries repo and permissions,
// aws carries role, static carries name, apt_sign carries name (the key) and suites.
// break_glass marks an entry of break_glass.allow, granted only with a step-up.
// from_role marks an entry the operator's role gives rather than its own entry.
type grantView struct {
	Type        string            `json:"type"`
	Repo        string            `json:"repo,omitempty"`
	Permissions map[string]string `json:"permissions,omitempty"`
	Role        string            `json:"role,omitempty"`
	Name        string            `json:"name,omitempty"`
	Suites      []string          `json:"suites,omitempty"`
	BreakGlass  bool              `json:"break_glass,omitempty"`
	FromRole    bool              `json:"from_role,omitempty"`
}

func viewGrant(g registry.Grant, breakGlass bool) grantView {
	var v grantView
	switch {
	case g.GitHub != nil:
		v = grantView{Type: "github", Repo: g.GitHub.Repo, Permissions: g.GitHub.Permissions}
	case g.AWS != nil:
		v = grantView{Type: "aws", Role: g.AWS.Role}
	case g.Static != nil:
		v = grantView{Type: "static", Name: g.Static.Name}
	case g.AptSign != nil:
		v = grantView{Type: "apt_sign", Name: g.AptSign.Key, Suites: slices.Clone(g.AptSign.Suites)}
	}
	v.BreakGlass = breakGlass
	return v
}

type staticSecretView struct {
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Scopes    []string   `json:"scopes"`
	Owner     string     `json:"owner"`
	RotateBy  string     `json:"rotate_by"`
	Breached  bool       `json:"breached"`
	Loaded    bool       `json:"loaded"`
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
}

type awsRoleView struct {
	Name              string `json:"name"`
	MaxSessionSeconds int32  `json:"max_session_seconds"`
}

type registeredView struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Material string `json:"material"`
	RotateBy string `json:"rotate_by"`
	Breached bool   `json:"breached"`
}

// registryView serves the registry to an operator. A CI handle has no use for it.
func (s *Server) registryView(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authenticate(w, r, "registry", "", maxBody)
	if !ok {
		return
	}
	if c.client.Kind != registry.KindOperator {
		s.refuse(w, c.event, http.StatusForbidden, "only an operator may read the registry")
		return
	}
	c.event.Event, c.event.Status = "read", http.StatusOK
	s.Audit.Log(c.event)
	writeJSON(w, http.StatusOK, buildRegistryView(c.snap, s.Now()))
}

func buildRegistryView(snap *material.Snapshot, now time.Time) registryResponse {
	reg := snap.Registry
	breached := map[string]bool{}
	for _, b := range reg.Breaches(now) {
		breached[b] = true
	}
	handled := map[string]bool{}
	for _, name := range snap.Handles {
		handled[name] = true
	}

	out := registryResponse{
		GeneratedAt:    now.UTC(),
		Snapshot:       snap.Digest[:min(12, len(snap.Digest))],
		AppKeyLoaded:   snap.AppKey != nil,
		AWSKeyLoaded:   snap.AWSKey != nil,
		AppPermissions: registry.AppPermissions,
		Clients:        make([]clientView, 0, len(reg.Clients)),
		StaticSecrets:  make([]staticSecretView, 0, len(reg.StaticSecrets)),
		AWSRoles:       make([]awsRoleView, 0, len(reg.AWSRoles)),
		Registered:     make([]registeredView, 0, len(reg.Registered)),
	}
	for _, c := range reg.Clients {
		v := clientView{Name: c.Name, Kind: c.Kind, Owner: c.Owner, Allow: make([]grantView, 0, len(c.Allow))}
		switch c.Kind {
		case registry.KindOperator:
			v.HeadscaleLogin, v.Role, v.NodeKeys = c.HeadscaleLogin, c.Role, slices.Clone(c.NodeKeys)
			if c.BreakGlass != nil {
				for _, line := range c.BreakGlass.StepUpKeys {
					if k, err := stepup.ParseKey(line); err == nil {
						v.StepUpKeys = append(v.StepUpKeys, ssh.FingerprintSHA256(k))
					}
				}
			}
		case registry.KindWorkload:
			v.Federation = federationViews(c.Federation)
		default:
			loaded := handled[c.Name]
			v.HandleEvents, v.HandleLoaded = slices.Clone(c.HandleEvents), &loaded
		}
		for i, g := range c.Allow {
			gv := viewGrant(g, false)
			gv.FromRole = c.FromRole(false, i)
			v.Allow = append(v.Allow, gv)
		}
		if c.BreakGlass != nil {
			for i, g := range c.BreakGlass.Allow {
				gv := viewGrant(g, true)
				gv.FromRole = c.FromRole(true, i)
				v.Allow = append(v.Allow, gv)
			}
		}
		out.Clients = append(out.Clients, v)
	}
	for _, st := range reg.StaticSecrets {
		_, loaded := snap.Static[st.Name]
		v := staticSecretView{
			Name: st.Name, Kind: st.Kind, Scopes: append([]string{}, st.Scopes...), Owner: st.Owner,
			RotateBy: st.RotateBy, Breached: breached["static/"+st.Name], Loaded: loaded,
		}
		if t, ok := snap.RotatedAt[st.Name]; ok {
			t = t.UTC()
			v.RotatedAt = &t
		}
		out.StaticSecrets = append(out.StaticSecrets, v)
	}
	for _, role := range reg.AWSRoles {
		out.AWSRoles = append(out.AWSRoles, awsRoleView{Name: role.Name, MaxSessionSeconds: role.MaxSessionSeconds})
	}
	for _, g := range reg.Registered {
		out.Registered = append(out.Registered, registeredView{
			Name: g.Name, Kind: g.Kind, Material: g.Material, RotateBy: g.RotateBy, Breached: breached["registered/"+g.Name],
		})
	}
	return out
}
