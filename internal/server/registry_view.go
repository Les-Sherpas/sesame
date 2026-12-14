package server

import (
	"net/http"
	"slices"
	"time"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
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

// clientView holds headscale_login and node_keys (public WireGuard keys) for an operator
// only, handle_events and handle_loaded for a CI client only, federation for a workload only.
type clientView struct {
	Name           string           `json:"name"`
	Kind           string           `json:"kind"`
	Owner          string           `json:"owner,omitempty"`
	HeadscaleLogin string           `json:"headscale_login,omitempty"`
	NodeKeys       []string         `json:"node_keys,omitempty"`
	HandleEvents   []string         `json:"handle_events,omitempty"`
	HandleLoaded   *bool            `json:"handle_loaded,omitempty"`
	Federation     []federationView `json:"federation,omitempty"`
	Allow          []grantView      `json:"allow"`
}

// federationView is one identity of a workload, tagged by type: oidc carries issuer
// (the issuer's name), subject and claims, aws carries role_arn, key carries public_key.
type federationView struct {
	Type      string            `json:"type"`
	Issuer    string            `json:"issuer,omitempty"`
	Subject   string            `json:"subject,omitempty"`
	Claims    map[string]string `json:"claims,omitempty"`
	RoleARN   string            `json:"role_arn,omitempty"`
	PublicKey string            `json:"public_key,omitempty"`
}

func federationViews(fs []registry.Federation) []federationView {
	out := make([]federationView, 0, len(fs))
	for _, f := range fs {
		switch {
		case f.OIDC != nil:
			out = append(out, federationView{Type: "oidc", Issuer: f.OIDC.Issuer, Subject: f.OIDC.Subject, Claims: f.OIDC.Claims})
		case f.AWS != nil:
			out = append(out, federationView{Type: "aws", RoleARN: f.AWS.RoleARN})
		case f.Key != nil:
			out = append(out, federationView{Type: "key", PublicKey: f.Key.PublicKey})
		}
	}
	return out
}

// grantView is one allow entry, tagged by type: github carries repo and permissions,
// aws carries role, static carries name.
type grantView struct {
	Type        string            `json:"type"`
	Repo        string            `json:"repo,omitempty"`
	Permissions map[string]string `json:"permissions,omitempty"`
	Role        string            `json:"role,omitempty"`
	Name        string            `json:"name,omitempty"`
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
	c, ok := s.authenticate(w, r, "registry", "")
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
			v.HeadscaleLogin, v.NodeKeys = c.HeadscaleLogin, slices.Clone(c.NodeKeys)
		case registry.KindWorkload:
			v.Federation = federationViews(c.Federation)
		default:
			loaded := handled[c.Name]
			v.HandleEvents, v.HandleLoaded = slices.Clone(c.HandleEvents), &loaded
		}
		for _, g := range c.Allow {
			switch {
			case g.GitHub != nil:
				v.Allow = append(v.Allow, grantView{Type: "github", Repo: g.GitHub.Repo, Permissions: g.GitHub.Permissions})
			case g.AWS != nil:
				v.Allow = append(v.Allow, grantView{Type: "aws", Role: g.AWS.Role})
			case g.Static != nil:
				v.Allow = append(v.Allow, grantView{Type: "static", Name: g.Static.Name})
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
