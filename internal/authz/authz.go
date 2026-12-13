// Package authz decides whether a registry client may get what it asks for.
// It refuses rather than narrows: a request is granted whole or not at all (D11).
package authz

import (
	"fmt"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

type Denied struct{ Reason string }

func (d *Denied) Error() string { return d.Reason }

// GitHub returns the permissions to request from GitHub for repo, which are exactly
// the requested ones when every one of them is granted to the client and held by the App.
func GitHub(c *registry.Client, repo string, requested map[string]string) (map[string]string, error) {
	if len(requested) == 0 {
		return nil, &Denied{"no permissions requested"}
	}
	out := make(map[string]string, len(requested))
	for perm, lvl := range requested {
		want := registry.Level(lvl)
		if want == 0 {
			return nil, &Denied{fmt.Sprintf("permission %s=%q: level must be read or write", perm, lvl)}
		}
		if want > registry.Level(registry.AppPermissions[perm]) {
			return nil, &Denied{fmt.Sprintf("permission %s=%s exceeds what the App holds", perm, lvl)}
		}
		allowed := 0
		for _, g := range c.Allow {
			if g.GitHub == nil || (g.GitHub.Repo != repo && g.GitHub.Repo != registry.Wildcard) {
				continue
			}
			allowed = max(allowed, registry.Level(g.GitHub.Permissions[perm]))
		}
		if want > allowed {
			return nil, &Denied{fmt.Sprintf("client %s may not get %s=%s on %s", c.Name, perm, lvl, repo)}
		}
		out[perm] = lvl
	}
	return out, nil
}

func AWS(c *registry.Client, role string) error {
	for _, g := range c.Allow {
		if g.AWS != nil && (g.AWS.Role == role || g.AWS.Role == registry.Wildcard) {
			return nil
		}
	}
	return &Denied{fmt.Sprintf("client %s may not assume role %s", c.Name, role)}
}

func Static(c *registry.Client, name string) error {
	for _, g := range c.Allow {
		if g.Static != nil && (g.Static.Name == name || g.Static.Name == registry.Wildcard) {
			return nil
		}
	}
	return &Denied{fmt.Sprintf("client %s may not get static secret %s", c.Name, name)}
}
