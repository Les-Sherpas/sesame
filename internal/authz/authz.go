// Package authz decides whether a registry client may get what it asks for.
// It refuses rather than narrows: a request is granted whole or not at all (D11).
// A request with a verified step-up (internal/stepup) is judged against the operator's
// break_glass grants too.
package authz

import (
	"fmt"
	"slices"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

type Denied struct{ Reason string }

func (d *Denied) Error() string { return d.Reason }

// GitHub returns the permissions to request from GitHub for repo, which are exactly
// the requested ones when every one of them is granted to the client and held by the App.
func GitHub(c *registry.Client, stepUp bool, repo string, requested map[string]string) (map[string]string, error) {
	if len(requested) == 0 {
		return nil, &Denied{"no permissions requested"}
	}
	grants := c.Grants(stepUp)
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
		for _, g := range grants {
			if g.GitHub == nil || (g.GitHub.Repo != repo && g.GitHub.Repo != registry.Wildcard) {
				continue
			}
			allowed = max(allowed, registry.Level(g.GitHub.Permissions[perm]))
		}
		if want > allowed {
			return nil, &Denied{fmt.Sprintf("client %s may not get %s=%s on %s%s", c.Name, perm, lvl, repo, breakGlassHint(c, stepUp))}
		}
		out[perm] = lvl
	}
	return out, nil
}

func AWS(c *registry.Client, stepUp bool, role string) error {
	for _, g := range c.Grants(stepUp) {
		if g.AWS != nil && (g.AWS.Role == role || g.AWS.Role == registry.Wildcard) {
			return nil
		}
	}
	return &Denied{fmt.Sprintf("client %s may not assume role %s%s", c.Name, role, breakGlassHint(c, stepUp))}
}

// Static allows reading the static secret st. A wildcard never covers a gpg-key: the
// apt signing oracle signs with it, and only a grant naming it (kept until its consumer
// signs through apt_sign) still vends it.
func Static(c *registry.Client, stepUp bool, st *registry.StaticSecret) error {
	name := st.Name
	for _, g := range c.Grants(stepUp) {
		if g.Static == nil {
			continue
		}
		if g.Static.Name == name || (g.Static.Name == registry.Wildcard && st.Kind != registry.KindGPGKey) {
			return nil
		}
	}
	return &Denied{fmt.Sprintf("client %s may not get static secret %s%s", c.Name, name, breakGlassHint(c, stepUp))}
}

// AptSign allows signing a Release of every one of suites with key when a single
// apt_sign grant covers them all.
func AptSign(c *registry.Client, stepUp bool, key string, suites []string) error {
	if len(suites) == 0 {
		return &Denied{"no suite to sign"}
	}
	for _, g := range c.Grants(stepUp) {
		a := g.AptSign
		if a == nil || (a.Key != key && a.Key != registry.Wildcard) {
			continue
		}
		if slices.Contains(a.Suites, registry.Wildcard) {
			return nil
		}
		covered := true
		for _, s := range suites {
			covered = covered && slices.Contains(a.Suites, s)
		}
		if covered {
			return nil
		}
	}
	return &Denied{fmt.Sprintf("client %s may not sign suite %v with %s%s", c.Name, suites, key, breakGlassHint(c, stepUp))}
}

// breakGlassHint tells an operator that a step-up may grant what its daily scope does not.
func breakGlassHint(c *registry.Client, stepUp bool) string {
	if stepUp || c.BreakGlass == nil {
		return ""
	}
	return " without a step-up (--break-glass)"
}
