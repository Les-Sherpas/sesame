package registry

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// Operator roles. A role is a named preset that expandRole writes into the operator's
// allow and break_glass.allow before validation, so every grant a role gives passes the
// same checks as one written by hand. Grants listed explicitly add to the role's.
//
//   - reader: read every repository; whoami and the registry view come with being an
//     operator. Its explicit grants may only read GitHub.
//   - user: the daily scope, which is read access to every repository plus the named
//     grants listed under it. No wildcard beyond that, and no break_glass.
//   - admin: user plus the break-glass wildcards (write on every repository, every AWS
//     role, every static, apt signing with every key). They are granted only with a
//     Touch ID step-up, so an admin lists its step_up_keys under break_glass.
const (
	RoleReader = "reader"
	RoleUser   = "user"
	RoleAdmin  = "admin"
)

// Roles lists the roles an operator may hold, narrowest first.
var Roles = []string{RoleReader, RoleUser, RoleAdmin}

func readEveryRepo() Grant {
	return Grant{GitHub: &GitHubGrant{Repo: Wildcard, Permissions: map[string]string{"contents": "read", "metadata": "read"}}}
}

// rolePreset returns new copies of a role's daily and break-glass grants.
func rolePreset(role string) (daily, breakGlass []Grant) {
	daily = []Grant{readEveryRepo()}
	if role != RoleAdmin {
		return daily, nil
	}
	return daily, []Grant{
		{GitHub: &GitHubGrant{Repo: Wildcard, Permissions: map[string]string{"contents": "write"}}},
		{AWS: &AWSGrant{Role: Wildcard}},
		{Static: &StaticGrant{Name: Wildcard}},
		{AptSign: &AptSignGrant{Key: Wildcard, Suites: []string{Wildcard}}},
	}
}

// expandRole puts the role's preset grants in front of the explicit ones. It refuses
// what contradicts the role. Grant validation runs afterwards, on the expanded lists.
func (c *Client) expandRole() error {
	if c.Role == "" {
		return nil
	}
	if c.Kind != KindOperator {
		return errors.New("only an operator has a role")
	}
	if !slices.Contains(Roles, c.Role) {
		return fmt.Errorf("role %q is not one of %v", c.Role, Roles)
	}
	switch c.Role {
	case RoleReader:
		for i, g := range c.Allow {
			if !readsGitHubOnly(g) {
				return fmt.Errorf("allow[%d]: role reader adds GitHub read grants only; use role user", i)
			}
		}
		fallthrough
	case RoleUser:
		if c.BreakGlass != nil {
			return fmt.Errorf("role %s has no break_glass; use role admin", c.Role)
		}
	case RoleAdmin:
		if c.BreakGlass == nil {
			return errors.New("role admin needs break_glass with its step_up_keys: its wildcards are granted only with a step-up")
		}
	}
	daily, breakGlass := rolePreset(c.Role)
	c.presetAllow = len(daily)
	c.Allow = append(daily, c.Allow...)
	if breakGlass != nil {
		c.presetBreakGlass = len(breakGlass)
		c.BreakGlass.Allow = append(breakGlass, c.BreakGlass.Allow...)
	}
	return nil
}

// readsGitHubOnly holds for a GitHub grant whose every permission is read.
func readsGitHubOnly(g Grant) bool {
	if g.GitHub == nil || g.AWS != nil || g.Static != nil || g.AptSign != nil {
		return false
	}
	for _, lvl := range g.GitHub.Permissions {
		if lvl != "read" {
			return false
		}
	}
	return true
}

// FromRole says whether grant i of the operator's allow (or of its break_glass.allow)
// comes from its role rather than from the registry entry itself.
func (c *Client) FromRole(breakGlass bool, i int) bool {
	if breakGlass {
		return i < c.presetBreakGlass
	}
	return i < c.presetAllow
}

// roleDuplicates lists the explicit grants that repeat one of the role's own.
func (c *Client) roleDuplicates() []string {
	var out []string
	scan := func(field string, list []Grant, preset int) {
		for i := preset; i < len(list); i++ {
			if slices.ContainsFunc(list[:preset], func(p Grant) bool { return reflect.DeepEqual(p, list[i]) }) {
				out = append(out, fmt.Sprintf("client %q: %s[%d] repeats a grant of role %s; drop it", c.Name, field, i-preset, c.Role))
			}
		}
	}
	scan("allow", c.Allow, c.presetAllow)
	if c.BreakGlass != nil {
		scan("break_glass.allow", c.BreakGlass.Allow, c.presetBreakGlass)
	}
	return out
}
