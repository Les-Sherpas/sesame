// Package registry parses and validates machine-credentials.yaml, the list of every
// machine credential the organisation holds (spec Decision 10). A credential absent
// from it cannot be vended.
package registry

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	KindCIRepo   = "ci-repo"
	KindCIRepoPR = "ci-repo-pr"
	KindOperator = "operator"
	Wildcard     = "*"
)

// AppPermissions is what the GitHub App les-sherpas-woodpecker-ci (App ID 6134022)
// holds. Nothing the broker vends can exceed it.
var AppPermissions = map[string]string{
	"actions": "read", "checks": "read", "contents": "write", "issues": "write",
	"metadata": "read", "pull_requests": "write", "statuses": "write",
}

// ProtectedRepos hold the deploy state, the infrastructure and the broker itself: a
// write there from CI is a write to production or to the broker's own policy. No CI
// client gets a write-level permission on them, except the repository's own release
// client (unsuffixed, handle_events exactly [tag]) on that repository.
var ProtectedRepos = []string{"sesame", "sherpas-eks-gitops", "sherpas-gitops", "sherpas-infrastructure"}

var (
	// A CI client is its repository's name, or <repo>:<role> for a second handle on the
	// same repository (":pr" is the pull-request handle, kind ci-repo-pr).
	clientName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(:[a-z0-9][a-z0-9-]*)?$`)
	plainName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	repoName   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	// A WireGuard node public key as tailscale's key.NodePublic.String() prints it.
	nodeKey = regexp.MustCompile(`^nodekey:[0-9a-f]{64}$`)
	// Events a CI handle may carry. pull_request belongs to the :pr handle alone.
	ciEvents = []string{"push", "manual", "tag", "cron", "deployment", "release"}
)

type Registry struct {
	Issuers       []Issuer       `yaml:"issuers"`
	Clients       []Client       `yaml:"clients"`
	StaticSecrets []StaticSecret `yaml:"static_secrets"`
	AWSRoles      []AWSRole      `yaml:"aws_roles"`
	Registered    []Registered   `yaml:"registered"`
}

type Client struct {
	Name           string `yaml:"name"`
	Kind           string `yaml:"kind"`
	Owner          string `yaml:"owner"`
	HeadscaleLogin string `yaml:"headscale_login"`
	// NodeKeys pins an operator to its devices: the broker admits the operator only
	// from a node whose key is listed. An operator with none is refused.
	NodeKeys     []string `yaml:"node_keys"`
	HandleEvents []string `yaml:"handle_events"`
	// Federation lists the identities a workload proves on the public listener.
	Federation []Federation `yaml:"federation"`
	Allow      []Grant      `yaml:"allow"`
}

type Grant struct {
	GitHub *GitHubGrant `yaml:"github"`
	AWS    *AWSGrant    `yaml:"aws"`
	Static *StaticGrant `yaml:"static"`
}

type GitHubGrant struct {
	Repo        string            `yaml:"repo"`
	Permissions map[string]string `yaml:"permissions"`
}

type AWSGrant struct {
	Role string `yaml:"role"`
}

type StaticGrant struct {
	Name string `yaml:"name"`
}

type StaticSecret struct {
	Name     string   `yaml:"name"`
	Kind     string   `yaml:"kind"`
	Scopes   []string `yaml:"scopes"`
	Owner    string   `yaml:"owner"`
	RotateBy string   `yaml:"rotate_by"`
}

type AWSRole struct {
	Name              string `yaml:"name"`
	MaxSessionSeconds int32  `yaml:"max_session_seconds"`
}

type Registered struct {
	Name     string `yaml:"name"`
	Kind     string `yaml:"kind"`
	Material string `yaml:"material"`
	RotateBy string `yaml:"rotate_by"`
}

func Load(path string) (*Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Registry, error) {
	var r Registry
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	for i := range r.AWSRoles {
		if r.AWSRoles[i].MaxSessionSeconds == 0 {
			r.AWSRoles[i].MaxSessionSeconds = 3600
		}
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	return &r, nil
}

// Level orders GitHub permission levels: read 1, write 2, anything else 0.
func Level(v string) int {
	switch v {
	case "read":
		return 1
	case "write":
		return 2
	}
	return 0
}

// RepoOf is the repository a CI client belongs to: its name without its ":<role>".
func RepoOf(client string) string {
	repo, _, _ := strings.Cut(client, ":")
	return repo
}

// SSMName is the client's name as an SSM path segment, which may not hold ':'.
func SSMName(client string) string { return strings.ReplaceAll(client, ":", "__") }

// ValidRepo accepts a GitHub repository name and nothing that could escape a URL path.
func ValidRepo(name string) bool {
	return repoName.MatchString(name) && name != "." && name != ".."
}

// WoodpeckerSecret names the repository secret holding this client's handle:
// sesame_client, or sesame_client_<role> for <repo>:<role> (sesame_client_pr for ":pr").
func (c *Client) WoodpeckerSecret() string {
	_, role, ok := strings.Cut(c.Name, ":")
	if !ok {
		return "sesame_client"
	}
	return "sesame_client_" + strings.ReplaceAll(role, "-", "_")
}

func (r *Registry) Client(name string) (*Client, bool) {
	for i := range r.Clients {
		if r.Clients[i].Name == name {
			return &r.Clients[i], true
		}
	}
	return nil, false
}

func (r *Registry) OperatorByLogin(login string) (*Client, bool) {
	for i := range r.Clients {
		if c := &r.Clients[i]; c.Kind == KindOperator && login != "" && c.HeadscaleLogin == login {
			return c, true
		}
	}
	return nil, false
}

func (r *Registry) Static(name string) (*StaticSecret, bool) {
	for i := range r.StaticSecrets {
		if r.StaticSecrets[i].Name == name {
			return &r.StaticSecrets[i], true
		}
	}
	return nil, false
}

func (r *Registry) Role(name string) (*AWSRole, bool) {
	for i := range r.AWSRoles {
		if r.AWSRoles[i].Name == name {
			return &r.AWSRoles[i], true
		}
	}
	return nil, false
}

// Breaches lists "static/<name>" and "registered/<name>" for every entry whose
// rotate_by day is over (UTC). The rotate_by day itself is not a breach.
func (r *Registry) Breaches(now time.Time) []string {
	today := now.UTC().Format(time.DateOnly)
	var out []string
	for _, s := range r.StaticSecrets {
		if s.RotateBy < today {
			out = append(out, "static/"+s.Name)
		}
	}
	for _, g := range r.Registered {
		if g.RotateBy < today {
			out = append(out, "registered/"+g.Name)
		}
	}
	return out
}

func (r *Registry) validate() error {
	statics := map[string]StaticSecret{}
	for _, s := range r.StaticSecrets {
		if !plainName.MatchString(s.Name) {
			return fmt.Errorf("static secret %q: name must match %s", s.Name, plainName)
		}
		if _, dup := statics[s.Name]; dup {
			return fmt.Errorf("static secret %q: duplicate", s.Name)
		}
		if _, err := time.Parse(time.DateOnly, s.RotateBy); err != nil {
			return fmt.Errorf("static secret %q: rotate_by %q is not YYYY-MM-DD", s.Name, s.RotateBy)
		}
		statics[s.Name] = s
	}
	roles := map[string]bool{}
	for _, role := range r.AWSRoles {
		if !plainName.MatchString(role.Name) {
			return fmt.Errorf("aws role %q: name must match %s", role.Name, plainName)
		}
		if roles[role.Name] {
			return fmt.Errorf("aws role %q: duplicate", role.Name)
		}
		if role.MaxSessionSeconds < 900 || role.MaxSessionSeconds > 3600 {
			return fmt.Errorf("aws role %q: max_session_seconds must be 900..3600", role.Name)
		}
		roles[role.Name] = true
	}
	for _, g := range r.Registered {
		if g.Name == "" || g.Kind == "" || g.Material == "" {
			return fmt.Errorf("registered %q: name, kind and material are required", g.Name)
		}
		if _, err := time.Parse(time.DateOnly, g.RotateBy); err != nil {
			return fmt.Errorf("registered %q: rotate_by %q is not YYYY-MM-DD", g.Name, g.RotateBy)
		}
	}
	names := map[string]bool{}
	logins := map[string]bool{}
	nodeKeys := map[string]string{}
	for _, c := range r.Clients {
		if err := c.validate(statics, roles); err != nil {
			return fmt.Errorf("client %q: %w", c.Name, err)
		}
		if names[c.Name] {
			return fmt.Errorf("client %q: duplicate", c.Name)
		}
		names[c.Name] = true
		if c.Kind == KindOperator {
			if logins[c.HeadscaleLogin] {
				return fmt.Errorf("client %q: headscale_login %q is already registered", c.Name, c.HeadscaleLogin)
			}
			logins[c.HeadscaleLogin] = true
		}
		for _, k := range c.NodeKeys {
			if owner, dup := nodeKeys[k]; dup {
				return fmt.Errorf("client %q: node key %s is already pinned to %q", c.Name, k, owner)
			}
			nodeKeys[k] = c.Name
		}
	}
	return r.validateIdentities()
}

func (c Client) validate(statics map[string]StaticSecret, roles map[string]bool) error {
	if !clientName.MatchString(c.Name) {
		return fmt.Errorf("name must match %s", clientName)
	}
	operator := c.Kind == KindOperator
	switch c.Kind {
	case KindCIRepo:
		if strings.HasSuffix(c.Name, ":pr") {
			return errors.New("a ci-repo name has no :pr suffix")
		}
		if len(c.HandleEvents) == 0 {
			return errors.New("handle_events is empty")
		}
		for _, e := range c.HandleEvents {
			if !slices.Contains(ciEvents, e) {
				return fmt.Errorf("handle_events: %q is not one of %v", e, ciEvents)
			}
		}
	case KindCIRepoPR:
		if !strings.HasSuffix(c.Name, ":pr") {
			return errors.New("a ci-repo-pr name ends in :pr")
		}
		if !slices.Equal(c.HandleEvents, []string{"pull_request"}) {
			return errors.New("handle_events must be exactly [pull_request]")
		}
	case KindOperator:
		if strings.Contains(c.Name, ":") {
			return errors.New("an operator name has no ':'")
		}
		if c.HeadscaleLogin == "" {
			return errors.New("headscale_login is empty")
		}
		if len(c.HandleEvents) != 0 {
			return errors.New("an operator has no handle_events")
		}
	case KindWorkload:
		if strings.Contains(c.Name, ":") {
			return errors.New("a workload name has no ':'")
		}
		if len(c.HandleEvents) != 0 {
			return errors.New("a workload has no handle_events")
		}
		if len(c.Federation) == 0 {
			return errors.New("a workload has at least one federation entry")
		}
	default:
		return fmt.Errorf("kind %q is not %s, %s, %s or %s", c.Kind, KindCIRepo, KindCIRepoPR, KindOperator, KindWorkload)
	}
	if !operator && c.HeadscaleLogin != "" {
		return errors.New("only an operator has a headscale_login")
	}
	if !operator && len(c.NodeKeys) != 0 {
		return errors.New("only an operator has node_keys")
	}
	for _, k := range c.NodeKeys {
		if !nodeKey.MatchString(k) {
			return fmt.Errorf("node_keys: %q must match %s", k, nodeKey)
		}
	}
	if c.Kind != KindWorkload && len(c.Federation) != 0 {
		return errors.New("only a workload has federation")
	}
	for i, g := range c.Allow {
		n := 0
		for _, set := range []bool{g.GitHub != nil, g.AWS != nil, g.Static != nil} {
			if set {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("allow[%d]: exactly one of github, aws, static", i)
		}
		switch {
		case g.GitHub != nil:
			if g.GitHub.Repo == Wildcard {
				if !operator {
					return fmt.Errorf("allow[%d]: repo \"*\" is for operators only", i)
				}
			} else if !plainName.MatchString(g.GitHub.Repo) {
				return fmt.Errorf("allow[%d]: repo %q must match %s", i, g.GitHub.Repo, plainName)
			}
			if len(g.GitHub.Permissions) == 0 {
				return fmt.Errorf("allow[%d]: permissions is empty", i)
			}
			if !operator && slices.Contains(ProtectedRepos, g.GitHub.Repo) && !c.releasesItself(g.GitHub.Repo) {
				for p, lvl := range g.GitHub.Permissions {
					if Level(lvl) > 1 {
						return fmt.Errorf("allow[%d]: %s=%s on %s: a CI client writes to a protected repository only as its own tag-only release client", i, p, lvl, g.GitHub.Repo)
					}
				}
			}
			for p, lvl := range g.GitHub.Permissions {
				ceiling, known := AppPermissions[p]
				switch {
				case !known:
					return fmt.Errorf("allow[%d]: the App holds no permission %q", i, p)
				case Level(lvl) == 0:
					return fmt.Errorf("allow[%d]: %s=%q: level must be read or write", i, p, lvl)
				case Level(lvl) > Level(ceiling):
					return fmt.Errorf("allow[%d]: %s=%s exceeds the App's %s", i, p, lvl, ceiling)
				case c.Kind == KindCIRepoPR && lvl != "read":
					return fmt.Errorf("allow[%d]: a pull-request client gets read permissions only", i)
				}
			}
		case g.AWS != nil:
			if c.Kind == KindCIRepoPR {
				return fmt.Errorf("allow[%d]: a pull-request client gets no AWS role", i)
			}
			if g.AWS.Role == Wildcard {
				if !operator {
					return fmt.Errorf("allow[%d]: role \"*\" is for operators only", i)
				}
			} else if !roles[g.AWS.Role] {
				return fmt.Errorf("allow[%d]: aws role %q is not in aws_roles", i, g.AWS.Role)
			}
		case g.Static != nil:
			if g.Static.Name == Wildcard {
				if !operator {
					return fmt.Errorf("allow[%d]: static \"*\" is for operators only", i)
				}
				continue
			}
			s, ok := statics[g.Static.Name]
			if !ok {
				return fmt.Errorf("allow[%d]: static secret %q is not in static_secrets", i, g.Static.Name)
			}
			if c.Kind == KindCIRepoPR && !readOnly(s) {
				return fmt.Errorf("allow[%d]: a pull-request client gets only a read-scoped static secret", i)
			}
		}
	}
	return nil
}

// releasesItself holds for repo's own release client: the unsuffixed ci-repo client
// of repo whose handle is exposed on tag events only.
func (c Client) releasesItself(repo string) bool {
	return c.Kind == KindCIRepo && c.Name == repo && slices.Equal(c.HandleEvents, []string{"tag"})
}

// readOnly holds for a secret whose every declared scope is a read scope.
func readOnly(s StaticSecret) bool {
	if len(s.Scopes) == 0 {
		return false
	}
	for _, sc := range s.Scopes {
		if !strings.HasPrefix(sc, "read:") {
			return false
		}
	}
	return true
}
