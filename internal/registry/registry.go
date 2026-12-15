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

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/Les-Sherpas/sesame/internal/stepup"
)

const (
	KindCIRepo   = "ci-repo"
	KindCIRepoPR = "ci-repo-pr"
	KindOperator = "operator"
	Wildcard     = "*"
	// KindGPGKey is the static secret kind the apt signing oracle signs with.
	KindGPGKey = "gpg-key"
	// KindClassicPAT is a GitHub classic personal access token; its scopes are declared.
	KindClassicPAT = "github-pat-classic"
	// KindReadToken is a random bearer token its service accepts for reads only (the
	// npm.sherpas.com read token): read-only by declaration, so it declares no scopes.
	KindReadToken = "read-token"
	// KindWorkloadSecret is a random secret a team's own services share to authenticate one
	// another (a cron or webhook header). It can authorize writes on those services, so it is
	// not read-only: it goes to workloads and operators, never to CI. It declares no scopes.
	KindWorkloadSecret = "workload-secret"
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
	// A GitHub login: what `owner` holds. The SSM document of the infrastructure repo
	// interpolates it into a root shell, so nothing else may pass (ARCH-13).
	githubLogin = regexp.MustCompile(`^[A-Za-z0-9](-?[A-Za-z0-9])*$`)
	// readScopes are the classic PAT scopes that only read. Any other scope may write.
	readScopes = []string{"read:packages", "read:org", "read:user"}
	// branchEvents are the handle events any branch, schedule or pull request reaches: a
	// client exposed on one holds no write-scoped static. Writes run on tag or manual.
	branchEvents = []string{"push", "cron", "pull_request"}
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
	// Role, for an operator only, is a preset of grants (roles.go) that Parse puts in front
	// of Allow and BreakGlass.Allow.
	Role string `yaml:"role"`
	// NodeKeys pins an operator to its devices: the broker admits the operator only
	// from a node whose key is listed. An operator with none is refused.
	NodeKeys     []string `yaml:"node_keys"`
	HandleEvents []string `yaml:"handle_events"`
	// Federation lists the identities a workload proves on the public listener.
	Federation []Federation `yaml:"federation"`
	// Allow is what the client gets on every request. An operator's daily allow holds
	// named grants and read-only access to every repository; anything wider is in
	// BreakGlass.
	Allow []Grant `yaml:"allow"`
	// BreakGlass, for an operator only, adds its grants to a request signed with one of
	// its step-up keys (internal/stepup).
	BreakGlass *BreakGlass `yaml:"break_glass"`
	// presetAllow and presetBreakGlass count the leading grants of Allow and
	// BreakGlass.Allow that Role put there.
	presetAllow, presetBreakGlass int
}

type BreakGlass struct {
	// StepUpKeys are authorized_keys lines of hardware-held keys (a Secure Enclave key
	// behind Touch ID, served by an ssh-agent), of a type in stepup.KeyTypes.
	StepUpKeys []string `yaml:"step_up_keys"`
	Allow      []Grant  `yaml:"allow"`
}

type Grant struct {
	GitHub  *GitHubGrant  `yaml:"github"`
	AWS     *AWSGrant     `yaml:"aws"`
	Static  *StaticGrant  `yaml:"static"`
	AptSign *AptSignGrant `yaml:"apt_sign"`
}

// AptSignGrant lets a client have the broker sign apt Release files of the given
// suites with the gpg-key static secret Key, which it never receives.
type AptSignGrant struct {
	Key    string   `yaml:"key"`
	Suites []string `yaml:"suites"`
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
	for i := range r.Clients {
		if err := r.Clients[i].expandRole(); err != nil {
			return nil, fmt.Errorf("registry: client %q: %w", r.Clients[i].Name, err)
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

// Grants is what the client gets on a request: its allow, plus its break-glass allow
// when the request carries a verified step-up signature.
func (c *Client) Grants(breakGlass bool) []Grant {
	if !breakGlass || c.BreakGlass == nil {
		return c.Allow
	}
	return append(slices.Clone(c.Allow), c.BreakGlass.Allow...)
}

// Warnings lists what the registry still accepts for compatibility but will refuse:
// an operator without a break_glass entry holding a wildcard beyond read-only GitHub
// access in its daily allow, and a static grant naming a gpg-key, which vends the key the
// apt signing oracle keeps.
func (r *Registry) Warnings() []string {
	var out []string
	for _, c := range r.Clients {
		for i, g := range c.Grants(true) {
			if g.Static == nil {
				continue
			}
			if s, ok := r.Static(g.Static.Name); ok && s.Kind == KindGPGKey {
				out = append(out, fmt.Sprintf("client %q: grant %d: static %q vends a gpg-key; sign through apt_sign and drop this grant", c.Name, i, s.Name))
			}
		}
	}
	for _, c := range r.Clients {
		out = append(out, c.roleDuplicates()...)
	}
	for _, c := range r.Clients {
		if c.Kind != KindOperator || c.BreakGlass != nil || c.Role != "" {
			continue
		}
		for i, g := range c.Allow {
			if wideWildcard(g) {
				out = append(out, fmt.Sprintf("client %q: allow[%d]: a wildcard beyond read-only GitHub access belongs in break_glass.allow", c.Name, i))
			}
		}
	}
	return out
}

// wideWildcard holds for a wildcard grant an operator may only hold behind a step-up:
// any wildcard but github repo "*" at read levels only.
func wideWildcard(g Grant) bool {
	switch {
	case g.GitHub != nil:
		if g.GitHub.Repo != Wildcard {
			return false
		}
		for _, lvl := range g.GitHub.Permissions {
			if lvl != "read" {
				return true
			}
		}
		return false
	case g.AWS != nil:
		return g.AWS.Role == Wildcard
	case g.Static != nil:
		return g.Static.Name == Wildcard
	case g.AptSign != nil:
		return g.AptSign.Key == Wildcard || slices.Contains(g.AptSign.Suites, Wildcard)
	}
	return false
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
		if err := validOwner(s.Owner); err != nil {
			return fmt.Errorf("static secret %q: %w", s.Name, err)
		}
		// Neither kind is a GitHub token: a scope list would suggest one, or (read-token) a
		// write scope its kind rules out.
		if (s.Kind == KindReadToken || s.Kind == KindWorkloadSecret) && len(s.Scopes) != 0 {
			return fmt.Errorf("static secret %q: kind %s takes no scopes", s.Name, s.Kind)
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
	stepUpKeys := map[string]string{}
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
		if c.BreakGlass != nil {
			for _, line := range c.BreakGlass.StepUpKeys {
				k, _ := stepup.ParseKey(line) // valid: c.validate checked it
				fp := ssh.FingerprintSHA256(k)
				if owner, dup := stepUpKeys[fp]; dup {
					return fmt.Errorf("client %q: step-up key %s is already registered to %q", c.Name, fp, owner)
				}
				stepUpKeys[fp] = c.Name
			}
		}
	}
	return r.validateIdentities()
}

func validOwner(owner string) error {
	if owner != "" && (len(owner) > 39 || !githubLogin.MatchString(owner)) {
		return fmt.Errorf("owner %q is not a GitHub login (%s, at most 39 characters)", owner, githubLogin)
	}
	return nil
}

// wildcards says which wildcard grants an allow list may hold.
type wildcards int

const (
	noWildcard   wildcards = iota // a CI client
	readWildcard                  // an operator's daily allow: github repo "*" read-only
	anyWildcard                   // break_glass.allow, and a legacy operator allow
)

func (c Client) validate(statics map[string]StaticSecret, roles map[string]bool) error {
	if !clientName.MatchString(c.Name) {
		return fmt.Errorf("name must match %s", clientName)
	}
	if err := validOwner(c.Owner); err != nil {
		return err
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
	daily := noWildcard
	if operator {
		// An operator without break_glass or role keeps today's wildcards (Warnings
		// reports them) until every registry has moved them behind a step-up.
		daily = anyWildcard
		if c.BreakGlass != nil || c.Role != "" {
			daily = readWildcard
		}
	}
	if err := c.validateGrants("allow", c.Allow, daily, statics, roles); err != nil {
		return err
	}
	if c.BreakGlass == nil {
		return nil
	}
	if !operator {
		return errors.New("only an operator has break_glass")
	}
	if len(c.BreakGlass.StepUpKeys) == 0 {
		return errors.New("break_glass.step_up_keys is empty")
	}
	for _, line := range c.BreakGlass.StepUpKeys {
		if _, err := stepup.ParseKey(line); err != nil {
			return fmt.Errorf("break_glass: %w", err)
		}
	}
	if len(c.BreakGlass.Allow) == 0 {
		return errors.New("break_glass.allow is empty")
	}
	return c.validateGrants("break_glass.allow", c.BreakGlass.Allow, anyWildcard, statics, roles)
}

func (c Client) validateGrants(field string, allow []Grant, wild wildcards, statics map[string]StaticSecret, roles map[string]bool) error {
	for i, g := range allow {
		if err := c.validateGrant(g, wild, statics, roles); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
}

func (c Client) validateGrant(g Grant, wild wildcards, statics map[string]StaticSecret, roles map[string]bool) error {
	n := 0
	for _, set := range []bool{g.GitHub != nil, g.AWS != nil, g.Static != nil, g.AptSign != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("exactly one of github, aws, static, apt_sign")
	}
	if wild == readWildcard && wideWildcard(g) {
		return errors.New("an operator with break_glass holds wildcards beyond read-only GitHub access in break_glass.allow only")
	}
	switch {
	case g.GitHub != nil:
		if g.GitHub.Repo == Wildcard {
			if wild == noWildcard {
				return errors.New(`repo "*" is for operators only`)
			}
		} else if !plainName.MatchString(g.GitHub.Repo) {
			return fmt.Errorf("repo %q must match %s", g.GitHub.Repo, plainName)
		}
		if len(g.GitHub.Permissions) == 0 {
			return errors.New("permissions is empty")
		}
		if wild == noWildcard && slices.Contains(ProtectedRepos, g.GitHub.Repo) && !c.releasesItself(g.GitHub.Repo) {
			for p, lvl := range g.GitHub.Permissions {
				if Level(lvl) > 1 {
					return fmt.Errorf("%s=%s on %s: a CI client writes to a protected repository only as its own tag-only release client", p, lvl, g.GitHub.Repo)
				}
			}
		}
		for p, lvl := range g.GitHub.Permissions {
			ceiling, known := AppPermissions[p]
			switch {
			case !known:
				return fmt.Errorf("the App holds no permission %q", p)
			case Level(lvl) == 0:
				return fmt.Errorf("%s=%q: level must be read or write", p, lvl)
			case Level(lvl) > Level(ceiling):
				return fmt.Errorf("%s=%s exceeds the App's %s", p, lvl, ceiling)
			case c.Kind == KindCIRepoPR && lvl != "read":
				return errors.New("a pull-request client gets read permissions only")
			}
		}
	case g.AWS != nil:
		if c.Kind == KindCIRepoPR {
			return errors.New("a pull-request client gets no AWS role")
		}
		if g.AWS.Role == Wildcard {
			if wild == noWildcard {
				return errors.New(`role "*" is for operators only`)
			}
		} else if !roles[g.AWS.Role] {
			return fmt.Errorf("aws role %q is not in aws_roles", g.AWS.Role)
		}
	case g.Static != nil:
		if g.Static.Name == Wildcard {
			if wild == noWildcard {
				return errors.New(`static "*" is for operators only`)
			}
			return nil
		}
		s, ok := statics[g.Static.Name]
		if !ok {
			return fmt.Errorf("static secret %q is not in static_secrets", g.Static.Name)
		}
		// A workload-secret authenticates a team's services to one another: the services that
		// present or check it are workloads, and a CI pipeline is neither.
		if c.IsCI() && s.Kind == KindWorkloadSecret {
			return fmt.Errorf("static %q is a %s: that kind is for workloads and operators only, never CI", s.Name, KindWorkloadSecret)
		}
		if c.Kind == KindCIRepoPR && !readOnly(s) {
			return errors.New("a pull-request client gets only a read-scoped static secret")
		}
		if c.Kind == KindWorkload && !readOnly(s) && s.Kind != KindWorkloadSecret {
			return fmt.Errorf("static %q (%s) can write: a workload gets only a read-only static secret or a %s", s.Name, scopeOf(s), KindWorkloadSecret)
		}
	case g.AptSign != nil:
		if c.Kind == KindCIRepoPR {
			return errors.New("a pull-request client signs nothing")
		}
		if c.Kind == KindWorkload {
			return errors.New("a workload signs nothing: the public listener has no apt signing route")
		}
		// A handle exposed on manual, push or cron reaches pipelines of any branch, whose
		// configuration nobody reviewed: apt signs root installs, so only tag pipelines sign.
		if c.Kind == KindCIRepo && !slices.Equal(c.HandleEvents, []string{"tag"}) {
			return fmt.Errorf("apt_sign: handle_events %v: a CI client signs only from tag pipelines; give apt_sign to a %s:publish client with handle_events [tag]", c.HandleEvents, RepoOf(c.Name))
		}
		if g.AptSign.Key == Wildcard {
			if wild == noWildcard {
				return errors.New(`apt_sign key "*" is for operators only`)
			}
		} else if s, ok := statics[g.AptSign.Key]; !ok || s.Kind != KindGPGKey {
			return fmt.Errorf("apt_sign key %q is not a static secret of kind %s", g.AptSign.Key, KindGPGKey)
		}
		if len(g.AptSign.Suites) == 0 {
			return errors.New("apt_sign suites is empty")
		}
		for _, s := range g.AptSign.Suites {
			if s == Wildcard {
				if wild == noWildcard {
					return errors.New(`apt_sign suite "*" is for operators only`)
				}
			} else if !plainName.MatchString(s) {
				return fmt.Errorf("apt_sign suite %q must match %s", s, plainName)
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

// readOnly holds for a static secret that provably cannot write: a read-token, or a
// classic PAT whose every scope is in readScopes. Every other kind, known or not, may write.
func readOnly(s StaticSecret) bool {
	if s.Kind == KindReadToken {
		return true
	}
	if s.Kind != KindClassicPAT || len(s.Scopes) == 0 {
		return false
	}
	for _, sc := range s.Scopes {
		if !slices.Contains(readScopes, sc) {
			return false
		}
	}
	return true
}

// scopeOf describes a static secret for an error: its kind and declared scopes.
func scopeOf(s StaticSecret) string {
	if len(s.Scopes) == 0 {
		return "kind " + s.Kind
	}
	return "kind " + s.Kind + ", scopes " + strings.Join(s.Scopes, ",")
}

// CIGPGKeys lists the CI clients granted a gpg-key static by name. `sesame registry check`
// refuses the grant (the broker still vends it, so that a client moves to apt_sign first):
// a CI client signs through apt_sign, which checks the release it publishes.
func (r *Registry) CIGPGKeys() []error {
	var errs []error
	for _, c := range r.Clients {
		if !c.IsCI() {
			continue
		}
		for _, g := range c.Allow {
			if g.Static == nil {
				continue
			}
			if s, ok := r.Static(g.Static.Name); ok && s.Kind == KindGPGKey {
				errs = append(errs, fmt.Errorf("client %q: static %q is a gpg-key: replace the grant with apt_sign on a %s:publish client with handle_events [tag]", c.Name, s.Name, RepoOf(c.Name)))
			}
		}
	}
	return errs
}

// TagOnlyWrites lists the clients that break the rule "write statics on tag or manual
// events only": a client whose handle_events hold push, cron or pull_request may hold
// no static that can write (see readOnly), and no static "*". A publishing repository
// gets a second client, <repo>:publish, with handle_events [tag]. `sesame registry check`
// refuses a registry with any; the broker refuses it with
// REGISTRY_ENFORCE_TAG_ONLY_WRITES=true and logs it otherwise. A workload, which has no
// handle_events, is refused any such static but a workload-secret by Parse itself.
func (r *Registry) TagOnlyWrites() []error {
	var errs []error
	for _, c := range r.Clients {
		var exposed []string
		for _, e := range c.HandleEvents {
			if slices.Contains(branchEvents, e) {
				exposed = append(exposed, e)
			}
		}
		if len(exposed) == 0 {
			continue
		}
		publish := RepoOf(c.Name) + ":publish"
		fix := fmt.Sprintf("move it to a tag-only %s client (kind %s, handle_events [tag])", publish, KindCIRepo)
		if c.Name == publish {
			fix = fmt.Sprintf("make %s tag-only (handle_events [tag])", publish)
		}
		for _, g := range c.Grants(true) {
			if g.Static == nil {
				continue
			}
			if g.Static.Name == Wildcard {
				errs = append(errs, fmt.Errorf("client %q: handle_events %s: static %q covers every static, write-scoped ones included: %s", c.Name, strings.Join(exposed, ","), Wildcard, fix))
				continue
			}
			s, ok := r.Static(g.Static.Name)
			if !ok {
				continue // validate refuses a static absent from static_secrets
			}
			if !readOnly(*s) {
				errs = append(errs, fmt.Errorf("client %q: handle_events %s: static %q (%s) can write: %s", c.Name, strings.Join(exposed, ","), s.Name, scopeOf(*s), fix))
			}
		}
	}
	return errs
}
