package registry

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Les-Sherpas/sesame/internal/jwks"
)

// KindWorkload is a caller outside the tailnet that proves its identity with a token,
// a signed STS request or an Ed25519 key (spec 2026-12-14-workload-access-design.md). It
// is served by the public listener only, and never holds a wildcard grant.
const KindWorkload = "workload"

// GitHubActionsIssuerURL is the issuer of GitHub Actions OIDC tokens. Only a federation of
// it may pin a workflow file, and only its tokens prove a workload that holds apt_sign.
const GitHubActionsIssuerURL = "https://token.actions.githubusercontent.com"

// Issuer is an OIDC issuer whose tokens the broker accepts: a Kubernetes cluster's service
// account issuer, GitHub Actions. Its keys are inline (jwks, parsed into Keys at load) or
// fetched from jwks_uri.
type Issuer struct {
	Name    string   `yaml:"name"`
	URL     string   `yaml:"url"`
	JWKS    string   `yaml:"jwks"`
	JWKSURI string   `yaml:"jwks_uri"`
	Keys    jwks.Set `yaml:"-"`
}

// Federation is one identity a workload is known by. Exactly one field is set.
type Federation struct {
	OIDC *OIDCFederation `yaml:"oidc"`
	AWS  *AWSFederation  `yaml:"aws"`
	Key  *KeyFederation  `yaml:"key"`
}

// OIDCFederation matches a token of Issuer (an issuer name) whose sub is Subject and
// whose string claims hold every entry of Claims.
type OIDCFederation struct {
	Issuer  string            `yaml:"issuer"`
	Subject string            `yaml:"subject"`
	Claims  map[string]string `yaml:"claims"`
	// Workflow, for the GitHub Actions issuer only, pins the workflow file the job runs
	// (.github/workflows/<file>.yml): the token's job_workflow_ref must be
	// <repository>/<Workflow>@<ref>, that file at the ref the run was triggered on. A
	// claims entry cannot pin it, since the ref changes with every tag.
	Workflow string `yaml:"workflow"`
}

// AWSFederation matches the IAM role or user STS names in GetCallerIdentity.
type AWSFederation struct {
	RoleARN string `yaml:"role_arn"`
}

// KeyFederation matches an assertion signed by the Ed25519 key PublicKey
// ("ed25519:<base64url of 32 bytes>"), decoded into Key at load.
type KeyFederation struct {
	PublicKey string            `yaml:"public_key"`
	Key       ed25519.PublicKey `yaml:"-"`
}

const ed25519Prefix = "ed25519:"

var (
	// A role or user with no path: STS drops the path from an assumed-role ARN, so a
	// role with one could never match.
	iamPrincipal = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:(role|user)/([A-Za-z0-9+=,.@_-]+)$`)
	// Claims the verifier checks itself; matching them in the registry would be misleading.
	reservedClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti"}
	workflowPath   = regexp.MustCompile(`^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$`)
	// The sub GitHub gives a job that runs in an environment, whatever its trigger: legacy
	// repo:<owner>/<repo>:…, or immutable repo:<owner>@<owner id>/<repo>@<repo id>:…, the
	// default for repositories created, renamed or transferred since 2026-07-15
	// (GET /repos/{r}/actions/oidc/customization/sub prints the prefix a repository uses).
	environmentSubject = regexp.MustCompile(`^repo:([A-Za-z0-9-]+/[A-Za-z0-9_.-]+|[A-Za-z0-9-]+@[0-9]+/[A-Za-z0-9_.-]+@[0-9]+):environment:[^:]+$`)
)

// BrokerIAMUser is the IAM user the broker assumes its roles as (internal/awssts). No
// workload federates it: a proof signed with the broker's own key would be a workload.
// sherpas-infrastructure creates it as /service-users/sesame, a path role_arn already
// cannot name; the name is refused too, so moving the user cannot make it a workload.
const BrokerIAMUser = "sesame"

// IsCI holds for the kinds a broker handle authenticates.
func (c *Client) IsCI() bool { return c.Kind == KindCIRepo || c.Kind == KindCIRepoPR }

func (r *Registry) Issuer(name string) (*Issuer, bool) {
	for i := range r.Issuers {
		if r.Issuers[i].Name == name {
			return &r.Issuers[i], true
		}
	}
	return nil, false
}

func (r *Registry) IssuerByURL(u string) (*Issuer, bool) {
	for i := range r.Issuers {
		if u != "" && r.Issuers[i].URL == u {
			return &r.Issuers[i], true
		}
	}
	return nil, false
}

// validateIdentities checks the issuers and every federation entry, parses their keys,
// and refuses an identity claimed by two entries: one proof, one client.
func (r *Registry) validateIdentities() error {
	issuerURLs, urls := map[string]string{}, map[string]bool{}
	for i := range r.Issuers {
		is := &r.Issuers[i]
		if !plainName.MatchString(is.Name) {
			return fmt.Errorf("issuer %q: name must match %s", is.Name, plainName)
		}
		if _, dup := issuerURLs[is.Name]; dup || urls[is.URL] {
			return fmt.Errorf("issuer %q: duplicate name or url", is.Name)
		}
		issuerURLs[is.Name], urls[is.URL] = is.URL, true
		if !httpsURL(is.URL) {
			return fmt.Errorf("issuer %q: url %q is not an https:// URL", is.Name, is.URL)
		}
		switch {
		case (is.JWKS == "") == (is.JWKSURI == ""):
			return fmt.Errorf("issuer %q: exactly one of jwks, jwks_uri", is.Name)
		case is.JWKS != "":
			keys, err := jwks.Parse([]byte(is.JWKS))
			if err != nil {
				return fmt.Errorf("issuer %q: %w", is.Name, err)
			}
			is.Keys = keys
		case !httpsURL(is.JWKSURI):
			return fmt.Errorf("issuer %q: jwks_uri %q is not an https:// URL", is.Name, is.JWKSURI)
		}
	}
	roles := map[string]bool{}
	for _, role := range r.AWSRoles {
		roles[role.Name] = true
	}
	owner := map[string]string{}
	for i := range r.Clients {
		c := &r.Clients[i]
		signsApt := slices.ContainsFunc(c.Grants(true), func(g Grant) bool { return g.AptSign != nil })
		for j := range c.Federation {
			id, err := c.Federation[j].validate(issuerURLs, roles)
			if err == nil && signsApt {
				err = c.Federation[j].aptSignIdentity(issuerURLs)
			}
			if err != nil {
				return fmt.Errorf("client %q: federation[%d]: %w", c.Name, j, err)
			}
			if other, dup := owner[id]; dup {
				return fmt.Errorf("client %q: federation[%d] is already an identity of %q", c.Name, j, other)
			}
			owner[id] = c.Name
		}
	}
	return nil
}

// validate checks one entry, decodes its key, and returns the identity it claims. An
// OIDC identity is its issuer and subject, whatever its claims: two entries telling the
// same subject apart by claims alone would make one token match two clients.
//
// An aws entry never names a role the broker vends (roles, the names in aws_roles) nor
// the broker's IAM user: STS names a session of the vended role /sesame/<name> as
// assumed-role/<name>, which the verifier maps to role/<name>, so a client holding that
// role's credentials would prove the workload with them.
func (f *Federation) validate(issuerURLs map[string]string, roles map[string]bool) (string, error) {
	n := 0
	for _, set := range []bool{f.OIDC != nil, f.AWS != nil, f.Key != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return "", errors.New("exactly one of oidc, aws, key")
	}
	switch {
	case f.OIDC != nil:
		o := f.OIDC
		url, ok := issuerURLs[o.Issuer]
		if !ok {
			return "", fmt.Errorf("issuer %q is not in issuers", o.Issuer)
		}
		if o.Subject == "" {
			return "", errors.New("subject is empty")
		}
		if o.Workflow != "" && url != GitHubActionsIssuerURL {
			return "", fmt.Errorf("workflow: only a federation of the GitHub Actions issuer (%s) pins a workflow, not issuer %q", GitHubActionsIssuerURL, o.Issuer)
		}
		if o.Workflow != "" && !workflowPath.MatchString(o.Workflow) {
			return "", fmt.Errorf("workflow %q must match %s", o.Workflow, workflowPath)
		}
		for k, v := range o.Claims {
			if k == "" || v == "" {
				return "", fmt.Errorf("claims: %q=%q: name and value must be non-empty", k, v)
			}
			if slices.Contains(reservedClaims, k) {
				return "", fmt.Errorf("claims: %q is checked by the broker itself", k)
			}
		}
		return "oidc\x00" + o.Issuer + "\x00" + o.Subject, nil
	case f.AWS != nil:
		m := iamPrincipal.FindStringSubmatch(f.AWS.RoleARN)
		if m == nil {
			return "", fmt.Errorf("role_arn %q must match %s", f.AWS.RoleARN, iamPrincipal)
		}
		// IAM names are unique regardless of case: Ecr-Push is the role ecr-push.
		if name := strings.ToLower(m[2]); m[1] == "role" && roles[name] {
			return "", fmt.Errorf("role_arn %q names %q, a role the broker vends (aws_roles): its sessions would prove this workload", f.AWS.RoleARN, m[2])
		}
		if m[1] == "user" && strings.EqualFold(m[2], BrokerIAMUser) {
			return "", fmt.Errorf("role_arn %q names the broker's own IAM user", f.AWS.RoleARN)
		}
		return "aws\x00" + f.AWS.RoleARN, nil
	default:
		enc, ok := strings.CutPrefix(f.Key.PublicKey, ed25519Prefix)
		raw, err := base64.RawURLEncoding.Strict().DecodeString(enc)
		if !ok || err != nil || len(raw) != ed25519.PublicKeySize {
			return "", fmt.Errorf("public_key must be %s and the base64url of %d bytes", ed25519Prefix, ed25519.PublicKeySize)
		}
		f.Key.Key = ed25519.PublicKey(raw)
		return "key\x00" + string(raw), nil
	}
}

// aptSignIdentity checks an identity of a workload holding apt_sign. A signature on a
// Release is root on every host, so such a workload proves itself only as a GitHub
// Actions job of an environment, whose approval gates the signature, running a pinned
// workflow file. The broker then reads the release from the token (server.runRelease).
func (f *Federation) aptSignIdentity(issuerURLs map[string]string) error {
	o := f.OIDC
	if o == nil || issuerURLs[o.Issuer] != GitHubActionsIssuerURL {
		return fmt.Errorf("a workload holding apt_sign proves itself with a GitHub Actions token only (an oidc entry of the issuer %s): drop this entry or the apt_sign grant", GitHubActionsIssuerURL)
	}
	if !environmentSubject.MatchString(o.Subject) {
		return fmt.Errorf("subject %q: a workload holding apt_sign is a job of a GitHub environment, repo:<owner>@<owner id>/<repo>@<repo id>:environment:<name> (or the legacy repo:<owner>/<repo>:environment:<name>; GET /repos/<owner>/<repo>/actions/oidc/customization/sub prints the form the repository's tokens carry), whose approval gates the signature", o.Subject)
	}
	if o.Workflow == "" {
		return errors.New("a workload holding apt_sign pins the workflow file its job runs: set workflow: .github/workflows/<file>.yml")
	}
	return nil
}

// httpsURL accepts an absolute https:// URL with no credentials, query or fragment.
func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
