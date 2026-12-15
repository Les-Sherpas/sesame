package workload

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	releaseSub      = "repo:Les-Sherpas@80389571/overlord@1494274056:environment:release"
	releaseWorkflow = "Les-Sherpas/overlord/.github/workflows/release.yml"
	releaseSHA      = "0123456789abcdef0123456789abcdef01234567"
)

type actionsFixture struct {
	v   *Verifier
	reg *registry.Registry
	key *rsa.PrivateKey
	now time.Time
}

// newActionsFixture registers the GitHub Actions issuer and overlord-release, the
// release environment's job of overlord's release.yml.
func newActionsFixture(t *testing.T) *actionsFixture {
	t.Helper()
	f := &actionsFixture{now: time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)}
	var err error
	if f.key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	f.reg, err = registry.Parse([]byte(`
issuers:
  - { name: github-actions, url: "` + registry.GitHubActionsIssuerURL + `", jwks: '` + jwkstest.JSON(map[string]crypto.PublicKey{"k1": &f.key.PublicKey}) + `' }
static_secrets:
  - { name: apt-key, kind: gpg-key, owner: o, rotate_by: 2027-06-01 }
clients:
  - name: overlord-release
    kind: workload
    federation:
      - oidc: { issuer: github-actions, subject: "` + releaseSub + `", claims: { repository_owner_id: "80389571" }, workflow: .github/workflows/release.yml }
    allow:
      - apt_sign: { key: apt-key, suites: [overlord] }
`))
	if err != nil {
		t.Fatal(err)
	}
	f.v = &Verifier{Audience: aud, Now: func() time.Time { return f.now }, Started: f.now.Add(-time.Hour)}
	return f
}

// claims are those of the release job of the push to main that cut a tag.
func (f *actionsFixture) claims(jti string) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": registry.GitHubActionsIssuerURL, "sub": releaseSub, "aud": aud,
		"iat": f.now.Unix(), "exp": f.now.Add(5 * time.Minute).Unix(), "jti": jti,
		"repository": "Les-Sherpas/overlord", "repository_owner_id": "80389571",
		"ref": "refs/heads/main", "ref_type": "branch", "sha": releaseSHA, "event_name": "push",
		"job_workflow_ref": releaseWorkflow + "@refs/heads/main", "run_id": "42", "environment": "release",
	}
}

func (f *actionsFixture) resolve(t *testing.T, c jwt.MapClaims) (*registry.Client, Identity, error) {
	t.Helper()
	fx := &fixture{v: f.v, snap: &material.Snapshot{Registry: f.reg}}
	return fx.resolve("Bearer " + sign(t, jwt.SigningMethodRS256, f.key, "k1", c))
}

// A federation that pins a workflow file matches only a job running that file of the
// token's repository, at the ref the run was triggered on.
func TestWorkflowPin(t *testing.T) {
	f := newActionsFixture(t)
	cases := map[string]struct {
		edit func(jwt.MapClaims)
		ok   bool
	}{
		"release.yml on main": {nil, true},
		"release.yml on a tag": {func(c jwt.MapClaims) {
			c["ref"], c["job_workflow_ref"] = "refs/tags/v1.2.3", releaseWorkflow+"@refs/tags/v1.2.3"
		}, true},
		"another workflow file": {func(c jwt.MapClaims) {
			c["job_workflow_ref"] = "Les-Sherpas/overlord/.github/workflows/pr.yml@refs/heads/main"
		}, false},
		"another repository's file": {func(c jwt.MapClaims) {
			c["job_workflow_ref"] = "Les-Sherpas/evil/.github/workflows/release.yml@refs/heads/main"
		}, false},
		"the file at another ref":     {func(c jwt.MapClaims) { c["job_workflow_ref"] = releaseWorkflow + "@refs/heads/feature" }, false},
		"no job_workflow_ref":         {func(c jwt.MapClaims) { delete(c, "job_workflow_ref") }, false},
		"no ref":                      {func(c jwt.MapClaims) { delete(c, "ref") }, false},
		"another repository_owner_id": {func(c jwt.MapClaims) { c["repository_owner_id"] = "1" }, false},
		"another environment":         {func(c jwt.MapClaims) { c["sub"] = "repo:Les-Sherpas@80389571/overlord@1494274056:environment:staging" }, false},
		"another repository":          {func(c jwt.MapClaims) { c["sub"] = "repo:Les-Sherpas@80389571/evil@1:environment:release" }, false},
		"the legacy subject":          {func(c jwt.MapClaims) { c["sub"] = "repo:Les-Sherpas/overlord:environment:release" }, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := f.claims("j-" + name)
			if tc.edit != nil {
				tc.edit(c)
			}
			client, id, err := f.resolve(t, c)
			if !tc.ok {
				if status(err) != 401 || !strings.Contains(err.Error(), "no workload federates") {
					t.Fatalf("err = %v, want an unclaimed 401", err)
				}
				return
			}
			if err != nil || client.Name != "overlord-release" || id.Run == nil || id.Run.SHA != releaseSHA {
				t.Fatalf("got %v, %+v, %v", client, id, err)
			}
		})
	}
}

func TestSigningRun(t *testing.T) {
	f := newActionsFixture(t)
	_, id, err := f.resolve(t, f.claims("j1"))
	if err != nil {
		t.Fatal(err)
	}
	run, err := f.v.SigningRun(id, "overlord-release")
	if err != nil {
		t.Fatal(err)
	}
	if tag, onTag := run.Tag(); onTag || tag != "" || run.Repository != "Les-Sherpas/overlord" || run.RunID != "42" {
		t.Fatalf("run = %+v", run)
	}
	// Replayed: the same token signs once.
	if _, err := f.v.SigningRun(id, "overlord-release"); err == nil || !strings.Contains(err.Error(), "signs once") {
		t.Fatalf("replay: err = %v", err)
	}
	// Another token of the same job signs again.
	_, id2, _ := f.resolve(t, f.claims("j2"))
	if _, err := f.v.SigningRun(id2, "overlord-release"); err != nil {
		t.Fatalf("a fresh token: %v", err)
	}
	if _, err := f.v.SigningRun(Identity{Auth: AuthOIDC, Issuer: k3sURL, Subject: sa}, "overlord-release"); err == nil || !strings.Contains(err.Error(), "GitHub Actions token only") {
		t.Fatalf("a token of another issuer: err = %v", err)
	}

	cases := map[string]struct {
		edit func(*ActionsRun)
		want string
	}{
		"pull_request run":             {func(r *ActionsRun) { r.EventName, r.Ref = "pull_request", "refs/heads/main" }, "pull request's job"},
		"pull_request_target run":      {func(r *ActionsRun) { r.EventName = "pull_request_target" }, "pull request's job"},
		"a pull request ref":           {func(r *ActionsRun) { r.EventName, r.Ref = "workflow_dispatch", "refs/pull/7/merge" }, "neither a branch nor a tag"},
		"no repository":                {func(r *ActionsRun) { r.Repository = "" }, "not owner/name"},
		"short sha":                    {func(r *ActionsRun) { r.SHA = "0123456" }, "full commit hash"},
		"no jti":                       {func(r *ActionsRun) { r.JTI = "" }, "jti"},
		"issued before broker started": {func(r *ActionsRun) { r.IssuedAt = f.v.Started.Add(-time.Second) }, "before the broker started"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := ActionsRun{Repository: "Les-Sherpas/overlord", Ref: "refs/heads/main", SHA: releaseSHA, EventName: "push", JTI: "x-" + name, IssuedAt: f.now, ExpiresAt: f.now.Add(time.Minute)}
			tc.edit(&r)
			if _, err := f.v.SigningRun(Identity{Auth: AuthOIDC, Run: &r}, "overlord-release"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// Only the GitHub Actions issuer's tokens carry a run.
func TestRunOfOtherIssuers(t *testing.T) {
	f := newFixture(t)
	_, id, err := f.resolve("Bearer " + sign(t, jwt.SigningMethodRS256, f.rsa, "k1", f.claims(k3sURL, sa, time.Minute)))
	if err != nil || id.Run != nil {
		t.Fatalf("k3s identity = %+v, %v", id, err)
	}
}
