package server

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/stepup"
	"github.com/Les-Sherpas/sesame/internal/workload"
)

const (
	releaseSub      = "repo:Les-Sherpas@80389571/overlord@1494274056:environment:release"
	releaseWorkflow = "Les-Sherpas/overlord/.github/workflows/release.yml"
	releaseSHA      = "89abcdef0123456789abcdef0123456789abcdef"
	overlordRelease = "Origin: apt.sherpas.com\nSuite: overlord\nCodename: overlord\nComponents: main\n"
)

type actionsSignFixture struct {
	s      *Server
	gh     *fakeGitHub
	issuer *rsa.PrivateKey
	apt    *openpgp.Entity
	logs   *bytes.Buffer
	jti    int
}

// setupActionsSign serves the public listener with the GitHub Actions issuer, whose key
// the test holds, overlord-release (the release environment's job of overlord's
// release.yml, allowed to sign the overlord suite) and mimic's tailnet publish client.
func setupActionsSign(t *testing.T) *actionsSignFixture {
	t.Helper()
	s, gh, _, logs := setup(t)
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Parse([]byte(`
issuers:
  - { name: github-actions, url: "` + registry.GitHubActionsIssuerURL + `", jwks: '` + jwkstest.JSON(map[string]crypto.PublicKey{"k1": &issuer.PublicKey}) + `' }
static_secrets:
  - { name: apt-signing-key, kind: gpg-key, owner: loup-peluso, rotate_by: 2027-12-01 }
clients:
  - name: overlord-release
    kind: workload
    federation:
      - oidc: { issuer: github-actions, subject: "` + releaseSub + `", claims: { repository_owner_id: "80389571" }, workflow: .github/workflows/release.yml }
    allow:
      - apt_sign: { key: apt-signing-key, suites: [overlord] }
  - { name: mimic, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: apt-signing-key, suites: [mimic] } } ] }
`))
	if err != nil {
		t.Fatal(err)
	}
	f := &actionsSignFixture{s: s, gh: gh, issuer: issuer, apt: aptKey(t), logs: logs}
	snap := *s.Store.Get()
	snap.Registry = reg
	snap.AptKeys = map[string]*openpgp.Entity{"apt-signing-key": f.apt}
	s.Store.Set(&snap)
	s.Now = func() time.Time { return now }
	s.Workload = &workload.Verifier{Audience: publicURL, Now: time.Now, Started: time.Now().Add(-time.Minute)}
	return f
}

// claims are those of the release job of the push to main that cut the tag.
func (f *actionsSignFixture) claims() jwt.MapClaims {
	f.jti++
	n := time.Now()
	return jwt.MapClaims{
		"iss": registry.GitHubActionsIssuerURL, "sub": releaseSub, "aud": publicURL,
		"iat": n.Unix(), "exp": n.Add(5 * time.Minute).Unix(), "jti": fmt.Sprintf("jti-%d", f.jti),
		"repository": "Les-Sherpas/overlord", "repository_owner_id": "80389571",
		"ref": "refs/heads/main", "ref_type": "branch", "sha": releaseSHA, "event_name": "push",
		"job_workflow_ref": releaseWorkflow + "@refs/heads/main", "run_id": "4242", "environment": "release",
	}
}

func (f *actionsSignFixture) token(t *testing.T, c jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(f.issuer)
	if err != nil {
		t.Fatal(err)
	}
	return "Bearer " + s
}

func (f *actionsSignFixture) sign(auth string, body map[string]any) *httptest.ResponseRecorder {
	if _, ok := body["key"]; !ok {
		body["key"] = "apt-signing-key"
	}
	if _, ok := body["release"]; !ok {
		body["release"] = []byte(overlordRelease)
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/v1/apt/sign", strings.NewReader(string(b)))
	req.RemoteAddr = "10.42.0.9:51000"
	req.Header.Set("Authorization", auth)
	rec := httptest.NewRecorder()
	f.s.PublicHandler().ServeHTTP(rec, req)
	return rec
}

// The release job signs overlord's Release on the public listener: the repository and
// commit come from its token, the tag from the request, and GitHub is asked whether that
// tag of that repository points at that commit on protected main.
func TestPublicAptSignFromGitHubActions(t *testing.T) {
	f := setupActionsSign(t)
	logs := f.logs
	rec := f.sign(f.token(t, f.claims()), map[string]any{"tag": "v1.2.3"})
	if rec.Code != 200 {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	block, _ := clearsign.Decode([]byte(out["inrelease"]))
	if block == nil {
		t.Fatal("no clearsigned InRelease")
	}
	if _, err := block.VerifySignature(openpgp.EntityList{f.apt}, &packet.Config{Time: func() time.Time { return now }}); err != nil {
		t.Fatalf("InRelease: %v", err)
	}
	if want := []string{"overlord", "v1.2.3", releaseSHA}; !slices.Equal(f.gh.releaseArgs, want) {
		t.Fatalf("verified release %v, want %v", f.gh.releaseArgs, want)
	}
	if out["repo"] != "overlord" || out["tag"] != "v1.2.3" || out["commit"] != releaseSHA || out["suite"] != "overlord" {
		t.Fatalf("answer = %v", out)
	}
	var e struct {
		Event, Client, Listener, Auth, Subject string
		Scope                                  map[string]string
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &e); err != nil {
		t.Fatal(err)
	}
	if e.Event != "grant" || e.Client != "overlord-release" || e.Listener != "public" || e.Subject != releaseSub ||
		e.Scope["repo"] != "overlord" || e.Scope["commit"] != releaseSHA || e.Scope["run_id"] != "4242" ||
		e.Scope["workflow"] != releaseWorkflow+"@refs/heads/main" || e.Scope["fingerprint"] == "" {
		t.Fatalf("audit = %+v", e)
	}
	if strings.Contains(logs.String(), "BEGIN PGP") || strings.Contains(logs.String(), "eyJ") {
		t.Fatal("the audit log holds signature material or a token")
	}

	// A workflow_dispatch on the tag: the tag comes from the token's ref.
	onTag := f.claims()
	onTag["ref"], onTag["ref_type"], onTag["event_name"] = "refs/tags/v1.2.4", "tag", "workflow_dispatch"
	onTag["job_workflow_ref"] = releaseWorkflow + "@refs/tags/v1.2.4"
	if rec := f.sign(f.token(t, onTag), map[string]any{}); rec.Code != 200 {
		t.Fatalf("tag run: %d %s", rec.Code, rec.Body)
	}
	if want := []string{"overlord", "v1.2.4", releaseSHA}; !slices.Equal(f.gh.releaseArgs, want) {
		t.Fatalf("verified release %v, want %v", f.gh.releaseArgs, want)
	}
}

func TestPublicAptSignRefusals(t *testing.T) {
	edit := func(f *actionsSignFixture, change func(jwt.MapClaims)) jwt.MapClaims {
		c := f.claims()
		change(c)
		return c
	}
	cases := map[string]struct {
		claims func(*actionsSignFixture) jwt.MapClaims
		body   map[string]any
		status int
		reason string
	}{
		"wrong subject: a branch job outside the environment": {
			func(f *actionsSignFixture) jwt.MapClaims {
				return edit(f, func(c jwt.MapClaims) { c["sub"] = "repo:Les-Sherpas@80389571/overlord@1494274056:ref:refs/heads/main" })
			},
			map[string]any{"tag": "v1.2.3"}, 401, "no workload federates",
		},
		"wrong repo: another repository's release environment": {
			func(f *actionsSignFixture) jwt.MapClaims {
				return edit(f, func(c jwt.MapClaims) {
					c["sub"], c["repository"] = "repo:Les-Sherpas@80389571/mimic@1493000000:environment:release", "Les-Sherpas/mimic"
					c["job_workflow_ref"] = "Les-Sherpas/mimic/.github/workflows/release.yml@refs/heads/main"
				})
			},
			map[string]any{"tag": "v1.2.3"}, 401, "no workload federates",
		},
		"wrong repo: a fork's owner": {
			func(f *actionsSignFixture) jwt.MapClaims {
				return edit(f, func(c jwt.MapClaims) { c["repository_owner_id"] = "1" })
			},
			map[string]any{"tag": "v1.2.3"}, 401, "no workload federates",
		},
		"another workflow file": {
			func(f *actionsSignFixture) jwt.MapClaims {
				return edit(f, func(c jwt.MapClaims) {
					c["job_workflow_ref"] = "Les-Sherpas/overlord/.github/workflows/pr.yml@refs/heads/main"
				})
			},
			map[string]any{"tag": "v1.2.3"}, 401, "no workload federates",
		},
		"a pull request's token": {
			func(f *actionsSignFixture) jwt.MapClaims {
				return edit(f, func(c jwt.MapClaims) {
					c["event_name"], c["ref"] = "pull_request", "refs/pull/7/merge"
					c["job_workflow_ref"] = releaseWorkflow + "@refs/pull/7/merge"
				})
			},
			map[string]any{"tag": "v1.2.3"}, 403, "pull request's job",
		},
		"the request names another repository": {
			func(f *actionsSignFixture) jwt.MapClaims { return f.claims() },
			map[string]any{"tag": "v1.2.3", "repo": "mimic"}, 403, "come from the token",
		},
		"the request names another commit": {
			func(f *actionsSignFixture) jwt.MapClaims { return f.claims() },
			map[string]any{"tag": "v1.2.3", "commit": aptCommit}, 403, "come from the token",
		},
		"the request names another tag than the run's": {
			func(f *actionsSignFixture) jwt.MapClaims {
				return edit(f, func(c jwt.MapClaims) {
					c["ref"], c["job_workflow_ref"] = "refs/tags/v1.2.4", releaseWorkflow+"@refs/tags/v1.2.4"
				})
			},
			map[string]any{"tag": "v9.9.9"}, 403, "the token's run is of tag v1.2.4",
		},
		"a branch run naming no tag": {
			func(f *actionsSignFixture) jwt.MapClaims { return f.claims() },
			map[string]any{}, 400, "repo, tag and commit",
		},
		"another suite": {
			func(f *actionsSignFixture) jwt.MapClaims { return f.claims() },
			map[string]any{"tag": "v1.2.3", "release": []byte("Suite: mimic\n")}, 403, "may not sign suite",
		},
		"a step-up": {
			func(f *actionsSignFixture) jwt.MapClaims { return f.claims() },
			nil, 403, "a step-up is for an operator",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := setupActionsSign(t)
			auth := f.token(t, tc.claims(f))
			var rec *httptest.ResponseRecorder
			if tc.body == nil {
				b, _ := json.Marshal(map[string]any{"key": "apt-signing-key", "release": []byte(overlordRelease), "tag": "v1.2.3"})
				req := httptest.NewRequest("POST", "/v1/apt/sign", strings.NewReader(string(b)))
				req.Header.Set("Authorization", auth)
				req.Header.Set(stepup.HeaderNonce, "x")
				rec = httptest.NewRecorder()
				f.s.PublicHandler().ServeHTTP(rec, req)
			} else {
				rec = f.sign(auth, tc.body)
			}
			if rec.Code != tc.status || strings.Contains(rec.Body.String(), "BEGIN PGP") {
				t.Fatalf("%d %s, want %d", rec.Code, rec.Body, tc.status)
			}
			if f.gh.releaseArgs != nil {
				t.Fatalf("GitHub was asked about %v", f.gh.releaseArgs)
			}
			if !strings.Contains(f.logs.String(), tc.reason) {
				t.Fatalf("audit lacks %q: %s", tc.reason, f.logs)
			}
		})
	}
}

// A tag that does not point at the token's commit, or whose commit is not on protected
// main, is never signed; and a token signs once, so a replayed proof is refused.
func TestPublicAptSignReleaseChecks(t *testing.T) {
	f := setupActionsSign(t)
	f.gh.releaseErr = &github.ReleaseRefusal{Reason: "commit of tag v1.2.3 is not on main"}
	if rec := f.sign(f.token(t, f.claims()), map[string]any{"tag": "v1.2.3"}); rec.Code != 403 || strings.Contains(rec.Body.String(), "BEGIN PGP") {
		t.Fatalf("tag not on main: %d %s", rec.Code, rec.Body)
	}
	if want := []string{"overlord", "v1.2.3", releaseSHA}; !slices.Equal(f.gh.releaseArgs, want) {
		t.Fatalf("verified release %v, want %v", f.gh.releaseArgs, want)
	}
	f.gh.releaseErr = nil

	auth := f.token(t, f.claims())
	// A request refused for its suite keeps the token: it is spent only on a release check.
	if rec := f.sign(auth, map[string]any{"tag": "v1.2.3", "release": []byte("Suite: mimic\n")}); rec.Code != 403 {
		t.Fatalf("another suite: %d %s", rec.Code, rec.Body)
	}
	if rec := f.sign(auth, map[string]any{"tag": "v1.2.3"}); rec.Code != 200 {
		t.Fatalf("first use: %d %s", rec.Code, rec.Body)
	}
	f.gh.releaseArgs = nil
	if rec := f.sign(auth, map[string]any{"tag": "v1.2.3"}); rec.Code != 403 || f.gh.releaseArgs != nil {
		t.Fatalf("replayed proof: %d %s, GitHub asked %v", rec.Code, rec.Body, f.gh.releaseArgs)
	}
}

// A CI handle signs on the tailnet only (TestAptSign); the public listener refuses it.
func TestPublicAptSignRefusesACIHandle(t *testing.T) {
	f := setupActionsSign(t)
	snap := *f.s.Store.Get()
	snap.Handles = map[string]string{material.HashHandle("bh_mimic"): "mimic"}
	f.s.Store.Set(&snap)
	if rec := f.sign("Bearer bh_mimic", map[string]any{"tag": "v1.2.3"}); rec.Code != 401 || f.gh.releaseArgs != nil {
		t.Fatalf("a CI handle on the public listener: %d %s", rec.Code, rec.Body)
	}
}
