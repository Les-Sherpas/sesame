package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/ssh"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/client"
	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/stepup"
)

var now = time.Date(2027, 6, 15, 9, 30, 0, 0, time.UTC)

type keySigner struct{ s ssh.Signer }

func (k keySigner) Sign(msg []byte) (*ssh.Signature, error) { return k.s.Sign(rand.Reader, msg) }

func newStepUpKey(t *testing.T) (keySigner, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return keySigner{s}, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

// p2Setup serves a registry whose operator has a daily scope and a break_glass entry,
// and a CI client that may sign the mimic suite.
func p2Setup(t *testing.T, stepUpKey string, apt *openpgp.Entity) (*Server, *fakeGitHub, *fakeAWS, *bytes.Buffer) {
	t.Helper()
	s, gh, aw, logs := setup(t)
	reg, err := registry.Parse([]byte(`
static_secrets:
  - { name: apt-signing-key, kind: gpg-key, owner: loup-peluso, rotate_by: 2027-12-01 }
  - { name: github-packages-read, kind: github-pat-classic, scopes: [read:packages], owner: loup-peluso, rotate_by: 2027-12-01 }
aws_roles:
  - { name: apt-publisher, max_session_seconds: 1800 }
  - { name: ecr-push }
clients:
  - name: mimic
    kind: ci-repo
    handle_events: [tag]
    allow:
      - apt_sign: { key: apt-signing-key, suites: [mimic] }
      - aws: { role: apt-publisher }
  - name: loup
    kind: operator
    headscale_login: loup
    node_keys: ["` + laptopKey + `"]
    allow:
      - github: { repo: "*", permissions: { contents: read } }
      - aws: { role: apt-publisher }
    break_glass:
      step_up_keys: ["` + stepUpKey + `"]
      allow:
        - github: { repo: "*", permissions: { contents: write } }
        - aws: { role: "*" }
        - static: { name: "*" }
  - name: anna
    kind: operator
    headscale_login: anna
    role: reader
    allow:
      - github: { repo: sesame, permissions: { issues: read } }
`))
	if err != nil {
		t.Fatal(err)
	}
	snap := *s.Store.Get()
	snap.Registry = reg
	snap.Handles = map[string]string{material.HashHandle("bh_mimic"): "mimic"}
	snap.AptKeys = map[string]*openpgp.Entity{}
	if apt != nil {
		snap.AptKeys["apt-signing-key"] = apt
	}
	s.Store.Set(&snap)
	s.Now = func() time.Time { return now }
	s.StepUp = &stepup.Verifier{Now: s.Now}
	return s, gh, aw, logs
}

func lastEvent(t *testing.T, logs *bytes.Buffer) audit.Event {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	var e audit.Event
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &e); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestBreakGlassStepUp(t *testing.T) {
	signer, pub := newStepUpKey(t)
	other, _ := newStepUpKey(t)
	s, gh, _, logs := p2Setup(t, pub, nil)
	write := `{"repo":"sherpas-api","permissions":{"contents":"write"}}`

	send := func(sign stepup.Signer, at time.Time, signedBody, sentBody string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/v1/github/token", strings.NewReader(sentBody))
		req.RemoteAddr = laptop
		if sign != nil {
			if err := stepup.Sign(req, []byte(signedBody), sign, at); err != nil {
				t.Fatal(err)
			}
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	// The daily scope reads everything and writes nothing.
	if rec := send(nil, now, "", `{"repo":"sherpas-api","permissions":{"contents":"read"}}`); rec.Code != 200 {
		t.Fatalf("daily read: %d %s", rec.Code, rec.Body)
	}
	rec := send(nil, now, "", write)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "--break-glass") {
		t.Fatalf("daily write: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "POST", "/v1/aws/creds", laptop, "", `{"role":"ecr-push"}`); rec.Code != 403 {
		t.Fatalf("daily wildcard role: %d", rec.Code)
	}

	// A verified step-up adds break_glass.allow, and the audit line names the key.
	gh.repo = ""
	req := httptest.NewRequest("POST", "/v1/github/token", strings.NewReader(write))
	req.RemoteAddr = laptop
	if err := stepup.Sign(req, []byte(write), signer, now); err != nil {
		t.Fatal(err)
	}
	replay := req.Header.Clone()
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || gh.repo != "sherpas-api" {
		t.Fatalf("break-glass write: %d %s", rec.Code, rec.Body)
	}
	if e := lastEvent(t, logs); e.Event != "grant" || e.StepUp != ssh.FingerprintSHA256(signer.s.PublicKey()) {
		t.Fatalf("audit = %+v", e)
	}

	// The same signed request again is a replay.
	req = httptest.NewRequest("POST", "/v1/github/token", strings.NewReader(write))
	req.RemoteAddr, req.Header = laptop, replay
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "nonce already used") {
		t.Fatalf("replay: %d %s", rec.Code, rec.Body)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"another key":          send(other, now, write, write),
		"body changed":         send(signer, now, `{"repo":"x","permissions":{"contents":"read"}}`, write),
		"two minutes old":      send(signer, now.Add(-2*time.Minute), write, write),
		"two minutes in front": send(signer, now.Add(2*time.Minute), write, write),
	} {
		if rec.Code != 403 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}

	// A CI client cannot step up.
	req = httptest.NewRequest("POST", "/v1/aws/creds", strings.NewReader(`{"role":"apt-publisher"}`))
	req.RemoteAddr = woodpecker
	req.Header.Set("Authorization", "Bearer bh_mimic")
	stepup.Sign(req, []byte(`{"role":"apt-publisher"}`), signer, now)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("CI step-up: %d %s", rec.Code, rec.Body)
	}
}

func aptKey(t *testing.T) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("apt", "", "apt@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

const aptCommit = "0123456789abcdef0123456789abcdef01234567"

func aptBody(key, release string) string {
	b, _ := json.Marshal(map[string]any{"key": key, "release": []byte(release), "tag": "proxyd-v1.2.3", "commit": aptCommit})
	return string(b)
}

func TestAptSign(t *testing.T) {
	key := aptKey(t)
	_, pub := newStepUpKey(t)
	s, gh, _, logs := p2Setup(t, pub, key)
	release := "Origin: apt.sherpas.com\nSuite: mimic\nCodename: mimic\nComponents: main\n"
	rec := do(s, "POST", "/v1/apt/sign", woodpecker, "bh_mimic", aptBody("apt-signing-key", release))
	if rec.Code != 200 {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	var out struct{ InRelease, ReleaseGPG, Fingerprint, Suite string }
	if err := json.Unmarshal(rec.Body.Bytes(), &struct {
		InRelease   *string `json:"inrelease"`
		ReleaseGPG  *string `json:"release_gpg"`
		Fingerprint *string `json:"fingerprint"`
		Suite       *string `json:"suite"`
	}{&out.InRelease, &out.ReleaseGPG, &out.Fingerprint, &out.Suite}); err != nil {
		t.Fatal(err)
	}
	ring := openpgp.EntityList{key}
	block, _ := clearsign.Decode([]byte(out.InRelease))
	if block == nil {
		t.Fatal("no clearsigned InRelease")
	}
	if _, err := block.VerifySignature(ring, &packet.Config{Time: func() time.Time { return now }}); err != nil {
		t.Fatalf("InRelease: %v", err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(ring, strings.NewReader(release), strings.NewReader(out.ReleaseGPG), &packet.Config{Time: func() time.Time { return now }}); err != nil {
		t.Fatalf("Release.gpg: %v", err)
	}
	if out.Suite != "mimic" || len(out.Fingerprint) != 40 {
		t.Fatalf("suite %q fingerprint %q", out.Suite, out.Fingerprint)
	}
	e := lastEvent(t, logs)
	if e.Event != "grant" || e.Engine != "apt_sign" || e.Target != "apt-signing-key" || e.Scope["suite"] != "mimic" || len(e.Scope["release_sha256"]) != 64 {
		t.Fatalf("audit = %+v", e)
	}
	if strings.Contains(logs.String(), "BEGIN PGP") {
		t.Fatal("the audit log holds signature material")
	}
	if want := []string{"mimic", "proxyd-v1.2.3", aptCommit}; !slices.Equal(gh.releaseArgs, want) {
		t.Fatalf("verified release %v, want %v", gh.releaseArgs, want)
	}
	if e.Scope["repo"] != "mimic" || e.Scope["tag"] != "proxyd-v1.2.3" || e.Scope["commit"] != aptCommit || e.Scope["fingerprint"] == "" {
		t.Fatalf("audit scope lacks the release: %+v", e.Scope)
	}

	cases := map[string]struct {
		body   string
		status int
	}{
		"another suite":               {aptBody("apt-signing-key", "Suite: overlord\n"), 403},
		"suite allowed, codename not": {aptBody("apt-signing-key", "Suite: mimic\nCodename: overlord\n"), 403},
		"no suite":                    {aptBody("apt-signing-key", "Origin: x\n"), 400},
		"another key":                 {aptBody("other-key", release), 403},
		"release not base64":          {`{"key":"apt-signing-key","release":"not base64!"}`, 400},
	}
	for name, tc := range cases {
		if rec := do(s, "POST", "/v1/apt/sign", woodpecker, "bh_mimic", tc.body); rec.Code != tc.status {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	// A release GitHub does not vouch for is never signed, and is audited as a refusal.
	gh.releaseErr = &github.ReleaseRefusal{Reason: "commit is not on main"}
	if rec := do(s, "POST", "/v1/apt/sign", woodpecker, "bh_mimic", aptBody("apt-signing-key", release)); rec.Code != 403 || strings.Contains(rec.Body.String(), "BEGIN PGP") {
		t.Fatalf("unverified release: %d %s", rec.Code, rec.Body)
	}
	if e := lastEvent(t, logs); e.Event != "deny" || e.Scope["commit"] != aptCommit {
		t.Fatalf("audit = %+v", e)
	}
	gh.releaseErr = errors.New("github down")
	if rec := do(s, "POST", "/v1/apt/sign", woodpecker, "bh_mimic", aptBody("apt-signing-key", release)); rec.Code != 502 {
		t.Fatalf("github down: %d %s", rec.Code, rec.Body)
	}
	gh.releaseErr = nil
	// Another repository's release, and a request naming no release.
	other, _ := json.Marshal(map[string]any{"key": "apt-signing-key", "release": []byte(release), "repo": "overlord", "tag": "v1.0.0", "commit": aptCommit})
	if rec := do(s, "POST", "/v1/apt/sign", woodpecker, "bh_mimic", string(other)); rec.Code != 403 {
		t.Fatalf("foreign repo: %d %s", rec.Code, rec.Body)
	}
	bare, _ := json.Marshal(map[string]any{"key": "apt-signing-key", "release": []byte(release)})
	if rec := do(s, "POST", "/v1/apt/sign", woodpecker, "bh_mimic", string(bare)); rec.Code != 400 {
		t.Fatalf("no release named: %d %s", rec.Code, rec.Body)
	}
	// The static stays unvended: apt_sign is no static grant.
	if rec := do(s, "GET", "/v1/secret/apt-signing-key", woodpecker, "bh_mimic", ""); rec.Code != 403 {
		t.Fatalf("static vended: %d", rec.Code)
	}
	// Key not loaded.
	s2, _, _, _ := p2Setup(t, pub, nil)
	if rec := do(s2, "POST", "/v1/apt/sign", woodpecker, "bh_mimic", aptBody("apt-signing-key", release)); rec.Code != 503 {
		t.Fatalf("no key: %d %s", rec.Code, rec.Body)
	}
}

func TestRateLimit(t *testing.T) {
	_, pub := newStepUpKey(t)
	s, _, _, _ := p2Setup(t, pub, nil)
	s.Limits = &RateLimits{Every: time.Hour, Burst: 2}
	for i, want := range []int{200, 200, 429} {
		if rec := do(s, "POST", "/v1/aws/creds", woodpecker, "bh_mimic", `{"role":"apt-publisher"}`); rec.Code != want {
			t.Fatalf("request %d: %d, want %d", i, rec.Code, want)
		}
	}
	// Another client has its own bucket; a refused request costs nothing.
	if rec := do(s, "POST", "/v1/aws/creds", laptop, "", `{"role":"apt-publisher"}`); rec.Code != 200 {
		t.Fatalf("other client: %d", rec.Code)
	}
	now = now.Add(time.Hour)
	defer func() { now = now.Add(-time.Hour) }()
	if rec := do(s, "POST", "/v1/aws/creds", woodpecker, "bh_mimic", `{"role":"apt-publisher"}`); rec.Code != 200 {
		t.Fatalf("after refill: %d", rec.Code)
	}
}

func TestDurationRefusedNotClamped(t *testing.T) {
	_, pub := newStepUpKey(t)
	s, _, aw, _ := p2Setup(t, pub, nil)
	for _, d := range []int{100, 899, 1801} {
		body, _ := json.Marshal(map[string]any{"role": "apt-publisher", "duration_seconds": d})
		if rec := do(s, "POST", "/v1/aws/creds", woodpecker, "bh_mimic", string(body)); rec.Code != 400 || aw.role != "" {
			t.Fatalf("duration %d: %d %s, assumed %q", d, rec.Code, rec.Body, aw.role)
		}
	}
}

// Upstream errors go to the audit line, not to the caller (CODE-10).
func TestUpstreamErrorsAreGeneric(t *testing.T) {
	s, gh, aw, logs := setup(t)
	gh.err = errors.New("github POST /app/installations/190870816/access_tokens: HTTP 422: nope")
	aw.err = errors.New("sts AssumeRole: arn:aws:iam::226016658082:user/sesame is not authorized")
	for path, body := range map[string]string{
		"/v1/github/token": `{"repo":"homebrew-tap","permissions":{"contents":"write"}}`,
		"/v1/aws/creds":    `{"role":"apt-publisher"}`,
	} {
		rec := do(s, "POST", path, woodpecker, "bh_omp", body)
		id := rec.Header().Get(RequestIDHeader)
		if rec.Code != 502 || strings.Contains(rec.Body.String(), "190870816") || strings.Contains(rec.Body.String(), "226016658082") || !strings.Contains(rec.Body.String(), id) || len(id) != 16 {
			t.Fatalf("%s: %d %s (request %s)", path, rec.Code, rec.Body, id)
		}
		e := lastEvent(t, logs)
		if e.Request != id || e.Event != "error" || e.Status != 502 || !strings.Contains(e.Reason, "HTTP 422") && !strings.Contains(e.Reason, "not authorized") {
			t.Fatalf("%s audit = %+v", path, e)
		}
	}
}

func TestGrantForensics(t *testing.T) {
	s, _, _, logs := setup(t)
	rec := do(s, "POST", "/v1/github/token", woodpecker, "bh_omp", `{"repo":"homebrew-tap","permissions":{"contents":"write"}}`)
	e := lastEvent(t, logs)
	if e.Request != rec.Header().Get(RequestIDHeader) || e.ExpiresAt == nil || len(e.TokenSHA256) != 16 || e.Seq == 0 {
		t.Fatalf("github grant audit = %+v", e)
	}
	do(s, "POST", "/v1/aws/creds", woodpecker, "bh_omp", `{"role":"apt-publisher"}`)
	if e := lastEvent(t, logs); e.DurationSeconds != 3600 || e.ExpiresAt == nil {
		t.Fatalf("aws grant audit = %+v", e)
	}
}

// The CLI's client and the broker agree on what a step-up signs, and on the apt
// signing exchange.
func TestClientRoundTrip(t *testing.T) {
	signer, pub := newStepUpKey(t)
	s, gh, _, _ := p2Setup(t, pub, aptKey(t))
	h := s.Handler()
	var from string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = from
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()

	from = laptop
	c := &client.Client{BaseURL: srv.URL, HTTP: srv.Client(), StepUp: signer}
	s.StepUp.Now = time.Now // the client signs with the real clock
	if _, err := c.GitHubToken(context.Background(), "sherpas-api", map[string]string{"contents": "write"}); err != nil || gh.repo != "sherpas-api" {
		t.Fatalf("break-glass mint: %v", err)
	}
	if sec, err := c.Secret(context.Background(), "github-packages-read"); err != nil || sec.Value != "PAT_SECRET" {
		t.Fatalf("break-glass GET (empty body): %v", err)
	}

	from = woodpecker
	ci := &client.Client{BaseURL: srv.URL, HTTP: srv.Client(), Handle: "bh_mimic"}
	sig, err := ci.AptSign(context.Background(), "apt-signing-key", "", "v1.2.3", strings.Repeat("a", 40), []byte("Suite: mimic\n"))
	if err != nil || !strings.HasPrefix(sig.InRelease, "-----BEGIN PGP SIGNED MESSAGE-----") || sig.Suite != "mimic" {
		t.Fatalf("apt sign: %+v, %v", sig, err)
	}
}

// fixedStepUpKey keeps the break-glass golden file stable; its private half was discarded.
const fixedStepUpKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFPQr9jdOOIK0dH0qI/uT+OllgmonOnbSQpKeTviUHH5ZyRdxKmnUIMJPCI9J6FfSW1JlM5I61cLnWKluN+q9WQ= loup@secure-enclave"

// The registry view shows apt_sign grants and break_glass entries, and step-up keys only
// as fingerprints; the web UI parses the golden file (web/src/api/contract.test.ts).
func TestGoldenBreakGlassRegistry(t *testing.T) {
	s, _, _, _ := p2Setup(t, fixedStepUpKey, nil)
	rec := do(s, http.MethodGet, "/v1/registry", laptop, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "AAAAE2VjZHNh") {
		t.Errorf("registry view carries a raw step-up key: %s", rec.Body)
	}
	var v registryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Clients {
		if c.Name == "anna" {
			// The role's grant comes first and is marked; the entry's own is not.
			if c.Role != "reader" || len(c.Allow) != 2 || !c.Allow[0].FromRole || c.Allow[0].Repo != "*" || c.Allow[1].FromRole {
				t.Errorf("anna: %+v", c)
			}
			continue
		}
		if c.Name != "loup" {
			continue
		}
		if c.Role != "" {
			t.Errorf("loup has no role: %q", c.Role)
		}
		if !slices.Equal(c.StepUpKeys, []string{"SHA256:4Fd3bwAMeDippXQWBFd6Da+MPQl5Fa4AeaEzrPNYrZk"}) {
			t.Errorf("step-up keys: %v", c.StepUpKeys)
		}
		var glass int
		for _, g := range c.Allow {
			if g.BreakGlass {
				glass++
			}
		}
		if len(c.Allow) != 5 || glass != 3 {
			t.Errorf("loup allow: %+v", c.Allow)
		}
	}
	golden(t, "registry-break-glass.json", rec.Body)
}
