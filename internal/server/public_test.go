package server

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/workload"
)

const (
	publicURL = "https://sesame.sherpas.com"
	k3sIssuer = "https://kubernetes.default.svc.cluster.local"
	updaterSA = "system:serviceaccount:argocd-image-updater:argocd-image-updater"
)

type publicFixture struct {
	s       *Server
	issuer  *rsa.PrivateKey
	machine ed25519.PrivateKey
	logs    *bytes.Buffer
}

// setupPublic is setup with a k3s issuer whose key the test holds and two workloads:
// image-updater (a k3s service account) and mac-build (an Ed25519 key). oh-my-pi keeps
// its CI handle bh_omp.
func setupPublic(t *testing.T) *publicFixture {
	t.Helper()
	s, _, _, logs := setup(t)
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, machine, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Parse([]byte(`
issuers:
  - { name: k3s, url: "` + k3sIssuer + `", jwks: '` + jwkstest.JSON(map[string]crypto.PublicKey{"k1": &issuer.PublicKey}) + `' }
static_secrets:
  - { name: github-packages-read, kind: github-pat-classic, scopes: [read:packages], owner: o, rotate_by: 2027-06-01 }
clients:
  - { name: image-updater, kind: workload, federation: [ { oidc: { issuer: k3s, subject: "` + updaterSA + `" } } ], allow: [ { static: { name: github-packages-read } } ] }
  - { name: mac-build, kind: workload, federation: [ { key: { public_key: "ed25519:` + base64.RawURLEncoding.EncodeToString(pub) + `" } } ], allow: [] }
  - { name: oh-my-pi, kind: ci-repo, handle_events: [tag], allow: [ { static: { name: github-packages-read } } ] }
  - { name: loup, kind: operator, headscale_login: loup, node_keys: ["` + laptopKey + `"], allow: [ { static: { name: "*" } } ] }
`))
	if err != nil {
		t.Fatal(err)
	}
	snap := *s.Store.Get()
	snap.Registry = reg
	s.Store.Set(&snap)
	s.Workload = &workload.Verifier{Audience: publicURL, Now: time.Now, Started: time.Now().Add(-time.Minute)}
	return &publicFixture{s: s, issuer: issuer, machine: machine, logs: logs}
}

func (f *publicFixture) saToken(t *testing.T, sub string) string {
	t.Helper()
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": k3sIssuer, "sub": sub, "aud": []string{publicURL}, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	})
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(f.issuer)
	if err != nil {
		t.Fatal(err)
	}
	return "Bearer " + s
}

func (f *publicFixture) assertion(t *testing.T, jti string) string {
	t.Helper()
	now := time.Now()
	s, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"iss": "mac-build", "sub": "mac-build", "aud": publicURL, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": jti,
	}).SignedString(f.machine)
	if err != nil {
		t.Fatal(err)
	}
	return "Bearer " + s
}

func publicDo(s *Server, method, path, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "10.42.0.9:51000"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(rec, req)
	return rec
}

func TestPublicVendsToAWorkload(t *testing.T) {
	f := setupPublic(t)
	rec := publicDo(f.s, "GET", "/v1/secret/github-packages-read", f.saToken(t, updaterSA))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"value":"PAT_SECRET"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var line map[string]any
	if err := json.Unmarshal(f.logs.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"event": "grant", "engine": "static", "client": "image-updater", "auth": "oidc",
		"issuer": k3sIssuer, "subject": updaterSA, "forwarded_for": "203.0.113.7", "peer": "10.42.0.9:51000"}
	for k, v := range want {
		if line[k] != v {
			t.Fatalf("audit %s = %v, want %v: %s", k, line[k], v, f.logs)
		}
	}
	if strings.Contains(f.logs.String(), "PAT_SECRET") || strings.Contains(f.logs.String(), "eyJ") {
		t.Fatalf("the audit line holds a secret or a token: %s", f.logs)
	}
}

func TestPublicRefusals(t *testing.T) {
	f := setupPublic(t)
	cases := []struct {
		name, method, path, auth string
		status                   int
	}{
		{"a CI handle", "GET", "/v1/secret/github-packages-read", "Bearer bh_omp", 401},
		{"no proof", "GET", "/v1/secret/github-packages-read", "", 401},
		{"unfederated subject", "GET", "/v1/secret/github-packages-read", f.saToken(t, "system:serviceaccount:default:default"), 403},
		{"no grant", "GET", "/v1/secret/github-packages-read", f.assertion(t, "j1"), 403},
		{"github token without grant", "POST", "/v1/github/token", f.saToken(t, updaterSA), 400},
		{"the registry view", "GET", "/v1/registry", f.saToken(t, updaterSA), 404},
		{"the UI", "GET", "/ui/", "", 404},
		{"the root", "GET", "/", "", 404},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := publicDo(f.s, tc.method, tc.path, tc.auth)
			if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%d %s, want %d with no-store", rec.Code, rec.Body, tc.status)
			}
		})
	}
	if n := strings.Count(f.logs.String(), "\n"); n != len(cases) {
		t.Fatalf("audit lines = %d, want one per request: %s", n, f.logs)
	}
}

func TestPublicWhoami(t *testing.T) {
	f := setupPublic(t)
	var out map[string]string
	rec := publicDo(f.s, "GET", "/v1/whoami", f.assertion(t, "j2"))
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if out["client"] != "mac-build" || out["auth"] != "assertion" || out["subject"] != "mac-build" || out["denied"] != "" {
		t.Fatalf("whoami = %v", out)
	}
	rec = publicDo(f.s, "GET", "/v1/whoami", "Bearer bh_omp")
	out = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 || out["denied"] == "" || out["client"] != "" {
		t.Fatalf("denied whoami: %d %s", rec.Code, rec.Body)
	}
}

// An internet caller's path and X-Forwarded-For reach the audit log cut to 256 bytes,
// on an unknown route and on a refused credential request alike.
func TestPublicAuditClipsCallerInput(t *testing.T) {
	f := setupPublic(t)
	long := strings.Repeat("a", 10<<10)
	for _, path := range []string{"/nope/" + long, "/v1/secret/" + long} {
		f.logs.Reset()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("X-Forwarded-For", long)
		f.s.PublicHandler().ServeHTTP(httptest.NewRecorder(), req)
		var line struct {
			Target       string `json:"target"`
			ForwardedFor string `json:"forwarded_for"`
		}
		if err := json.Unmarshal(f.logs.Bytes(), &line); err != nil {
			t.Fatalf("%s: %v in %q", path[:12], err, f.logs.String()[:200])
		}
		if line.Target == "" || len(line.Target) > 260 || len(line.ForwardedFor) != 256+len("…") {
			t.Fatalf("%s: target %d bytes, forwarded_for %d bytes", path[:12], len(line.Target), len(line.ForwardedFor))
		}
	}
}

func TestTailnetDoesNotAdmitAWorkloadProof(t *testing.T) {
	f := setupPublic(t)
	rec := do(f.s, "GET", "/v1/secret/github-packages-read", woodpecker, strings.TrimPrefix(f.saToken(t, updaterSA), "Bearer "), "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("%d %s, want 401", rec.Code, rec.Body)
	}
}
