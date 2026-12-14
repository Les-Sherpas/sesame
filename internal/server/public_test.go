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

// auditLines parses the audit lines logged since the buffer was last reset.
func auditLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("%v in %q", err, l)
		}
		out = append(out, m)
	}
	return out
}

// Every refusal the verifier makes answers the same 401 body; why is in the audit line
// only. A valid token no workload claims is refused alike, so it learns no workload
// name. After authentication, a refusal names what the workload itself asked for.
func TestPublicRefusals(t *testing.T) {
	f := setupPublic(t)
	const generic = `{"error":"unauthorized"}` + "\n"
	cases := []struct {
		name, method, path, auth string
		status                   int
		body, reason             string
	}{
		{"a CI handle", "GET", "/v1/secret/github-packages-read", "Bearer bh_omp", 401, generic, "malformed token"},
		{"no proof", "GET", "/v1/secret/github-packages-read", "", 401, generic, "present a workload proof"},
		{"unknown issuer", "GET", "/v1/secret/github-packages-read", "Bearer " + jwtWithIss(t, "mac-build-2"), 401, generic, "neither a registered issuer nor a workload with a key"},
		{"unfederated subject", "GET", "/v1/secret/github-packages-read", f.saToken(t, "system:serviceaccount:default:default"), 401, generic, "no workload federates subject"},
		{"a bad signed request", "POST", "/v1/aws/creds", workload.AWSScheme + " !!!", 401, generic, "not base64url"},
		{"no grant", "GET", "/v1/secret/github-packages-read", f.assertion(t, "j1"), 403, "", "mac-build"},
		{"github token without grant", "POST", "/v1/github/token", f.saToken(t, updaterSA), 400, "", "bad request"},
		{"the registry view", "GET", "/v1/registry", f.saToken(t, updaterSA), 404, "", "Not Found"},
		{"the UI", "GET", "/ui/", "", 404, "", "Not Found"},
		{"the root", "GET", "/", "", 404, "", "Not Found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.logs.Reset()
			rec := publicDo(f.s, tc.method, tc.path, tc.auth)
			if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%d %s, want %d with no-store", rec.Code, rec.Body, tc.status)
			}
			if tc.body != "" && rec.Body.String() != tc.body {
				t.Fatalf("body %q, want %q", rec.Body, tc.body)
			}
			lines := auditLines(t, f.logs)
			if len(lines) != 1 {
				t.Fatalf("audit lines = %d, want one per request: %s", len(lines), f.logs)
			}
			reason, _ := lines[0]["reason"].(string)
			if !strings.Contains(reason, tc.reason) || lines[0]["status"] != float64(tc.status) || lines[0]["listener"] != "public" {
				t.Fatalf("audit = %v, want reason %q, status %d, listener public", lines[0], tc.reason, tc.status)
			}
		})
	}
}

// jwtWithIss is an unsigned-looking token whose iss names no issuer: the verifier reads
// iss before any signature, so the signature need not verify.
func jwtWithIss(t *testing.T, iss string) string {
	t.Helper()
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": iss}).SignedString([]byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPublicWhoami(t *testing.T) {
	f := setupPublic(t)
	var out map[string]string
	rec := publicDo(f.s, "GET", "/v1/whoami", f.assertion(t, "j2"))
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if out["client"] != "mac-build" || out["auth"] != "assertion" || out["subject"] != "mac-build" {
		t.Fatalf("whoami = %v", out)
	}
	f.logs.Reset()
	rec = publicDo(f.s, "GET", "/v1/whoami", f.saToken(t, "system:serviceaccount:default:default"))
	if rec.Code != 401 || rec.Body.String() != `{"error":"unauthorized"}`+"\n" {
		t.Fatalf("refused whoami: %d %s", rec.Code, rec.Body)
	}
	line := auditLines(t, f.logs)[0]
	if reason, _ := line["reason"].(string); line["event"] != "whoami" || line["status"] != float64(401) || !strings.Contains(reason, "no workload federates") {
		t.Fatalf("refused whoami audit = %v", line)
	}
}

// Every event of the public listener carries listener public; the tailnet's carry none.
func TestAuditListener(t *testing.T) {
	f := setupPublic(t)
	publicDo(f.s, "GET", "/v1/secret/github-packages-read", f.saToken(t, updaterSA))
	publicDo(f.s, "GET", "/v1/whoami", f.assertion(t, "j3"))
	publicDo(f.s, "GET", "/v1/secret/github-packages-read", "")
	publicDo(f.s, "GET", "/nope", "")
	for _, l := range auditLines(t, f.logs) {
		if l["listener"] != "public" {
			t.Fatalf("public event without listener: %v", l)
		}
	}
	f.logs.Reset()
	do(f.s, "GET", "/v1/secret/github-packages-read", woodpecker, "bh_omp", "")
	do(f.s, "GET", "/nope", woodpecker, "", "")
	for _, l := range auditLines(t, f.logs) {
		if _, ok := l["listener"]; ok {
			t.Fatalf("tailnet event with a listener: %v", l)
		}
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
