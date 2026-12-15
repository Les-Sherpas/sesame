package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"github.com/Les-Sherpas/sesame/internal/client"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/stepup"
)

type seen struct {
	auth   string
	body   map[string]any
	stepUp string
}

func broker(t *testing.T, s *seen) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.auth = r.Header.Get("Authorization")
		s.stepUp = r.Header.Get(stepup.HeaderSignature)
		s.body = nil
		json.NewDecoder(r.Body).Decode(&s.body)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/github/token":
			w.Write([]byte(`{"token":"ghs_x","expires_at":"2026-12-12T11:00:00Z","repo":"Les-Sherpas/homebrew-tap","permissions":{"contents":"write"}}`))
		case "POST /v1/aws/creds":
			w.Write([]byte(`{"access_key_id":"ASIA","secret_access_key":"s/k+","session_token":"t","expires_at":"2026-12-12T11:00:00Z"}`))
		case "GET /v1/secret/apt-signing-key":
			w.Write([]byte(`{"value":"line1\nline2","rotate_by":"2027-12-01"}`))
		case "GET /v1/secret/forbidden":
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"client oh-my-pi may not get static secret forbidden"}`))
		case "POST /v1/apt/sign":
			if s.body["key"] != "apt-signing-key" {
				w.WriteHeader(403)
				w.Write([]byte(`{"error":"client mimic may not sign suite [x] with other"}`))
				return
			}
			w.Write([]byte(`{"inrelease":"-----BEGIN PGP SIGNED MESSAGE-----\nIN","release_gpg":"-----BEGIN PGP SIGNATURE-----\nDET","fingerprint":"A6D2","suite":"mimic"}`))
		case "GET /v1/whoami":
			if s.auth == "" {
				w.Write([]byte(`{"addr":"a","node":"laptop.","tags":null,"login":"denis","denied":"login \"denis\" is not a registered operator"}`))
				return
			}
			w.Write([]byte(`{"addr":"a","node":"r1.","tags":["tag:woodpecker"],"login":"","client":"oh-my-pi"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func sesame(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, func(k string) string { return env[k] }, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestMint(t *testing.T) {
	var s seen
	env := map[string]string{"SESAME_URL": broker(t, &s).URL, "SESAME_HANDLE": "bh_omp"}
	code, out, errs := sesame(t, env, "mint", "Les-Sherpas/homebrew-tap", "--perm", "contents=write")
	if code != 0 || out != "ghs_x\n" {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
	if s.auth != "Bearer bh_omp" || s.body["repo"] != "homebrew-tap" {
		t.Fatalf("request auth=%q body=%v", s.auth, s.body)
	}
	if perms := s.body["permissions"].(map[string]any); perms["contents"] != "write" || len(perms) != 1 {
		t.Fatalf("perms = %v", perms)
	}
	sesame(t, env, "mint", "oh-my-pi")
	if perms := s.body["permissions"].(map[string]any); perms["contents"] != "read" {
		t.Fatalf("default perms = %v", perms)
	}
	if code, _, _ := sesame(t, env, "mint", "oh-my-pi", "--perm", "contents=admin"); code != 1 {
		t.Fatal("a bad --perm must fail")
	}
	if code, _, _ := sesame(t, env, "mint", "other-org/repo"); code != 1 {
		t.Fatal("a foreign owner must fail")
	}
}

func TestAWS(t *testing.T) {
	var s seen
	env := map[string]string{"SESAME_URL": broker(t, &s).URL}
	_, out, _ := sesame(t, env, "aws", "apt-publisher", "--export")
	want := "export AWS_ACCESS_KEY_ID='ASIA'\nexport AWS_SECRET_ACCESS_KEY='s/k+'\nexport AWS_SESSION_TOKEN='t'\n"
	if out != want {
		t.Fatalf("export = %q", out)
	}
	_, out, _ = sesame(t, env, "aws", "apt-publisher", "--duration", "1200")
	var cp map[string]any
	if err := json.Unmarshal([]byte(out), &cp); err != nil || cp["Version"] != float64(1) || cp["AccessKeyId"] != "ASIA" || cp["Expiration"] != "2026-12-12T11:00:00Z" {
		t.Fatalf("credential_process = %s", out)
	}
	if s.body["duration_seconds"] != float64(1200) || s.body["role"] != "apt-publisher" {
		t.Fatalf("aws request = %v", s.body)
	}
}

func TestAWSExportRefusesAValueOutsideTheSTSAlphabet(t *testing.T) {
	for name, body := range map[string]string{
		"quote in key id":      `{"access_key_id":"x'; touch PWNED; echo '","secret_access_key":"s","session_token":"t"}`,
		"newline in token":     `{"access_key_id":"ASIA","secret_access_key":"s","session_token":"t\nrm -rf ~"}`,
		"command substitution": `{"access_key_id":"ASIA","secret_access_key":"$(id)","session_token":"t"}`,
		"empty secret":         `{"access_key_id":"ASIA","secret_access_key":"","session_token":"t"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Write([]byte(body))
			}))
			t.Cleanup(srv.Close)
			code, out, errs := sesame(t, map[string]string{"SESAME_URL": srv.URL}, "aws", "apt-publisher", "--export")
			if code != 1 || out != "" || !strings.Contains(errs, "refusing") {
				t.Fatalf("code %d out %q err %q", code, out, errs)
			}
		})
	}
}

func TestGetAndErrors(t *testing.T) {
	var s seen
	env := map[string]string{"SESAME_URL": broker(t, &s).URL}
	if _, out, _ := sesame(t, env, "get", "apt-signing-key"); out != "line1\nline2" {
		t.Fatalf("get = %q", out)
	}
	code, _, errs := sesame(t, env, "get", "forbidden")
	if code != 1 || !strings.Contains(errs, "HTTP 403") || !strings.Contains(errs, "may not get static secret forbidden") {
		t.Fatalf("code %d err %q", code, errs)
	}
}

func TestWhoami(t *testing.T) {
	var s seen
	url := broker(t, &s).URL
	code, out, _ := sesame(t, map[string]string{"SESAME_URL": url}, "whoami")
	if code != 1 || !strings.Contains(out, "login:  denis") || !strings.Contains(out, "denied:") {
		t.Fatalf("code %d out %q", code, out)
	}
	code, out, _ = sesame(t, map[string]string{"SESAME_URL": url, "SESAME_HANDLE": "bh"}, "whoami")
	if code != 0 || !strings.Contains(out, "client: oh-my-pi") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestRegistryCommands(t *testing.T) {
	code, out, errs := sesame(t, nil, "registry", "check", "../../internal/registry/testdata/valid.yaml")
	// valid.yaml is today's shape: its operator still holds wildcards without break_glass.
	if code != 0 || !strings.Contains(out, "ok: 1 issuers, 6 clients") || strings.Count(out, "warning: client \"loup\"") != 3 {
		t.Fatalf("check: %d %q %q", code, out, errs)
	}
	// The registry in service on 2026-12-14 vends the owner's write PAT on push: check fails
	// and names each client, its static and the fix.
	code, _, errs = sesame(t, nil, "registry", "check", "../../internal/registry/testdata/live-2026-12-14.yaml")
	if code != 1 || strings.Count(errs, `static "github-packages-write"`) != 4 ||
		!strings.Contains(errs, `client "sherpas-flock"`) || !strings.Contains(errs, "move it to a tag-only sherpas-flock:publish client") {
		t.Fatalf("live check: %d %q", code, errs)
	}
	code, out, _ = sesame(t, nil, "ls", "--registry", "../../internal/registry/testdata/valid.yaml")
	if code != 0 || !strings.Contains(out, "sherpas-api:pr") || !strings.Contains(out, "github-packages-write") {
		t.Fatalf("ls: %d %q", code, out)
	}
	if code, _, _ := sesame(t, nil, "nope"); code != 2 {
		t.Fatal("unknown command must exit 2")
	}
	_ = io.Discard
}

// `registry grants` prints the same lines for an operator written with a role as for the
// same grants written out: that diff is how a move to roles proves it changes no right.
func TestRegistryGrantsExpandsRoles(t *testing.T) {
	dir := t.TempDir()
	const head = "clients:\n  - name: op\n    kind: operator\n    headscale_login: op\n"
	byRole := filepath.Join(dir, "role.yaml")
	byHand := filepath.Join(dir, "hand.yaml")
	if err := os.WriteFile(byRole, []byte(head+"    role: user\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(byHand, []byte(head+"    allow:\n      - github: { repo: \"*\", permissions: { metadata: read, contents: read } }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, a, errs := sesame(t, nil, "registry", "grants", byRole)
	if code != 0 || a != "op daily github:*(contents=read,metadata=read)\n" {
		t.Fatalf("grants: %d %q %q", code, a, errs)
	}
	if _, b, _ := sesame(t, nil, "registry", "grants", byHand); b != a {
		t.Fatalf("written out: %q, role: %q", b, a)
	}
}

func TestKeygen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mac.pem")
	code, out, errb := sesame(t, nil, "keygen", path)
	pub, ok := strings.CutPrefix(strings.TrimSpace(out), "public_key: ")
	if code != 0 || !ok {
		t.Fatalf("code %d out %q err %q", code, out, errb)
	}
	reg := "issuers: []\nclients:\n  - { name: mac-build, kind: workload, federation: [ { key: { public_key: \"" + pub + "\" } } ], allow: [] }\n"
	if _, err := registry.Parse([]byte(reg)); err != nil {
		t.Fatalf("keygen output is not a registry public_key: %v", err)
	}
	if code, _, _ := sesame(t, nil, "keygen", path); code != 1 {
		t.Fatal("keygen must not overwrite a key")
	}
}

func TestWorkloadEnvironmentErrors(t *testing.T) {
	code, _, errb := sesame(t, map[string]string{"SESAME_AUTH": "k8s"}, "get", "x")
	if code != 1 || !strings.Contains(errb, "SESAME_URL") {
		t.Fatalf("code %d err %q", code, errb)
	}
	if code, _, _ := sesame(t, map[string]string{"SESAME_AUTH": "k8s"}, "ls", "--registry", "../../internal/registry/testdata/valid.yaml"); code != 0 {
		t.Fatal("a command that does not call the broker ignores SESAME_AUTH")
	}
}

func TestWorkloadWhoami(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"auth":"oidc","issuer":"https://kubernetes.default.svc.cluster.local","subject":"system:serviceaccount:a:b","client":"image-updater"}`))
	}))
	t.Cleanup(srv.Close)
	var out bytes.Buffer
	if err := cmdWhoami(context.Background(), &client.Client{BaseURL: srv.URL, HTTP: srv.Client()}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "auth:    oidc") || !strings.Contains(out.String(), "subject: system:serviceaccount:a:b") ||
		!strings.Contains(out.String(), "client: image-updater") || strings.Contains(out.String(), "node:") {
		t.Fatalf("out %q", out.String())
	}
}

func TestAptSign(t *testing.T) {
	var s seen
	env := map[string]string{"SESAME_URL": broker(t, &s).URL, "SESAME_HANDLE": "bh_mimic", "CI_COMMIT_TAG": "proxyd-v1.2.3", "CI_COMMIT_SHA": strings.Repeat("a", 40)}
	dir := t.TempDir()
	rel := filepath.Join(dir, "Release")
	os.WriteFile(rel, []byte("Suite: mimic\n"), 0o644)
	in, det := filepath.Join(dir, "InRelease"), filepath.Join(dir, "Release.gpg")

	code, out, errs := sesame(t, env, "apt-sign", "apt-signing-key", "--release", rel, "--inrelease", in, "--release-gpg", det)
	if code != 0 || !strings.Contains(out, "signed suite mimic with A6D2") {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
	if got, _ := base64.StdEncoding.DecodeString(s.body["release"].(string)); string(got) != "Suite: mimic\n" {
		t.Fatalf("sent release %q", got)
	}
	if s.body["tag"] != "proxyd-v1.2.3" || s.body["commit"] != strings.Repeat("a", 40) {
		t.Fatalf("the pipeline's tag and commit were not sent: %v", s.body)
	}
	if code, _, _ := sesame(t, map[string]string{"SESAME_URL": env["SESAME_URL"], "SESAME_HANDLE": "bh_mimic"}, "apt-sign", "apt-signing-key", "--release", rel, "--inrelease", in+"x", "--release-gpg", det+"x"); code == 0 {
		t.Fatal("apt-sign outside a tag pipeline sent a request")
	}
	if b, _ := os.ReadFile(in); string(b) != "-----BEGIN PGP SIGNED MESSAGE-----\nIN" {
		t.Fatalf("InRelease = %q", b)
	}
	if b, _ := os.ReadFile(det); string(b) != "-----BEGIN PGP SIGNATURE-----\nDET" {
		t.Fatalf("Release.gpg = %q", b)
	}

	// A refusal writes nothing.
	os.Remove(in)
	os.Remove(det)
	code, _, errs = sesame(t, env, "apt-sign", "other", "--release", rel, "--inrelease", in, "--release-gpg", det)
	if code != 1 || !strings.Contains(errs, "may not sign") {
		t.Fatalf("refusal: code %d err %q", code, errs)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("files after a refusal: %v", entries)
	}
	if code, _, _ := sesame(t, env, "apt-sign", "apt-signing-key", "--release", rel); code == 0 {
		t.Fatal("missing outputs accepted")
	}
}

// A workload's apt-sign sends what it was given: the broker takes the repository and
// commit, and on a tag run the tag, from the job's token.
func TestWorkloadAptSign(t *testing.T) {
	var s seen
	dir := t.TempDir()
	tok, rel := filepath.Join(dir, "token"), filepath.Join(dir, "Release")
	os.WriteFile(tok, []byte("eyJ.token.sig"), 0o600)
	os.WriteFile(rel, []byte("Suite: overlord\n"), 0o644)
	c := &client.Client{BaseURL: broker(t, &s).URL, Prover: client.K8sToken{Path: tok}, HTTP: http.DefaultClient}
	args := []string{"apt-signing-key", "--release", rel, "--inrelease", filepath.Join(dir, "InRelease"), "--release-gpg", filepath.Join(dir, "Release.gpg")}
	var out bytes.Buffer
	if err := cmdAptSign(context.Background(), c, append(args, "--tag", "v1.2.3"), func(string) string { return "" }, &out); err != nil {
		t.Fatal(err)
	}
	if s.auth != "Bearer eyJ.token.sig" || s.body["tag"] != "v1.2.3" || s.body["commit"] != "" || s.body["repo"] != "" {
		t.Fatalf("auth %q body %v", s.auth, s.body)
	}
	if err := cmdAptSign(context.Background(), c, args, func(string) string { return "" }, &out); err != nil || s.body["tag"] != "" {
		t.Fatalf("a tag run's apt-sign: %v, body %v", err, s.body)
	}
}

// testAgent serves an ssh-agent holding one P-256 key on a socket short enough for macOS.
func testAgent(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { agent.ServeAgent(ring, c); c.Close() }()
		}
	}()
	return sock
}

func TestBreakGlassSignsThroughTheAgent(t *testing.T) {
	var s seen
	url := broker(t, &s).URL
	if code, _, _ := sesame(t, map[string]string{"SESAME_URL": url}, "aws", "apt-publisher"); code != 0 || s.stepUp != "" {
		t.Fatalf("a request without --break-glass carries a step-up: %q", s.stepUp)
	}
	code, _, errs := sesame(t, map[string]string{"SESAME_URL": url, "SSH_AUTH_SOCK": testAgent(t)}, "aws", "apt-publisher", "--break-glass")
	if code != 0 || s.stepUp == "" {
		t.Fatalf("code %d err %q, step-up %q", code, errs, s.stepUp)
	}
	code, _, errs = sesame(t, map[string]string{"SESAME_URL": url}, "get", "apt-signing-key", "--break-glass")
	if code != 1 || !strings.Contains(errs, "no ssh-agent") {
		t.Fatalf("no agent: code %d err %q", code, errs)
	}
}

func TestDurationOutOfInt32Refused(t *testing.T) {
	var s seen
	env := map[string]string{"SESAME_URL": broker(t, &s).URL}
	for _, d := range []string{"-1", "4294968196"} {
		s.body = nil
		if code, _, _ := sesame(t, env, "aws", "apt-publisher", "--duration", d); code != 1 || s.body != nil {
			t.Fatalf("--duration %s: code %d, sent %v", d, code, s.body)
		}
	}
}
