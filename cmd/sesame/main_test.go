package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Les-Sherpas/sesame/internal/client"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

type seen struct {
	auth string
	body map[string]any
}

func broker(t *testing.T, s *seen) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.auth = r.Header.Get("Authorization")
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
	if code != 0 || !strings.HasPrefix(out, "ok: 1 issuers, 5 clients") {
		t.Fatalf("check: %d %q %q", code, out, errs)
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
