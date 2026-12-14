package client

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/server"
	"github.com/Les-Sherpas/sesame/internal/workload"
)

const (
	aud    = "https://sesame.sherpas.com"
	issuer = "https://kubernetes.default.svc.cluster.local"
	sa     = "system:serviceaccount:argocd-image-updater:argocd-image-updater"
)

// signingSTS answers GetCallerIdentity only for a request whose signature it recomputes
// with the same credentials: the broker forwarded exactly what the client signed.
type signingSTS struct{ creds aws.Credentials }

func (s signingSTS) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	clone := r.Clone(r.Context())
	clone.Header.Del("Authorization")
	sum := sha256.Sum256(body)
	if err := v4.NewSigner().SignHTTP(r.Context(), s.creds, clone, hex.EncodeToString(sum[:]), "sts", "eu-west-3", at); err != nil {
		return nil, err
	}
	if clone.Header.Get("Authorization") != r.Header.Get("Authorization") {
		return &http.Response{StatusCode: 403, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code></Error></ErrorResponse>"))}, nil
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
		"<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::226016658082:assumed-role/report-lambda/s</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>"))}, nil
}

type world struct {
	srv    *httptest.Server
	issuer *rsa.PrivateKey
	keyDir string
}

// newWorld starts the real public handler over TLS with four workloads, one per proof.
func newWorld(t *testing.T, creds aws.Credentials) *world {
	t.Helper()
	w := &world{keyDir: t.TempDir()}
	var err error
	if w.issuer, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	pub, err := GenerateKey(filepath.Join(w.keyDir, "mac.pem"))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Parse([]byte(`
issuers:
  - { name: k3s, url: "` + issuer + `", jwks: '` + jwkstest.JSON(map[string]crypto.PublicKey{"k1": &w.issuer.PublicKey}) + `' }
  - { name: gha, url: "https://token.actions.githubusercontent.com", jwks: '` + jwkstest.JSON(map[string]crypto.PublicKey{"k1": &w.issuer.PublicKey}) + `' }
static_secrets:
  - { name: pkg-read, kind: github-pat-classic, scopes: [read:packages], owner: o, rotate_by: 2099-01-01 }
clients:
  - { name: image-updater, kind: workload, federation: [ { oidc: { issuer: k3s, subject: "` + sa + `" } } ], allow: [ { static: { name: pkg-read } } ] }
  - { name: deploy-check, kind: workload, federation: [ { oidc: { issuer: gha, subject: "repo:Les-Sherpas/sesame:ref:refs/heads/main" } } ], allow: [ { static: { name: pkg-read } } ] }
  - { name: report-lambda, kind: workload, federation: [ { aws: { role_arn: "arn:aws:iam::226016658082:role/report-lambda" } } ], allow: [ { static: { name: pkg-read } } ] }
  - { name: mac-build, kind: workload, federation: [ { key: { public_key: "` + pub + `" } } ], allow: [ { static: { name: pkg-read } } ] }
`))
	if err != nil {
		t.Fatal(err)
	}
	store := &material.Store{}
	store.Set(&material.Snapshot{Registry: reg, Static: map[string]string{"pkg-read": "PAT"}})
	api := &server.Server{
		Store: store, Now: time.Now, Audit: &audit.Logger{W: io.Discard, Now: time.Now},
		Workload: &workload.Verifier{Audience: aud, Now: time.Now, Started: time.Now().Add(-time.Minute), STS: &http.Client{Transport: signingSTS{creds}}},
	}
	w.srv = httptest.NewTLSServer(api.PublicHandler())
	t.Cleanup(w.srv.Close)
	return w
}

func (w *world) token(t *testing.T, iss, sub string) string {
	t.Helper()
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": iss, "sub": sub, "aud": aud, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(w.issuer)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (w *world) client(p Prover) *Client {
	return &Client{BaseURL: w.srv.URL, HTTP: w.srv.Client(), Prover: p}
}

// admitted checks the broker names client and vends it the secret twice: each call
// carries a fresh proof.
func admitted(t *testing.T, c *Client, client, auth string) {
	t.Helper()
	ctx := context.Background()
	who, err := c.WhoAmI(ctx)
	if err != nil || who.Client != client || who.Auth != auth {
		t.Fatalf("whoami = %+v, %v; want %s by %s", who, err, client, auth)
	}
	for range 2 {
		if s, err := c.Secret(ctx, "pkg-read"); err != nil || s.Value != "PAT" {
			t.Fatalf("secret = %+v, %v", s, err)
		}
	}
}

func TestProversRoundTrip(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret", SessionToken: "session"}
	w := newWorld(t, creds)

	t.Run("k8s", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte(w.token(t, issuer, sa)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		admitted(t, w.client(K8sToken{Path: path}), "image-updater", workload.AuthOIDC)
	})

	t.Run("github-actions", func(t *testing.T) {
		tokens := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "bearer reqtok" || r.URL.Query().Get("audience") != aud || r.URL.Query().Get("api-version") != "2.0" {
				rw.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(rw).Encode(map[string]string{"value": w.token(t, "https://token.actions.githubusercontent.com", "repo:Les-Sherpas/sesame:ref:refs/heads/main")})
		}))
		t.Cleanup(tokens.Close)
		admitted(t, w.client(&GitHubActions{RequestURL: tokens.URL + "/token?api-version=2.0", RequestToken: "reqtok", Audience: aud, HTTP: tokens.Client()}), "deploy-check", workload.AuthOIDC)
	})

	t.Run("aws", func(t *testing.T) {
		p := &AWS{Audience: aud, Region: "eu-west-3", Now: time.Now,
			Credentials: credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken)}
		admitted(t, w.client(p), "report-lambda", workload.AuthAWS)
	})

	t.Run("key", func(t *testing.T) {
		admitted(t, w.client(&Assertion{Client: "mac-build", KeyFile: filepath.Join(w.keyDir, "mac.pem"), Audience: aud, Now: time.Now}), "mac-build", workload.AuthAssertion)
	})
}

func TestGenerateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.pem")
	pub, err := GenerateKey(path)
	if err != nil || !strings.HasPrefix(pub, "ed25519:") {
		t.Fatalf("pub = %q, %v", pub, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", st.Mode().Perm())
	}
	if _, err := GenerateKey(path); err == nil {
		t.Fatal("GenerateKey must not overwrite a key")
	}
	if k, err := ReadKey(path); err != nil || len(k) != 64 {
		t.Fatalf("ReadKey = %v", err)
	}
}

func TestFromEnvWorkload(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	refused := map[string]func(string) string{
		"no SESAME_URL":             env("SESAME_AUTH", "k8s"),
		"http SESAME_URL":           env("SESAME_AUTH", "k8s", "SESAME_URL", "http://sesame.sherpas.com"),
		"SESAME_URL with a path":    env("SESAME_AUTH", "k8s", "SESAME_URL", aud+"/x"),
		"SESAME_URL with a query":   env("SESAME_AUTH", "k8s", "SESAME_URL", aud+"?y"),
		"with a handle":             env("SESAME_AUTH", "k8s", "SESAME_URL", aud, "SESAME_HANDLE", "bh"),
		"unknown mode":              env("SESAME_AUTH", "oidc", "SESAME_URL", aud),
		"key without a file":        env("SESAME_AUTH", "key:mac-build", "SESAME_URL", aud),
		"aws with an argument":      env("SESAME_AUTH", "aws:x", "SESAME_URL", aud),
		"github-actions without id": env("SESAME_AUTH", "github-actions", "SESAME_URL", aud),
	}
	for name, getenv := range refused {
		if _, err := FromEnv(getenv); err == nil {
			t.Errorf("%s: FromEnv accepted it", name)
		}
	}
	c, err := FromEnv(env("SESAME_AUTH", "k8s", "SESAME_URL", aud+"/"))
	if err != nil || c.BaseURL != aud || c.Prover != (K8sToken{Path: DefaultK8sToken}) || c.Handle != "" {
		t.Fatalf("k8s = %+v, %v", c, err)
	}
	c, _ = FromEnv(env("SESAME_AUTH", "k8s:/t", "SESAME_URL", aud))
	if c.Prover != (K8sToken{Path: "/t"}) {
		t.Fatalf("k8s:/t = %+v", c.Prover)
	}
	c, _ = FromEnv(env("SESAME_AUTH", "key:mac-build:/k.pem", "SESAME_URL", aud+"/"))
	if a, ok := c.Prover.(*Assertion); !ok || a.Client != "mac-build" || a.KeyFile != "/k.pem" || a.Audience != aud {
		t.Fatalf("key = %+v", c.Prover)
	}
	c, _ = FromEnv(env("SESAME_AUTH", "aws", "SESAME_URL", aud, "AWS_REGION", "eu-west-3"))
	if a, ok := c.Prover.(*AWS); !ok || a.Region != "eu-west-3" || a.Audience != aud {
		t.Fatalf("aws = %+v", c.Prover)
	}
	c, _ = FromEnv(env("SESAME_AUTH", "github-actions", "SESAME_URL", aud, "ACTIONS_ID_TOKEN_REQUEST_URL", "https://x/t", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "r"))
	if g, ok := c.Prover.(*GitHubActions); !ok || g.Audience != aud || g.RequestToken != "r" {
		t.Fatalf("github-actions = %+v", c.Prover)
	}
}
