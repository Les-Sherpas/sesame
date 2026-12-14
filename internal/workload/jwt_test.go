package workload

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/identity"
	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	aud    = "https://sesame.sherpas.com"
	k3sURL = "https://kubernetes.default.svc.cluster.local"
	ciURL  = "https://ci.example"
	sa     = "system:serviceaccount:argocd-image-updater:argocd-image-updater"
	ghSub  = "repo:Les-Sherpas/sesame:ref:refs/heads/main"
)

type fixture struct {
	v       *Verifier
	snap    *material.Snapshot
	rsa     *rsa.PrivateKey
	ec      *ecdsa.PrivateKey
	machine ed25519.PrivateKey
	now     time.Time
}

// newFixture registers two inline issuers (k3s and ci, both holding RSA key k1 and EC
// key k2), four workloads (one per proof) and one CI client.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)}
	var err error
	if f.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if f.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	pub, machine, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.machine = machine
	keys := jwkstest.JSON(map[string]crypto.PublicKey{"k1": &f.rsa.PublicKey, "k2": &f.ec.PublicKey})
	reg, err := registry.Parse([]byte(`
issuers:
  - { name: k3s, url: "` + k3sURL + `", jwks: '` + keys + `' }
  - { name: ci, url: "` + ciURL + `", jwks: '` + keys + `' }
clients:
  - { name: image-updater, kind: workload, federation: [ { oidc: { issuer: k3s, subject: "` + sa + `" } } ], allow: [] }
  - { name: deploy-check, kind: workload, federation: [ { oidc: { issuer: ci, subject: "` + ghSub + `", claims: { repository_owner_id: "80389571" } } } ], allow: [] }
  - { name: mac-build, kind: workload, federation: [ { key: { public_key: "ed25519:` + base64.RawURLEncoding.EncodeToString(pub) + `" } } ], allow: [] }
  - { name: report-lambda, kind: workload, federation: [ { aws: { role_arn: "arn:aws:iam::226016658082:role/report-lambda" } } ], allow: [] }
  - { name: oh-my-pi, kind: ci-repo, handle_events: [push], allow: [] }
`))
	if err != nil {
		t.Fatal(err)
	}
	f.snap = &material.Snapshot{Registry: reg}
	f.v = &Verifier{Audience: aud, Now: func() time.Time { return f.now }, Started: f.now.Add(-time.Hour)}
	return f
}

func sign(t *testing.T, m jwt.SigningMethod, key any, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(m, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fixture) claims(iss, sub string, life time.Duration) jwt.MapClaims {
	return jwt.MapClaims{"iss": iss, "sub": sub, "aud": []string{aud}, "iat": f.now.Unix(), "exp": f.now.Add(life).Unix()}
}

func (f *fixture) resolve(auth string) (*registry.Client, Identity, error) {
	req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return f.v.Resolve(req, f.snap)
}

func status(err error) int {
	var d *identity.Denied
	if errors.As(err, &d) {
		return d.Status
	}
	return 0
}

func TestIssuerTokens(t *testing.T) {
	f := newFixture(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&f.rsa.PublicKey)
	k3s := func(edit func(jwt.MapClaims)) jwt.MapClaims {
		c := f.claims(k3sURL, sa, 10*time.Minute)
		if edit != nil {
			edit(c)
		}
		return c
	}
	ci := func(edit func(jwt.MapClaims)) jwt.MapClaims {
		c := f.claims(ciURL, ghSub, 5*time.Minute)
		c["repository_owner_id"] = "80389571"
		if edit != nil {
			edit(c)
		}
		return c
	}
	rs := func(c jwt.MapClaims) string { return sign(t, jwt.SigningMethodRS256, f.rsa, "k1", c) }
	unix := func(d time.Duration) int64 { return f.now.Add(d).Unix() }
	cases := []struct {
		name, token, client string
		status              int
	}{
		{"RS256", rs(k3s(nil)), "image-updater", 0},
		{"ES256", sign(t, jwt.SigningMethodES256, f.ec, "k2", k3s(nil)), "image-updater", 0},
		{"no kid", sign(t, jwt.SigningMethodRS256, f.rsa, "", k3s(nil)), "image-updater", 0},
		{"aud among others", rs(k3s(func(c jwt.MapClaims) { c["aud"] = []string{"https://other.example", aud} })), "image-updater", 0},
		{"aud as a string", rs(k3s(func(c jwt.MapClaims) { c["aud"] = aud })), "image-updater", 0},
		{"expired within the leeway", rs(k3s(func(c jwt.MapClaims) { c["iat"], c["exp"] = unix(-10*time.Minute), unix(-20*time.Second) })), "image-updater", 0},
		{"claims match", rs(ci(nil)), "deploy-check", 0},
		{"wrong aud", rs(k3s(func(c jwt.MapClaims) { c["aud"] = "https://sesame.example" })), "", 401},
		{"no aud", rs(k3s(func(c jwt.MapClaims) { delete(c, "aud") })), "", 401},
		{"expired", rs(k3s(func(c jwt.MapClaims) { c["iat"], c["exp"] = unix(-10*time.Minute), unix(-31*time.Second) })), "", 401},
		{"no exp", rs(k3s(func(c jwt.MapClaims) { delete(c, "exp") })), "", 401},
		{"no iat", rs(k3s(func(c jwt.MapClaims) { delete(c, "iat") })), "", 401},
		{"lives an hour and a second", rs(k3s(func(c jwt.MapClaims) { c["exp"] = unix(time.Hour + time.Second) })), "", 401},
		{"not yet valid", rs(k3s(func(c jwt.MapClaims) { c["nbf"] = unix(time.Minute) })), "", 401},
		{"issued in the future", rs(k3s(func(c jwt.MapClaims) { c["iat"], c["exp"] = unix(time.Minute), unix(2*time.Minute) })), "", 401},
		{"alg none", sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "k1", k3s(nil)), "", 401},
		{"HS256 keyed with the public key", sign(t, jwt.SigningMethodHS256, der, "k1", k3s(nil)), "", 401},
		{"another key under kid k1", sign(t, jwt.SigningMethodRS256, other, "k1", k3s(nil)), "", 401},
		{"unknown kid", sign(t, jwt.SigningMethodRS256, f.rsa, "k9", k3s(nil)), "", 401},
		{"ES256 under an RSA kid", sign(t, jwt.SigningMethodES256, f.ec, "k1", k3s(nil)), "", 401},
		{"unregistered issuer", rs(k3s(func(c jwt.MapClaims) { c["iss"] = "https://evil.example" })), "", 401},
		{"not a JWT", "abc", "", 401},
		{"other subject", rs(k3s(func(c jwt.MapClaims) { c["sub"] = "system:serviceaccount:x:y" })), "", 401},
		{"claim mismatch", rs(ci(func(c jwt.MapClaims) { c["repository_owner_id"] = "1" })), "", 401},
		{"claim missing", rs(ci(func(c jwt.MapClaims) { delete(c, "repository_owner_id") })), "", 401},
		{"claim not a string", rs(ci(func(c jwt.MapClaims) { c["repository_owner_id"] = 80389571 })), "", 401},
	}
	unclaimed := map[string]bool{"other subject": true, "claim mismatch": true, "claim missing": true, "claim not a string": true}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, id, err := f.resolve("Bearer " + tc.token)
			if tc.status != 0 {
				if status(err) != tc.status {
					t.Fatalf("err = %v, want status %d", err, tc.status)
				}
				// A valid token no workload claims is refused like an invalid one; only
				// the reason, which goes to the audit log, tells them apart.
				if unclaimed[tc.name] != strings.Contains(err.Error(), "no workload federates") {
					t.Fatalf("err = %v, unclaimed %v", err, unclaimed[tc.name])
				}
				return
			}
			if err != nil || c.Name != tc.client || id.Auth != AuthOIDC {
				t.Fatalf("got %v, %+v, %v; want %s", c, id, err, tc.client)
			}
		})
	}
	_, id, _ := f.resolve("Bearer " + rs(k3s(nil)))
	if id != (Identity{Auth: AuthOIDC, Issuer: k3sURL, Subject: sa}) {
		t.Fatalf("identity = %+v", id)
	}
}

func TestNoProof(t *testing.T) {
	f := newFixture(t)
	for _, auth := range []string{"", "Bearer ", "Basic abc", "bh_handle"} {
		if _, _, err := f.resolve(auth); status(err) != 401 {
			t.Fatalf("%q: err = %v, want 401", auth, err)
		}
	}
}

func TestAssertions(t *testing.T) {
	f := newFixture(t)
	f.v.Started = f.now.Add(-10 * time.Second)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	n := 0
	mac := func(edit func(jwt.MapClaims)) jwt.MapClaims {
		n++
		c := f.claims("mac-build", "mac-build", time.Minute)
		c["jti"] = fmt.Sprintf("jti-%d", n)
		if edit != nil {
			edit(c)
		}
		return c
	}
	ed := func(c jwt.MapClaims) string { return sign(t, jwt.SigningMethodEdDSA, f.machine, "", c) }
	unix := func(d time.Duration) int64 { return f.now.Add(d).Unix() }

	good := ed(mac(nil))
	c, id, err := f.resolve("Bearer " + good)
	if err != nil || c.Name != "mac-build" || id != (Identity{Auth: AuthAssertion, Issuer: "mac-build", Subject: "mac-build"}) {
		t.Fatalf("got %v, %+v, %v", c, id, err)
	}
	if _, _, err := f.resolve("Bearer " + good); status(err) != 401 {
		t.Fatalf("replay: err = %v, want 401", err)
	}
	cases := map[string]string{
		"sub is not iss":          ed(mac(func(c jwt.MapClaims) { c["sub"] = "image-updater" })),
		"lives 301 s":             ed(mac(func(c jwt.MapClaims) { c["exp"] = unix(301 * time.Second) })),
		"no jti":                  ed(mac(func(c jwt.MapClaims) { delete(c, "jti") })),
		"jti of 129 characters":   ed(mac(func(c jwt.MapClaims) { c["jti"] = strings.Repeat("j", 129) })),
		"issued before the start": ed(mac(func(c jwt.MapClaims) { c["iat"], c["exp"] = unix(-20*time.Second), unix(40*time.Second) })),
		"expired":                 ed(mac(func(c jwt.MapClaims) { c["iat"], c["exp"] = unix(-2*time.Minute), unix(-time.Minute) })),
		"wrong aud":               ed(mac(func(c jwt.MapClaims) { c["aud"] = "https://other.example" })),
		"another key":             sign(t, jwt.SigningMethodEdDSA, stranger, "", mac(nil)),
		"RS256":                   sign(t, jwt.SigningMethodRS256, f.rsa, "k1", mac(nil)),
		"a CI client's name":      ed(mac(func(c jwt.MapClaims) { c["iss"], c["sub"] = "oh-my-pi", "oh-my-pi" })),
		"an OIDC workload's name": ed(mac(func(c jwt.MapClaims) { c["iss"], c["sub"] = "image-updater", "image-updater" })),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := f.resolve("Bearer " + tok); status(err) != 401 {
				t.Fatalf("err = %v, want 401", err)
			}
		})
	}
}

func TestJTICacheForgetsExpiredEntries(t *testing.T) {
	var j jtiCache
	now := time.Now()
	exp := now.Add(time.Minute)
	if !j.use("c", "j", exp, now) || j.use("c", "j", exp, now) {
		t.Fatal("a jti is accepted once")
	}
	if !j.use("d", "j", exp, now) {
		t.Fatal("the same jti from another client is another assertion")
	}
	if !j.use("c", "j", exp, exp.Add(leeway+time.Second)) || len(j.seen) != 1 {
		t.Fatalf("an expired entry must be forgotten: %v", j.seen)
	}
}

func TestRemoteIssuer(t *testing.T) {
	f := newFixture(t)
	srv := newJWKSServer(t, map[string]crypto.PublicKey{"k1": &f.rsa.PublicKey})
	reg, err := registry.Parse([]byte(`
issuers:
  - { name: gha, url: "` + ciURL + `", jwks_uri: "` + srv.URL + `/jwks" }
clients:
  - { name: deploy-check, kind: workload, federation: [ { oidc: { issuer: gha, subject: "` + ghSub + `" } } ], allow: [] }
`))
	if err != nil {
		t.Fatal(err)
	}
	f.snap = &material.Snapshot{Registry: reg}
	f.v.JWKS = &RemoteKeys{HTTP: srv.Client(), Now: f.v.Now}
	if c, _, err := f.resolve("Bearer " + sign(t, jwt.SigningMethodRS256, f.rsa, "k1", f.claims(ciURL, ghSub, time.Minute))); err != nil || c.Name != "deploy-check" {
		t.Fatalf("got %v, %v", c, err)
	}
	srv.fail.Store(true)
	if _, _, err := f.resolve("Bearer " + sign(t, jwt.SigningMethodRS256, f.rsa, "k7", f.claims(ciURL, ghSub, time.Minute))); status(err) != 401 {
		t.Fatalf("unknown kid with the issuer down: err = %v, want 401", err)
	}
}
