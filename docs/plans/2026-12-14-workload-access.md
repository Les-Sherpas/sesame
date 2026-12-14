# Workload Access Implementation Plan

> **For the implementing agent:** Execute one task at a time. Tick each checkbox
> (`- [ ]` → `- [x]`) as you finish a step, and stop to ask if any step is unclear —
> never guess.

**Goal:** Let k3s/GKE pods, GitHub Actions jobs, AWS workloads and key-holding machines get
credentials from the broker over a public HTTPS route, each proving its identity cryptographically.

**Architecture:** A second listener serves `Server.PublicHandler()` (vending + whoami only). A new
`internal/workload` verifier turns the request's proof (OIDC JWT, Ed25519 assertion, or a signed
STS `GetCallerIdentity`) into a `kind: workload` registry client; the vending handlers are shared
with the tailnet listener and only the authenticator differs.

**Tech Stack:** Go 1.27, `github.com/golang-jwt/jwt/v5` v5.4.0 (already in `go.mod`),
`github.com/aws/aws-sdk-go-v2` (`aws/signer/v4`, `config`), React 19 + Zod 4 + Vitest (`web/`).

**Spec:** `docs/specs/2026-12-14-workload-access-design.md`

## Global Constraints

- Audience: every proof names `PUBLIC_URL` exactly (`https://sesame.sherpas.com` in production); clients use `SESAME_URL` with any trailing `/` trimmed.
- Leeway 30 s on every JWT time check; issuer tokens: `exp - iat` ≤ 3600 s; assertions: ≤ 300 s, `jti` required (≤ 128 chars), single use, `iat` not before broker start.
- JWT algorithms: issuer tokens RS256/ES256 only; assertions EdDSA only.
- RSA keys < 2048 bits and EC keys off P-256 are ignored.
- AWS: `X-Amz-Date` within ±5 min; body exactly `Action=GetCallerIdentity&Version=2011-06-15`; host `sts.amazonaws.com` or `sts.<region>.amazonaws.com`; `host` and `x-sesame-audience` in `SignedHeaders`.
- A `workload` client never matches on the tailnet; a CI or operator client never matches on the public route.
- Never log a token, assertion, signed request or secret value.
- Checks before each commit: `gofmt -w` on the touched Go files, then `go vet ./... && go test -race ./...`; for `web/` changes also `cd web && pnpm run format && pnpm run check && pnpm build`. The plan's code blocks are not all gofmt-aligned; gofmt fixes that.
- Commit with the session's commit tool (eval `commit` namespace), one commit per task, message given in the task.

## File map

| File | Responsibility |
|---|---|
| `internal/jwks/jwks.go` (new) | Parse a JWKS document into RSA/P-256 public keys |
| `internal/jwks/jwkstest/jwkstest.go` (new) | Render public keys as JWKS JSON for tests |
| `internal/registry/workload.go` (new) | `issuers`, `kind: workload`, `federation` types, lookups, validation |
| `internal/registry/registry.go` | Wire the new fields and kind into parsing and validation |
| `internal/workload/verifier.go` (new) | `Verifier`, `Identity`, `Resolve`, denial helpers |
| `internal/workload/jwt.go` (new) | Issuer tokens and machine assertions |
| `internal/workload/remote.go` (new) | `RemoteKeys`: fetch and cache `jwks_uri` sets |
| `internal/workload/aws.go` (new) | Signed `GetCallerIdentity` proof |
| `internal/server/server.go` | `PublicHandler`, shared vending routes, workload authenticator and whoami |
| `internal/server/registry_view.go` | Federation entries of workload clients in `/v1/registry` |
| `internal/audit/audit.go` | `auth`, `issuer`, `subject`, `forwarded_for` fields |
| `cmd/sesame-broker/main.go` | `PUBLIC_ADDR`/`PUBLIC_URL`, second `http.Server` |
| `internal/client/prove.go` (new) | Provers for `SESAME_AUTH`, key generation |
| `internal/client/client.go` | `FromEnv` returns an error; `Prover` field; `WhoAmI` fields |
| `cmd/sesame/*.go` | `keygen`, workload `whoami`, `ls` federation column |
| `web/src/**` | Zod schema and pages for `kind: workload` |
| `README.md` | Workload access section |

Task order: 1 → 2 → {3, 4} → 5 → 6 → 7 → 8 → 9 → 10. Task 3 and Task 4 are independent of each
other; every other task needs the one before it.

Out of scope: the rollout in `sherpas-infrastructure` (DNS, the `k3s` issuer, the image updater's
client) and `sherpas-gitops` (Service port, Ingress, NetworkPolicy, `PUBLIC_*` env, the image
updater's projected token and `ext:` credentials), spec § First consumer. They follow the release.

---

### Task 1: JWKS parsing

**Files:**
- Create: `internal/jwks/jwks.go`, `internal/jwks/jwkstest/jwkstest.go`
- Test: `internal/jwks/jwks_test.go`

**Interfaces:**
- Produces: `type jwks.Set map[string]crypto.PublicKey` (values `*rsa.PublicKey` or `*ecdsa.PublicKey`); `func jwks.Parse(b []byte) (jwks.Set, error)`; `func jwkstest.JSON(keys map[string]crypto.PublicKey) string`.

- [ ] **Step 1: Write the test helper** `internal/jwks/jwkstest/jwkstest.go`

```go
// Package jwkstest renders public keys as a JWKS document, for tests.
package jwkstest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"maps"
)

// JSON renders keys (kid -> *rsa.PublicKey or P-256 *ecdsa.PublicKey) as {"keys":[...]},
// in kid order.
func JSON(keys map[string]crypto.PublicKey) string {
	b64 := base64.RawURLEncoding.EncodeToString
	out := []map[string]string{}
	for _, kid := range slices.Sorted(maps.Keys(keys)) {
		switch k := keys[kid].(type) {
		case *rsa.PublicKey:
			out = append(out, map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())})
		case *ecdsa.PublicKey:
			b, err := k.Bytes()
			if err != nil {
				panic(err)
			}
			out = append(out, map[string]string{"kty": "EC", "kid": kid, "use": "sig", "crv": "P-256", "x": b64(b[1:33]), "y": b64(b[33:])})
		default:
			panic(fmt.Sprintf("jwkstest: unsupported key %T", k))
		}
	}
	b, err := json.Marshal(map[string]any{"keys": out})
	if err != nil {
		panic(err)
	}
	return string(b)
}
```

- [ ] **Step 2: Write the failing test** `internal/jwks/jwks_test.go`

```go
package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
)

func TestParseKeepsUsableKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set, err := Parse([]byte(jwkstest.JSON(map[string]crypto.PublicKey{"r": &rk.PublicKey, "e": &ek.PublicKey})))
	if err != nil {
		t.Fatal(err)
	}
	if !rk.PublicKey.Equal(set["r"]) || !ek.PublicKey.Equal(set["e"]) {
		t.Fatalf("set = %v", set)
	}
}

func TestParseSkipsOrRefuses(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	good := strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"r": &rk.PublicKey}), `{"keys":[`), `]}`)
	weakJWK := strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"w": &weak.PublicKey}), `{"keys":[`), `]}`)
	cases := map[string]string{
		"not JSON":             `{`,
		"empty":                `{"keys":[]}`,
		"only a 1024-bit key":  `{"keys":[` + weakJWK + `]}`,
		"RSA exponent 1":       `{"keys":[` + strings.Replace(good, `"e":"AQAB"`, `"e":"AQ"`, 1) + `]}`,
		"only an enc key":      `{"keys":[` + strings.Replace(good, `"use":"sig"`, `"use":"enc"`, 1) + `]}`,
		"only an OKP key":      `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"o","x":"AAAA"}]}`,
		"only a P-384 key":     `{"keys":[{"kty":"EC","crv":"P-384","kid":"p","x":"AAAA","y":"AAAA"}]}`,
		"point off the curve":  `{"keys":[{"kty":"EC","crv":"P-256","kid":"p","x":"` + strings.Repeat("A", 43) + `","y":"` + strings.Repeat("B", 43) + `"}]}`,
		"duplicate kid":        `{"keys":[` + good + `,` + good + `]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if set, err := Parse([]byte(doc)); err == nil {
				t.Fatalf("Parse accepted %s: %v", name, set)
			}
		})
	}
}
```

- [ ] **Step 3: Run it to see it fail**

Run: `go test ./internal/jwks/`
Expected: FAIL, `undefined: Parse`.

- [ ] **Step 4: Implement** `internal/jwks/jwks.go`

```go
// Package jwks parses JSON Web Key Sets (RFC 7517) into the public keys that verify
// RS256 and ES256 tokens. A key of another type, another use, or too weak is skipped:
// a provider's set may carry keys for other purposes.
package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// Set maps a key ID to an *rsa.PublicKey (2048 bits or more) or a P-256 *ecdsa.PublicKey.
type Set map[string]crypto.PublicKey

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func Parse(b []byte) (Set, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	out := Set{}
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub := k.public()
		if pub == nil {
			continue
		}
		if _, dup := out[k.Kid]; dup {
			return nil, fmt.Errorf("jwks: two keys with kid %q", k.Kid)
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("jwks: no RSA signing key of 2048 bits or more and no P-256 signing key")
	}
	return out, nil
}

// public returns the key, or nil for a key this package does not use.
func (k jwk) public() crypto.PublicKey {
	dec := base64.RawURLEncoding.DecodeString
	switch k.Kty {
	case "RSA":
		n, err1 := dec(k.N)
		e, err2 := dec(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 || pub.E > 1<<31-1 {
			return nil
		}
		return pub
	case "EC":
		if k.Crv != "P-256" {
			return nil
		}
		x, err1 := dec(k.X)
		y, err2 := dec(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return nil
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil
		}
		return pub
	}
	return nil
}
```

- [ ] **Step 5: Run the tests**

Run: `go test ./internal/jwks/...`
Expected: PASS.

- [ ] **Step 6: Commit** `internal/jwks/` — message `feat(jwks): parse RSA and P-256 signing keys of a JWKS`

---
### Task 2: Registry: issuers, `kind: workload`, federation

**Files:**
- Create: `internal/registry/workload.go`, `internal/registry/workload_test.go`
- Modify: `internal/registry/registry.go` (types `Registry`, `Client`; `validate`; `Client.validate`)
- Modify: `internal/admin/admin.go` (`ciClient`), `internal/material/material.go` (`parseHandles`), `internal/identity/identity.go` (`Resolve`)
- Test: `internal/identity/identity_test.go`, `internal/material/material_test.go`

**Interfaces:**
- Consumes: `jwks.Parse`, `jwks.Set`, `jwkstest.JSON` (Task 1).
- Produces:
  - `const registry.KindWorkload = "workload"`
  - `type registry.Issuer struct { Name, URL, JWKS, JWKSURI string; Keys jwks.Set }` (yaml `name`, `url`, `jwks`, `jwks_uri`; `Keys` is `yaml:"-"`, set at parse from `JWKS`, nil for a `jwks_uri` issuer)
  - `type registry.Federation struct { OIDC *OIDCFederation; AWS *AWSFederation; Key *KeyFederation }` (yaml `oidc`, `aws`, `key`)
  - `type registry.OIDCFederation struct { Issuer, Subject string; Claims map[string]string }`
  - `type registry.AWSFederation struct { RoleARN string }` (yaml `role_arn`)
  - `type registry.KeyFederation struct { PublicKey string; Key ed25519.PublicKey }` (yaml `public_key`; `Key` is `yaml:"-"`, set at parse)
  - `Registry.Issuers []Issuer`, `Client.Federation []Federation`
  - `func (r *Registry) Issuer(name string) (*Issuer, bool)`, `func (r *Registry) IssuerByURL(url string) (*Issuer, bool)`
  - `func (c *Client) IsCI() bool` (kind `ci-repo` or `ci-repo-pr`)

- [ ] **Step 1: Write the failing test** `internal/registry/workload_test.go`

```go
package registry

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
)

var edKey = "ed25519:" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))

func issuersYAML(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return `
issuers:
  - name: k3s
    url: https://kubernetes.default.svc.cluster.local
    jwks: '` + jwkstest.JSON(map[string]crypto.PublicKey{"k1": &k.PublicKey}) + `'
  - { name: gha, url: https://token.actions.githubusercontent.com, jwks_uri: https://token.actions.githubusercontent.com/.well-known/jwks }
`
}

func TestWorkloadParses(t *testing.T) {
	r, err := Parse([]byte(issuersYAML(t) + base + `
  - name: w
    kind: workload
    owner: o
    federation:
      - oidc: { issuer: k3s, subject: "system:serviceaccount:a:b" }
      - oidc: { issuer: gha, subject: "repo:Les-Sherpas/sesame:ref:refs/heads/main", claims: { repository_owner_id: "80389571" } }
      - aws: { role_arn: "arn:aws:iam::226016658082:role/report-lambda" }
      - key: { public_key: "` + edKey + `" }
    allow:
      - static: { name: pkg-read }
      - github: { repo: sherpas-gitops, permissions: { contents: read } }
      - aws: { role: apt-publisher }`))
	if err != nil {
		t.Fatal(err)
	}
	k3s, ok := r.Issuer("k3s")
	if !ok || len(k3s.Keys) != 1 {
		t.Fatalf("k3s issuer = %+v, %v", k3s, ok)
	}
	if gha, ok := r.IssuerByURL("https://token.actions.githubusercontent.com"); !ok || gha.Name != "gha" || gha.Keys != nil {
		t.Fatalf("gha issuer = %+v, %v", gha, ok)
	}
	c, _ := r.Client("w")
	if c.IsCI() || len(c.Federation[3].Key.Key) != 32 {
		t.Fatalf("workload = %+v", c)
	}
	if ci, _ := Parse([]byte(base + `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [] }`)); !ci.Clients[0].IsCI() {
		t.Fatal("a ci-repo client is CI")
	}
}

func TestWorkloadRejects(t *testing.T) {
	w := func(federation, allow string) string {
		return `
  - { name: w, kind: workload, federation: [ ` + federation + ` ], allow: [ ` + allow + ` ] }`
	}
	k3s := `{ oidc: { issuer: k3s, subject: s } }`
	cases := map[string]string{
		"no federation":              `
  - { name: w, kind: workload, allow: [] }`,
		"federation on a ci-repo":    `
  - { name: a, kind: ci-repo, handle_events: [push], federation: [ ` + k3s + ` ], allow: [] }`,
		"federation on an operator":  `
  - { name: o, kind: operator, headscale_login: x, federation: [ ` + k3s + ` ], allow: [] }`,
		"name with a colon":          `
  - { name: "w:x", kind: workload, federation: [ ` + k3s + ` ], allow: [] }`,
		"handle_events":              `
  - { name: w, kind: workload, handle_events: [push], federation: [ ` + k3s + ` ], allow: [] }`,
		"headscale_login":            `
  - { name: w, kind: workload, headscale_login: x, federation: [ ` + k3s + ` ], allow: [] }`,
		"node_keys":                  `
  - { name: w, kind: workload, node_keys: ["nodekey:` + strings.Repeat("ab", 32) + `"], federation: [ ` + k3s + ` ], allow: [] }`,
		"wildcard static":            w(k3s, `{ static: { name: "*" } }`),
		"wildcard repo":              w(k3s, `{ github: { repo: "*", permissions: { contents: read } } }`),
		"wildcard role":              w(k3s, `{ aws: { role: "*" } }`),
		"write on a protected repo":  w(k3s, `{ github: { repo: sherpas-gitops, permissions: { contents: write } } }`),
		"two methods in one entry":   w(`{ oidc: { issuer: k3s, subject: s }, aws: { role_arn: "arn:aws:iam::226016658082:role/r" } }`, ``),
		"empty entry":                w(`{}`, ``),
		"unknown issuer":             w(`{ oidc: { issuer: nope, subject: s } }`, ``),
		"empty subject":              w(`{ oidc: { issuer: k3s, subject: "" } }`, ``),
		"claim the broker checks":    w(`{ oidc: { issuer: k3s, subject: s, claims: { aud: x } } }`, ``),
		"empty claim value":          w(`{ oidc: { issuer: k3s, subject: s, claims: { repository: "" } } }`, ``),
		"role with a path":           w(`{ aws: { role_arn: "arn:aws:iam::226016658082:role/path/r" } }`, ``),
		"not an IAM ARN":             w(`{ aws: { role_arn: "arn:aws:sts::226016658082:assumed-role/r/s" } }`, ``),
		"short account id":           w(`{ aws: { role_arn: "arn:aws:iam::2260:role/r" } }`, ``),
		"key without prefix":         w(`{ key: { public_key: "`+strings.TrimPrefix(edKey, "ed25519:")+`" } }`, ``),
		"key too short":              w(`{ key: { public_key: "ed25519:AAAA" } }`, ``),
		"same subject twice":         `
  - { name: w1, kind: workload, federation: [ { oidc: { issuer: k3s, subject: s } } ], allow: [] }
  - { name: w2, kind: workload, federation: [ { oidc: { issuer: k3s, subject: s, claims: { x: y } } } ], allow: [] }`,
		"same role twice":            `
  - { name: w1, kind: workload, federation: [ { aws: { role_arn: "arn:aws:iam::226016658082:role/r" } } ], allow: [] }
  - { name: w2, kind: workload, federation: [ { aws: { role_arn: "arn:aws:iam::226016658082:role/r" } } ], allow: [] }`,
		"same key twice":             `
  - { name: w1, kind: workload, federation: [ { key: { public_key: "` + edKey + `" } } ], allow: [] }
  - { name: w2, kind: workload, federation: [ { key: { public_key: "` + edKey + `" } } ], allow: [] }`,
	}
	for name, clients := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(issuersYAML(t) + base + clients)); err == nil {
				t.Fatal("Parse accepted an invalid registry")
			}
		})
	}
}

func TestIssuerRejects(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	good := jwkstest.JSON(map[string]crypto.PublicKey{"k": &k.PublicKey})
	cases := map[string]string{
		"http url":             `[ { name: a, url: "http://x.example", jwks: '` + good + `' } ]`,
		"url with a query":     `[ { name: a, url: "https://x.example/?a=b", jwks: '` + good + `' } ]`,
		"no keys":              `[ { name: a, url: "https://x.example" } ]`,
		"both keys and uri":    `[ { name: a, url: "https://x.example", jwks: '` + good + `', jwks_uri: "https://x.example/jwks" } ]`,
		"http jwks_uri":        `[ { name: a, url: "https://x.example", jwks_uri: "http://x.example/jwks" } ]`,
		"weak inline key only": `[ { name: a, url: "https://x.example", jwks: '` + jwkstest.JSON(map[string]crypto.PublicKey{"w": &weak.PublicKey}) + `' } ]`,
		"bad name":             `[ { name: "A B", url: "https://x.example", jwks: '` + good + `' } ]`,
		"duplicate name":       `[ { name: a, url: "https://x.example", jwks: '` + good + `' }, { name: a, url: "https://y.example", jwks: '` + good + `' } ]`,
		"duplicate url":        `[ { name: a, url: "https://x.example", jwks: '` + good + `' }, { name: b, url: "https://x.example", jwks: '` + good + `' } ]`,
	}
	for name, issuers := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte("issuers: " + issuers + "\n" + base)); err == nil {
				t.Fatal("Parse accepted an invalid issuer")
			}
		})
	}
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./internal/registry/`
Expected: FAIL to compile, `r.Issuer undefined`.

- [ ] **Step 3: Implement** `internal/registry/workload.go`

```go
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
	iamPrincipal = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_-]+$`)
	// Claims the verifier checks itself; matching them in the registry would be misleading.
	reservedClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti"}
)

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
	names, urls := map[string]bool{}, map[string]bool{}
	for i := range r.Issuers {
		is := &r.Issuers[i]
		if !plainName.MatchString(is.Name) {
			return fmt.Errorf("issuer %q: name must match %s", is.Name, plainName)
		}
		if names[is.Name] || urls[is.URL] {
			return fmt.Errorf("issuer %q: duplicate name or url", is.Name)
		}
		names[is.Name], urls[is.URL] = true, true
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
	owner := map[string]string{}
	for i := range r.Clients {
		c := &r.Clients[i]
		for j := range c.Federation {
			id, err := c.Federation[j].validate(names)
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
func (f *Federation) validate(issuers map[string]bool) (string, error) {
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
		if !issuers[o.Issuer] {
			return "", fmt.Errorf("issuer %q is not in issuers", o.Issuer)
		}
		if o.Subject == "" {
			return "", errors.New("subject is empty")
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
		if !iamPrincipal.MatchString(f.AWS.RoleARN) {
			return "", fmt.Errorf("role_arn %q must match %s", f.AWS.RoleARN, iamPrincipal)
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

// httpsURL accepts an absolute https:// URL with no credentials, query or fragment.
func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
```

- [ ] **Step 4: Wire it into** `internal/registry/registry.go`

Add the fields:

```go
type Registry struct {
	Issuers       []Issuer       `yaml:"issuers"`
	Clients       []Client       `yaml:"clients"`
	StaticSecrets []StaticSecret `yaml:"static_secrets"`
	AWSRoles      []AWSRole      `yaml:"aws_roles"`
	Registered    []Registered   `yaml:"registered"`
}
```

and, in `Client`, after `HandleEvents`:

```go
	// Federation lists the identities a workload proves on the public listener.
	Federation []Federation `yaml:"federation"`
```

At the end of `func (r *Registry) validate() error`, replace the final `return nil` with:

```go
	return r.validateIdentities()
```

In `func (c Client) validate(...)`, add before `default:`:

```go
	case KindWorkload:
		if strings.Contains(c.Name, ":") {
			return errors.New("a workload name has no ':'")
		}
		if len(c.HandleEvents) != 0 {
			return errors.New("a workload has no handle_events")
		}
		if len(c.Federation) == 0 {
			return errors.New("a workload has at least one federation entry")
		}
```

change the `default:` error to

```go
		return fmt.Errorf("kind %q is not %s, %s, %s or %s", c.Kind, KindCIRepo, KindCIRepoPR, KindOperator, KindWorkload)
```

and after the `node_keys` checks add:

```go
	if c.Kind != KindWorkload && len(c.Federation) != 0 {
		return errors.New("only a workload has federation")
	}
```

The existing grant rules already refuse `*` and protected-repository writes to every non-operator, and `releasesItself` is false for a workload.

- [ ] **Step 5: Refuse a handle for a non-CI client in three places**

`internal/admin/admin.go`, `ciClient`:

```go
	if !ok || !c.IsCI() {
		return nil, fmt.Errorf("%q is not a CI client of the registry", name)
	}
```

`internal/material/material.go`, `parseHandles`, replace the operator check:

```go
		if !c.IsCI() {
			return nil, fmt.Errorf("%q is a %s client, not a CI client", name, c.Kind)
		}
```

`internal/identity/identity.go`, `Resolve`, replace the `snap.Registry.Client(name)` check:

```go
		c, ok := snap.Registry.Client(name)
		if !ok || !c.IsCI() {
			return nil, &Denied{http.StatusUnauthorized, "unknown broker handle"}
		}
```

- [ ] **Step 6: Add a workload to** `internal/registry/testdata/valid.yaml`

Append to `clients:` (after `loup`):

```yaml
  - name: deploy-bot
    kind: workload
    owner: loup-peluso
    federation:
      - oidc: { issuer: github-actions, subject: "repo:Les-Sherpas/sesame:ref:refs/heads/main", claims: { repository_owner_id: "80389571" } }
      - aws: { role_arn: "arn:aws:iam::226016658082:role/deploy-bot" }
      - key: { public_key: "ed25519:1OCpF6oPTec0bA0FmgR_1JZiJuCHANUerdilitNFIms" }
    allow:
      - static: { name: github-packages-read }
```

and at the top of the file:

```yaml
issuers:
  - { name: github-actions, url: https://token.actions.githubusercontent.com, jwks_uri: https://token.actions.githubusercontent.com/.well-known/jwks }

```

In `internal/registry/registry_test.go`, `TestLoadValid`: `len(r.Clients) != 5` and message `want 5`.
In `cmd/sesame/main_test.go`, `TestRegistryCommands`: the expected `ok: 4 clients` becomes `ok: 5 clients`.

- [ ] **Step 7: Tests for the three handle refusals**

`internal/identity/identity_test.go`, `TestResolve`: add `material.HashHandle("bh_wl"): "deploy-bot"` to `snap.Handles` and the case

```go
		{"handle naming a workload", wp, "Bearer bh_wl", "", 401},
```

`internal/material/material_test.go`, `TestLoadRejects`: add the case

```go
		"handle for a workload":    {"handles.json": `{"` + HashHandle("x") + `":"deploy-bot"}`},
```

`internal/admin/admin_test.go`: add a test that `IssueHandle(ctx, "deploy-bot")` fails with `not a CI client` before any SSM or Woodpecker call, built like the file's existing operator refusal test (read the file first and copy its setup).

- [ ] **Step 8: Run the tests**

Run: `gofmt -w internal cmd && go vet ./... && go test -race ./...`
Expected: PASS except `./internal/server/` `TestGoldenAPIResponses`, which fails until Task 3 regenerates the golden file (commit anyway; Task 3 follows).

- [ ] **Step 9: Commit** — message `feat(registry): issuers and workload clients with federation`

---
### Task 3: Registry view and web UI show workloads

**Files:**
- Modify: `internal/server/registry_view.go` (`clientView`, `buildRegistryView`)
- Modify (regenerated): `web/src/api/fixtures/registry.json`
- Modify: `web/src/api/schemas.ts`, `web/src/domain.ts`, `web/src/components/ui.tsx`, `web/src/pages/ClientsPage.tsx`, `web/src/pages/ClientPage.tsx`
- Test: `internal/server/registry_view_test.go`, `web/src/domain.test.ts`

**Interfaces:**
- Consumes: `registry.KindWorkload`, `registry.Federation` (Task 2).
- Produces: JSON `clients[]` entry for a workload: `{"name","kind":"workload","owner"?,"federation":[{"type":"oidc","issuer","subject","claims"?}|{"type":"aws","role_arn"}|{"type":"key","public_key"}],"allow"}`, with no `handle_events`/`handle_loaded`. TS: `type Federation`, `function federationLabel(f: Federation): string`.

- [ ] **Step 1: Go view.** In `registry_view.go` add to `clientView` (after `HandleLoaded`):

```go
	Federation []federationView `json:"federation,omitempty"`
```

update the `clientView` comment to `// clientView holds headscale_login and node_keys for an operator only, handle_events and handle_loaded for a CI client only, federation for a workload only.`, add

```go
// federationView is one identity of a workload, tagged by type: oidc carries issuer
// (the issuer's name), subject and claims, aws carries role_arn, key carries public_key.
type federationView struct {
	Type      string            `json:"type"`
	Issuer    string            `json:"issuer,omitempty"`
	Subject   string            `json:"subject,omitempty"`
	Claims    map[string]string `json:"claims,omitempty"`
	RoleARN   string            `json:"role_arn,omitempty"`
	PublicKey string            `json:"public_key,omitempty"`
}

func federationViews(fs []registry.Federation) []federationView {
	out := make([]federationView, 0, len(fs))
	for _, f := range fs {
		switch {
		case f.OIDC != nil:
			out = append(out, federationView{Type: "oidc", Issuer: f.OIDC.Issuer, Subject: f.OIDC.Subject, Claims: f.OIDC.Claims})
		case f.AWS != nil:
			out = append(out, federationView{Type: "aws", RoleARN: f.AWS.RoleARN})
		case f.Key != nil:
			out = append(out, federationView{Type: "key", PublicKey: f.Key.PublicKey})
		}
	}
	return out
}
```

and in `buildRegistryView` replace the operator `if/else` with:

```go
		switch c.Kind {
		case registry.KindOperator:
			v.HeadscaleLogin, v.NodeKeys = c.HeadscaleLogin, slices.Clone(c.NodeKeys)
		case registry.KindWorkload:
			v.Federation = federationViews(c.Federation)
		default:
			loaded := handled[c.Name]
			v.HandleEvents, v.HandleLoaded = slices.Clone(c.HandleEvents), &loaded
		}
```

- [ ] **Step 2: Go test.** In `TestRegistryView` (read it first), add assertions that the `deploy-bot` entry of the decoded response has `kind == "workload"`, three `federation` entries of types `oidc`, `aws`, `key` in that order, and neither `handle_events` nor `handle_loaded` keys (decode that client into `map[string]any` and check the keys are absent).

- [ ] **Step 3: Regenerate the golden files**

Run: `go test ./internal/server/ -run TestGoldenAPIResponses -update && go test ./internal/server/`
Expected: PASS; `git diff web/src/api/fixtures/registry.json` shows only the `deploy-bot` client added.

- [ ] **Step 4: Run the web checks to see them fail**

Run: `cd web && pnpm run test`
Expected: FAIL in `contract.test.ts` (the `workload` kind is not in the schema).

- [ ] **Step 5: Zod schema.** In `web/src/api/schemas.ts`:

```ts
/** One identity a workload proves on the public listener. */
const federationSchema = z.discriminatedUnion('type', [
  z.strictObject({
    type: z.literal('oidc'),
    issuer: name,
    subject: name,
    claims: z.record(name, name).optional(),
  }),
  z.strictObject({ type: z.literal('aws'), role_arn: name }),
  z.strictObject({ type: z.literal('key'), public_key: name }),
]);
export type Federation = z.output<typeof federationSchema>;

export const clientKindSchema = z.enum(['ci-repo', 'ci-repo-pr', 'operator', 'workload']);
```

and a third member of `clientSchema`:

```ts
  z.strictObject({
    ...clientBase,
    kind: z.literal('workload'),
    federation: z.array(federationSchema).min(1),
  }),
```

Update the `clientSchema` comment to: `/** An operator is a person on the tailnet; a CI client is a repository's broker handle; a workload proves itself on the public listener. */`

- [ ] **Step 6: Domain.** In `web/src/domain.ts` (import `type Federation`):

```ts
/** One line per identity: "<issuer> <subject> (claim=value, …)", "aws <arn>", "key <public key>". */
export function federationLabel(f: Federation): string {
  switch (f.type) {
    case 'oidc': {
      const claims = Object.entries(f.claims ?? {})
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}=${v}`);
      return `${f.issuer} ${f.subject}${claims.length ? ` (${claims.join(', ')})` : ''}`;
    }
    case 'aws':
      return `aws ${f.role_arn}`;
    case 'key':
      return `key ${f.public_key}`;
  }
}
```

In `matchesSearch`, add `...(c.kind === 'workload' ? c.federation.map(federationLabel) : [])` to `haystack`. In `attention`, change the handle check to `if ((c.kind === 'ci-repo' || c.kind === 'ci-repo-pr') && !c.handle_loaded)`.

- [ ] **Step 7: Components.** `web/src/components/ui.tsx`, `kindLabels`: add `workload: { label: 'workload', tone: 'neutral' },`.

`web/src/pages/ClientsPage.tsx`: rename the column `'Events / login'` to `'Events / login / identity'` and render it with a helper in the file:

```tsx
function who(c: Client): string {
  switch (c.kind) {
    case 'operator':
      return c.headscale_login;
    case 'workload':
      return c.federation.map(federationLabel).join('; ');
    case 'ci-repo':
    case 'ci-repo-pr':
      return c.handle_events.join(', ');
  }
}
```

(The lint rule `switch-exhaustiveness-check` does not count `default:` as covering a union: name both CI kinds.)

(`<Td mono>{who(c)}</Td>`; import `type Client` from `../api/schemas` and `federationLabel` from `../domain`), and the Handle cell renders the dash for `c.kind === 'operator' || c.kind === 'workload'`.

`web/src/pages/ClientPage.tsx`: turn the identity ternary into three branches; the workload branch renders:

```tsx
              <>
                <dt className="text-zinc-500">proves itself with</dt>
                <dd>
                  <ul className="space-y-1">
                    {client.federation.map((f) => (
                      <li key={federationLabel(f)} className="font-mono text-xs break-all">
                        {federationLabel(f)}
                      </li>
                    ))}
                  </ul>
                </dd>
                <dt className="text-zinc-500">served on</dt>
                <dd>the public listener only</dd>
              </>
```

Use `client.kind === 'operator' ? (…) : client.kind === 'workload' ? (…) : (…)`, and import `federationLabel` from `../domain`.

- [ ] **Step 8: Web tests.** In `web/src/api/contract.test.ts`, the expected list of client kinds in the fixture gains `'workload'` at its end. In `web/src/domain.test.ts`:
  - `clientsWithStatic(..., 'github-packages-read')` now ends with `'deploy-bot'`.
  - `names('loup')` has length 5.
  - add `expect(names('80389571')).toEqual(['deploy-bot']);` (search reaches federation claims).
  - `attention` expectation is unchanged (a workload has no handle to miss).
  - add:

```ts
describe('federationLabel', () => {
  it('names each identity on one line, claims sorted', () => {
    expect(
      federationLabel({ type: 'oidc', issuer: 'gha', subject: 's', claims: { b: '2', a: '1' } }),
    ).toBe('gha s (a=1, b=2)');
    expect(federationLabel({ type: 'aws', role_arn: 'arn:aws:iam::1:role/r' })).toBe(
      'aws arn:aws:iam::1:role/r',
    );
    expect(federationLabel({ type: 'key', public_key: 'ed25519:x' })).toBe('key ed25519:x');
  });
});
```

- [ ] **Step 9: Run the web checks**

Run: `cd web && pnpm run format && pnpm run check && pnpm build`
Expected: PASS (typecheck, lint, format, vitest, knip).

- [ ] **Step 10: Commit** — message `feat(ui): show workload clients and their identities`

---

### Task 4: Remote key sets (`jwks_uri`)

**Files:**
- Create: `internal/workload/remote.go`
- Test: `internal/workload/remote_test.go`

**Interfaces:**
- Consumes: `jwks.Parse`, `jwks.Set`, `jwkstest.JSON` (Task 1).
- Produces: `type workload.RemoteKeys struct { HTTP *http.Client; Now func() time.Time; OnError func(uri string, err error) }`; `func (r *RemoteKeys) Keys(ctx context.Context, uri, kid string) (jwks.Set, error)`.

- [ ] **Step 1: Write the failing test** `internal/workload/remote_test.go`

```go
package workload

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
)

type jwksServer struct {
	*httptest.Server
	hits atomic.Int32
	fail atomic.Bool
	doc  atomic.Value // string
}

func newJWKSServer(t *testing.T, keys map[string]crypto.PublicKey) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.doc.Store(jwkstest.JSON(keys))
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		if s.fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(s.doc.Load().(string)))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestRemoteKeysCachesAndRefetches(t *testing.T) {
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv := newJWKSServer(t, map[string]crypto.PublicKey{"k1": &k1.PublicKey})
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	var errs []string
	r := &RemoteKeys{HTTP: srv.Client(), Now: func() time.Time { return now }, OnError: func(uri string, err error) { errs = append(errs, err.Error()) }}
	uri := srv.URL + "/jwks"
	ctx := context.Background()

	if set, err := r.Keys(ctx, uri, "k1"); err != nil || set["k1"] == nil || srv.hits.Load() != 1 {
		t.Fatalf("first: %v, %v, hits %d", set, err, srv.hits.Load())
	}
	if _, err := r.Keys(ctx, uri, "k1"); err != nil || srv.hits.Load() != 1 {
		t.Fatalf("cached: %v, hits %d", err, srv.hits.Load())
	}
	// The issuer rotated: an unknown kid refetches, at most once a minute.
	srv.doc.Store(jwkstest.JSON(map[string]crypto.PublicKey{"k1": &k1.PublicKey, "k2": &k2.PublicKey}))
	now = now.Add(2 * time.Minute)
	if set, _ := r.Keys(ctx, uri, "k2"); set["k2"] == nil || srv.hits.Load() != 2 {
		t.Fatalf("rotation: %v, hits %d", set, srv.hits.Load())
	}
	now = now.Add(2 * time.Minute)
	if _, _ = r.Keys(ctx, uri, "k9"); srv.hits.Load() != 3 {
		t.Fatalf("unknown kid: hits %d, want 3", srv.hits.Load())
	}
	if _, _ = r.Keys(ctx, uri, "k9"); srv.hits.Load() != 3 {
		t.Fatalf("unknown kid within a minute: hits %d, want 3", srv.hits.Load())
	}
	// After an hour the set is refetched; a failure keeps the cached set and is reported.
	srv.fail.Store(true)
	now = now.Add(time.Hour)
	if set, err := r.Keys(ctx, uri, "k1"); err != nil || set["k1"] == nil || srv.hits.Load() != 4 || len(errs) != 1 {
		t.Fatalf("failed refresh: %v, %v, hits %d, errs %v", set, err, srv.hits.Load(), errs)
	}
}

func TestRemoteKeysWithoutASet(t *testing.T) {
	srv := newJWKSServer(t, nil)
	srv.fail.Store(true)
	r := &RemoteKeys{HTTP: srv.Client(), Now: time.Now}
	if _, err := r.Keys(context.Background(), srv.URL, "k1"); err == nil {
		t.Fatal("no set and a failing fetch must be an error")
	}
}
```

`jwkstest.JSON(nil)` renders `{"keys":[]}`; it is only served by the failing server.

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./internal/workload/`
Expected: FAIL to compile, `undefined: RemoteKeys`.

- [ ] **Step 3: Implement** `internal/workload/remote.go`

```go
package workload

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Les-Sherpas/sesame/internal/jwks"
)

const (
	remoteTTL    = time.Hour
	refetchEvery = time.Minute
	maxJWKSBytes = 1 << 20
)

// RemoteKeys fetches and caches the key sets of issuers declared with jwks_uri. HTTP
// should refuse redirects: a redirect could lead the fetch to a server the registry
// does not name.
type RemoteKeys struct {
	HTTP    *http.Client
	Now     func() time.Time
	OnError func(uri string, err error)

	mu   sync.Mutex
	sets map[string]*remoteSet
}

type remoteSet struct {
	mu      sync.Mutex
	keys    jwks.Set
	fetched time.Time
	tried   time.Time
}

// Keys returns the set at uri. The cached set serves while under an hour old and while
// it holds kid (any key when kid is empty); otherwise the set is refetched, at most once
// a minute per uri. A failed fetch keeps the cached set and is reported to OnError.
func (r *RemoteKeys) Keys(ctx context.Context, uri, kid string) (jwks.Set, error) {
	s := r.set(uri)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := r.Now()
	known := s.keys != nil
	if kid != "" {
		_, known = s.keys[kid]
	}
	if (!known || now.Sub(s.fetched) >= remoteTTL) && now.Sub(s.tried) >= refetchEvery {
		s.tried = now
		keys, err := r.fetch(context.WithoutCancel(ctx), uri)
		if err != nil {
			if r.OnError != nil {
				r.OnError(uri, err)
			}
		} else {
			s.keys, s.fetched = keys, now
		}
	}
	if s.keys == nil {
		return nil, fmt.Errorf("no key set from %s yet", uri)
	}
	return s.keys, nil
}

func (r *RemoteKeys) set(uri string) *remoteSet {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sets == nil {
		r.sets = map[string]*remoteSet{}
	}
	s, ok := r.sets[uri]
	if !ok {
		s = &remoteSet{}
		r.sets[uri] = s
	}
	return s
}

func (r *RemoteKeys) fetch(ctx context.Context, uri string) (jwks.Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", uri, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, err
	}
	return jwks.Parse(b)
}
```

Add a one-line package comment in `remote.go` only if `verifier.go` (Task 5) does not exist yet: `// Package workload authenticates the callers of the broker's public listener.` Task 5 moves it to `verifier.go`.

- [ ] **Step 4: Run the tests**

Run: `go test -race ./internal/workload/`
Expected: PASS.

- [ ] **Step 5: Commit** — message `feat(workload): fetch and cache jwks_uri key sets`

---
### Task 5: Verifier: issuer tokens and machine assertions

**Files:**
- Create: `internal/workload/verifier.go`, `internal/workload/jwt.go`
- Modify: `internal/workload/remote.go` (drop the package comment if Task 4 added it)
- Test: `internal/workload/jwt_test.go`

**Interfaces:**
- Consumes: `RemoteKeys` (Task 4); `registry.Issuer`, `registry.Federation`, `Registry.IssuerByURL`, `registry.KindWorkload` (Task 2); `identity.Denied`; `material.Snapshot`.
- Produces:
  - `const workload.AuthOIDC = "oidc"`, `AuthAssertion = "assertion"`, `AuthAWS = "aws"`, `AWSScheme = "Sesame-AWS-STS"`
  - `type workload.Identity struct { Auth, Issuer, Subject string }` (JSON `auth`, `issuer`, `subject`, all `omitempty`)
  - `type workload.Verifier struct { Audience string; Now func() time.Time; Started time.Time; JWKS *RemoteKeys; STS *http.Client }`
  - `func (v *Verifier) Resolve(r *http.Request, snap *material.Snapshot) (*registry.Client, Identity, error)`; the error is an `*identity.Denied` (401 bad or missing proof, 403 valid proof no workload claims). `Identity` carries what was verified so far, for the audit line.

- [ ] **Step 1: Write the failing test** `internal/workload/jwt_test.go`

```go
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
		{"other subject", rs(k3s(func(c jwt.MapClaims) { c["sub"] = "system:serviceaccount:x:y" })), "", 403},
		{"claim mismatch", rs(ci(func(c jwt.MapClaims) { c["repository_owner_id"] = "1" })), "", 403},
		{"claim missing", rs(ci(func(c jwt.MapClaims) { delete(c, "repository_owner_id") })), "", 403},
		{"claim not a string", rs(ci(func(c jwt.MapClaims) { c["repository_owner_id"] = 80389571 })), "", 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, id, err := f.resolve("Bearer " + tc.token)
			if tc.status != 0 {
				if status(err) != tc.status {
					t.Fatalf("err = %v, want status %d", err, tc.status)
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
```

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./internal/workload/`
Expected: FAIL to compile, `undefined: Verifier`.

- [ ] **Step 3: Implement** `internal/workload/verifier.go`

```go
// Package workload authenticates the callers of the broker's public listener: a token of
// a registered OIDC issuer, an assertion signed by a workload's Ed25519 key, or a signed
// STS GetCallerIdentity request. Every proof names the broker's public URL as its
// audience and resolves to one kind: workload client of the registry, or a refusal.
package workload

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Les-Sherpas/sesame/internal/identity"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	AuthOIDC      = "oidc"
	AuthAssertion = "assertion"
	AuthAWS       = "aws"
	// AWSScheme is the Authorization scheme of a signed GetCallerIdentity request.
	AWSScheme = "Sesame-AWS-STS"
)

// Identity is what a proof established, for the audit line and whoami: how the caller
// authenticated, who vouched (issuer URL, the workload itself, or the STS host) and the
// subject (token sub, workload name, or STS ARN).
type Identity struct {
	Auth    string `json:"auth,omitempty"`
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
}

type Verifier struct {
	// Audience is the broker's public URL; every proof must name it.
	Audience string
	Now      func() time.Time
	// Started is when the broker started: the jti memory begins then.
	Started time.Time
	// JWKS serves the issuers declared with jwks_uri.
	JWKS *RemoteKeys
	// STS sends the signed GetCallerIdentity requests; it should refuse redirects.
	STS *http.Client

	jtis jtiCache
}

// Resolve authenticates r against the registry in snap. A refusal is an *identity.Denied:
// 401 for a missing or invalid proof, 403 for a valid proof no workload claims.
func (v *Verifier) Resolve(r *http.Request, snap *material.Snapshot) (*registry.Client, Identity, error) {
	auth := r.Header.Get("Authorization")
	if raw, ok := strings.CutPrefix(auth, "Bearer "); ok && raw != "" {
		return v.bearer(r.Context(), raw, snap.Registry)
	}
	return nil, Identity{}, unauthorized("present a workload proof: Bearer <token> or " + AWSScheme + " <signed request>")
}

func unauthorized(reason string) error {
	return &identity.Denied{Status: http.StatusUnauthorized, Reason: reason}
}

func forbidden(reason string) error {
	return &identity.Denied{Status: http.StatusForbidden, Reason: reason}
}

// workloadFor returns the workload client with a federation entry match accepts. The
// registry allows each identity in one entry only, so there is at most one.
func workloadFor(reg *registry.Registry, match func(registry.Federation) bool) (*registry.Client, bool) {
	for i := range reg.Clients {
		c := &reg.Clients[i]
		if c.Kind != registry.KindWorkload {
			continue
		}
		for _, f := range c.Federation {
			if match(f) {
				return c, true
			}
		}
	}
	return nil, false
}

// jtiCache remembers each assertion until it expires, so that it is accepted once.
type jtiCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// use records the client's jti until exp (plus the leeway the parser grants) and reports
// whether it was new. Expired entries are dropped on the way.
func (j *jtiCache) use(client, jti string, exp, now time.Time) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.seen == nil {
		j.seen = map[string]time.Time{}
	}
	for k, until := range j.seen {
		if now.After(until) {
			delete(j.seen, k)
		}
	}
	key := client + "\x00" + jti
	if _, dup := j.seen[key]; dup {
		return false
	}
	j.seen[key] = exp.Add(leeway)
	return true
}
```

- [ ] **Step 4: Implement** `internal/workload/jwt.go`

```go
package workload

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	leeway           = 30 * time.Second
	maxTokenLife     = time.Hour
	maxAssertionLife = 5 * time.Minute
	maxJTILength     = 128
)

// bearer routes a JWT by its unverified iss: a registered issuer's URL, or the name of a
// workload holding a key. Nothing else in the token is read before its signature checks.
func (v *Verifier) bearer(ctx context.Context, raw string, reg *registry.Registry) (*registry.Client, Identity, error) {
	var peek jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &peek); err != nil {
		return nil, Identity{}, unauthorized("malformed token: " + err.Error())
	}
	if is, ok := reg.IssuerByURL(peek.Issuer); ok {
		return v.issuerToken(ctx, raw, is, reg)
	}
	if c, ok := reg.Client(peek.Issuer); ok && c.Kind == registry.KindWorkload &&
		slices.ContainsFunc(c.Federation, func(f registry.Federation) bool { return f.Key != nil }) {
		return v.assertion(raw, c)
	}
	return nil, Identity{}, unauthorized(fmt.Sprintf("iss %q is neither a registered issuer nor a workload with a key", peek.Issuer))
}

func (v *Verifier) parser(methods []string, extra ...jwt.ParserOption) *jwt.Parser {
	return jwt.NewParser(append([]jwt.ParserOption{
		jwt.WithValidMethods(methods), jwt.WithAudience(v.Audience), jwt.WithLeeway(leeway),
		jwt.WithTimeFunc(v.Now), jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
	}, extra...)...)
}

func (v *Verifier) issuerToken(ctx context.Context, raw string, is *registry.Issuer, reg *registry.Registry) (*registry.Client, Identity, error) {
	id := Identity{Auth: AuthOIDC, Issuer: is.URL}
	claims := jwt.MapClaims{}
	_, err := v.parser([]string{"RS256", "ES256"}, jwt.WithIssuer(is.URL)).ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return v.issuerKeys(ctx, is, kid)
	})
	if err == nil {
		err = lifetime(claims, maxTokenLife)
	}
	if err != nil {
		return nil, id, unauthorized("token: " + err.Error())
	}
	id.Subject, _ = claims.GetSubject()
	c, ok := workloadFor(reg, func(f registry.Federation) bool {
		return f.OIDC != nil && f.OIDC.Issuer == is.Name && f.OIDC.Subject == id.Subject && claimsMatch(claims, f.OIDC.Claims)
	})
	if !ok {
		return nil, id, forbidden(fmt.Sprintf("no workload federates subject %q of issuer %s with these claims", id.Subject, is.Name))
	}
	return c, id, nil
}

// issuerKeys returns the key named kid, or every key when the token names none.
func (v *Verifier) issuerKeys(ctx context.Context, is *registry.Issuer, kid string) (any, error) {
	set := is.Keys
	if set == nil {
		var err error
		if set, err = v.JWKS.Keys(ctx, is.JWKSURI, kid); err != nil {
			return nil, err
		}
	}
	if kid != "" {
		k, ok := set[kid]
		if !ok {
			return nil, fmt.Errorf("issuer %s has no key %q", is.Name, kid)
		}
		return k, nil
	}
	all := jwt.VerificationKeySet{}
	for _, k := range set {
		all.Keys = append(all.Keys, k)
	}
	return all, nil
}

func (v *Verifier) assertion(raw string, c *registry.Client) (*registry.Client, Identity, error) {
	id := Identity{Auth: AuthAssertion, Issuer: c.Name}
	keys := jwt.VerificationKeySet{}
	for _, f := range c.Federation {
		if f.Key != nil {
			keys.Keys = append(keys.Keys, f.Key.Key)
		}
	}
	var claims jwt.RegisteredClaims
	_, err := v.parser([]string{"EdDSA"}, jwt.WithSubject(c.Name)).ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) { return keys, nil })
	if err == nil {
		err = lifetime(&claims, maxAssertionLife)
	}
	if err == nil {
		switch {
		case claims.ID == "" || len(claims.ID) > maxJTILength:
			err = fmt.Errorf("jti must hold 1 to %d characters", maxJTILength)
		case claims.IssuedAt.Before(v.Started):
			err = errors.New("issued before the broker started, whose jti memory begins then")
		}
	}
	if err != nil {
		return nil, id, unauthorized("assertion: " + err.Error())
	}
	if !v.jtis.use(c.Name, claims.ID, claims.ExpiresAt.Time, v.Now()) {
		return nil, id, unauthorized("assertion: jti already used")
	}
	id.Subject = c.Name
	return c, id, nil
}

// lifetime requires iat and bounds exp - iat (the parser has required exp).
func lifetime(c jwt.Claims, limit time.Duration) error {
	iat, err := c.GetIssuedAt()
	if err != nil || iat == nil {
		return errors.New("token has no iat")
	}
	exp, err := c.GetExpirationTime()
	if err != nil || exp == nil {
		return errors.New("token has no exp")
	}
	if life := exp.Sub(iat.Time); life > limit {
		return fmt.Errorf("token lives %s, more than %s", life, limit)
	}
	return nil
}

// claimsMatch holds when every wanted claim is a string claim of the token with that value.
func claimsMatch(claims jwt.MapClaims, want map[string]string) bool {
	for k, v := range want {
		if got, ok := claims[k].(string); !ok || got != v {
			return false
		}
	}
	return true
}
```

- [ ] **Step 5: Run the tests**

Run: `go vet ./internal/workload/ && go test -race ./internal/workload/`
Expected: PASS.

- [ ] **Step 6: Commit** — message `feat(workload): verify issuer tokens and machine assertions`

---
### Task 6: Verifier: signed `GetCallerIdentity`

**Files:**
- Create: `internal/workload/aws.go`
- Modify: `internal/workload/verifier.go` (`Resolve` dispatches `AWSScheme`)
- Test: `internal/workload/aws_test.go`

**Interfaces:**
- Consumes: `Verifier`, `Identity`, `workloadFor`, `unauthorized`, `forbidden`, `AuthAWS`, `AWSScheme` (Task 5); `registry.AWSFederation` (Task 2).
- Produces: `type workload.SignedRequest struct { URL string; Headers map[string][]string; Body string }` (JSON `url`, `headers`, `body`); `const workload.STSBody = "Action=GetCallerIdentity&Version=2011-06-15"`; `const workload.AudienceHeader = "X-Sesame-Audience"`. The client (Task 9) builds a `SignedRequest`, JSON-encodes it, base64url-encodes (no padding) and sends `Authorization: Sesame-AWS-STS <that>`.

- [ ] **Step 1: Write the failing test** `internal/workload/aws_test.go`

```go
package workload

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fakeSTS answers GetCallerIdentity with arn, or with status when it is set.
type fakeSTS struct {
	arn    string
	status int
	calls  int
	got    *http.Request
	body   string
}

func (f *fakeSTS) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls++
	f.got = r
	b, _ := io.ReadAll(r.Body)
	f.body = string(b)
	if f.status != 0 {
		return &http.Response{StatusCode: f.status, Body: io.NopCloser(strings.NewReader(`<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code></Error></ErrorResponse>`)), Header: http.Header{}}, nil
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
		`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>` + f.arn +
			`</Arn><UserId>AROA:s</UserId><Account>226016658082</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))}, nil
}

func (f *fixture) signed(edit func(*SignedRequest)) SignedRequest {
	sr := SignedRequest{
		URL:  "https://sts.eu-west-3.amazonaws.com/",
		Body: STSBody,
		Headers: map[string][]string{
			"Content-Type":      {"application/x-www-form-urlencoded; charset=utf-8"},
			"X-Amz-Date":        {f.now.Add(-time.Minute).UTC().Format("20060102T150405Z")},
			"X-Sesame-Audience": {aud},
			"Authorization":     {"AWS4-HMAC-SHA256 Credential=ASIAX/20270110/eu-west-3/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-sesame-audience, Signature=00ff"},
		},
	}
	if edit != nil {
		edit(&sr)
	}
	return sr
}

func encode(sr SignedRequest) string {
	b, _ := json.Marshal(sr)
	return AWSScheme + " " + base64.RawURLEncoding.EncodeToString(b)
}

func TestAWSProof(t *testing.T) {
	f := newFixture(t)
	sts := &fakeSTS{arn: "arn:aws:sts::226016658082:assumed-role/report-lambda/1700000000"}
	f.v.STS = &http.Client{Transport: sts}

	c, id, err := f.resolve(encode(f.signed(nil)))
	if err != nil || c.Name != "report-lambda" {
		t.Fatalf("got %v, %v", c, err)
	}
	if id != (Identity{Auth: AuthAWS, Issuer: "sts.eu-west-3.amazonaws.com", Subject: sts.arn}) {
		t.Fatalf("identity = %+v", id)
	}
	if sts.got.URL.String() != "https://sts.eu-west-3.amazonaws.com/" || sts.got.Method != http.MethodPost || sts.body != STSBody ||
		sts.got.Header.Get("Authorization") == "" || sts.got.Header.Get(AudienceHeader) != aud {
		t.Fatalf("forwarded %s %s %q %v", sts.got.Method, sts.got.URL, sts.body, sts.got.Header)
	}

	refused := map[string]SignedRequest{
		"foreign host":              f.signed(func(s *SignedRequest) { s.URL = "https://sts.evil.example/" }),
		"look-alike host":           f.signed(func(s *SignedRequest) { s.URL = "https://sts.amazonaws.com.evil.example/" }),
		"http":                      f.signed(func(s *SignedRequest) { s.URL = "http://sts.amazonaws.com/" }),
		"query":                     f.signed(func(s *SignedRequest) { s.URL = "https://sts.amazonaws.com/?Action=GetCallerIdentity" }),
		"credentials in the url":    f.signed(func(s *SignedRequest) { s.URL = "https://a:b@sts.amazonaws.com/" }),
		"another action":            f.signed(func(s *SignedRequest) { s.Body = "Action=AssumeRole&Version=2011-06-15" }),
		"no audience":               f.signed(func(s *SignedRequest) { delete(s.Headers, "X-Sesame-Audience") }),
		"wrong audience":            f.signed(func(s *SignedRequest) { s.Headers["X-Sesame-Audience"] = []string{"https://other.example"} }),
		"two audiences":             f.signed(func(s *SignedRequest) { s.Headers["X-Sesame-Audience"] = []string{aud, aud} }),
		"audience not signed":       f.signed(func(s *SignedRequest) { s.Headers["Authorization"] = []string{"AWS4-HMAC-SHA256 Credential=A/x, SignedHeaders=content-type;host;x-amz-date, Signature=00"} }),
		"host not signed":           f.signed(func(s *SignedRequest) { s.Headers["Authorization"] = []string{"AWS4-HMAC-SHA256 Credential=A/x, SignedHeaders=x-amz-date;x-sesame-audience, Signature=00"} }),
		"not SigV4":                 f.signed(func(s *SignedRequest) { s.Headers["Authorization"] = []string{"Bearer x"} }),
		"signed six minutes ago":    f.signed(func(s *SignedRequest) { s.Headers["X-Amz-Date"] = []string{f.now.Add(-6 * time.Minute).Format("20060102T150405Z")} }),
		"signed six minutes ahead":  f.signed(func(s *SignedRequest) { s.Headers["X-Amz-Date"] = []string{f.now.Add(6 * time.Minute).Format("20060102T150405Z")} }),
		"no date":                   f.signed(func(s *SignedRequest) { delete(s.Headers, "X-Amz-Date") }),
	}
	for name, sr := range refused {
		t.Run(name, func(t *testing.T) {
			before := sts.calls
			if _, _, err := f.resolve(encode(sr)); status(err) != 401 {
				t.Fatalf("err = %v, want 401", err)
			}
			if sts.calls != before {
				t.Fatal("a refused request must not reach STS")
			}
		})
	}

	for name, auth := range map[string]string{
		"not base64":    AWSScheme + " !!!",
		"unknown field": AWSScheme + " " + base64.RawURLEncoding.EncodeToString([]byte(`{"url":"x","extra":1}`)),
	} {
		if _, _, err := f.resolve(auth); status(err) != 401 {
			t.Fatalf("%s: err = %v, want 401", name, err)
		}
	}

	sts.status = http.StatusForbidden
	if _, _, err := f.resolve(encode(f.signed(nil))); status(err) != 401 || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("STS refusal: err = %v, want 401 naming the STS error", err)
	}
	sts.status, sts.arn = 0, "arn:aws:sts::226016658082:assumed-role/other-role/s"
	if _, id, err := f.resolve(encode(f.signed(nil))); status(err) != 403 || id.Subject != sts.arn {
		t.Fatalf("unknown role: %+v, %v, want 403", id, err)
	}
}

func TestPrincipalARN(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:sts::226016658082:assumed-role/report-lambda/s": "arn:aws:iam::226016658082:role/report-lambda",
		"arn:aws:iam::226016658082:user/loup":                    "arn:aws:iam::226016658082:user/loup",
		"arn:aws:sts::226016658082:federated-user/x":             "",
		"arn:aws:iam::226016658082:root":                         "",
	} {
		if got, _ := principalARN(arn); got != want {
			t.Errorf("principalARN(%q) = %q, want %q", arn, got, want)
		}
	}
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./internal/workload/`
Expected: FAIL to compile, `undefined: SignedRequest`.

- [ ] **Step 3: Implement** `internal/workload/aws.go`

```go
package workload

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	// STSBody is the one request a caller may sign for the broker.
	STSBody = "Action=GetCallerIdentity&Version=2011-06-15"
	// AudienceHeader binds a signed request to this broker: it must be signed and name
	// the broker's public URL, so a request signed for another service is useless here.
	AudienceHeader = "X-Sesame-Audience"
	amzDate        = "20060102T150405Z"
	maxSigningSkew = 5 * time.Minute
)

var (
	stsHost     = regexp.MustCompile(`^sts(\.[a-z]{2}(-[a-z]+)+-[0-9])?\.amazonaws\.com$`)
	assumedRole = regexp.MustCompile(`^arn:aws:sts::([0-9]{12}):assumed-role/([A-Za-z0-9+=,.@_-]+)/[^/]+$`)
	iamUser     = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:user/[A-Za-z0-9+=,.@_-]+$`)
)

// SignedRequest is a GetCallerIdentity request its caller signed with SigV4 and did not
// send. The broker sends it: STS checks the signature and names the caller.
type SignedRequest struct {
	URL     string              `json:"url"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

func (v *Verifier) awsProof(ctx context.Context, enc string, reg *registry.Registry) (*registry.Client, Identity, error) {
	id := Identity{Auth: AuthAWS}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, id, unauthorized("signed request: not base64url")
	}
	var sr SignedRequest
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&sr); err != nil {
		return nil, id, unauthorized("signed request: " + err.Error())
	}
	req, err := v.stsRequest(ctx, sr)
	if err != nil {
		return nil, id, unauthorized("signed request: " + err.Error())
	}
	id.Issuer = req.URL.Host
	arn, err := v.callerARN(req)
	if err != nil {
		return nil, id, unauthorized("STS: " + err.Error())
	}
	id.Subject = arn
	principal, ok := principalARN(arn)
	c, found := workloadFor(reg, func(f registry.Federation) bool { return ok && f.AWS != nil && f.AWS.RoleARN == principal })
	if !found {
		return nil, id, forbidden(fmt.Sprintf("no workload federates %s", arn))
	}
	return c, id, nil
}

// stsRequest checks the signed request against everything the broker can check without
// the signature, and rebuilds it for sending.
func (v *Verifier) stsRequest(ctx context.Context, sr SignedRequest) (*http.Request, error) {
	u, err := url.Parse(sr.URL)
	if err != nil || u.Scheme != "https" || !stsHost.MatchString(u.Host) || u.Path != "/" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("url %q is not an STS endpoint", sr.URL)
	}
	if sr.Body != STSBody {
		return nil, errors.New("the body is not GetCallerIdentity")
	}
	h := http.Header{}
	for k, vs := range sr.Headers {
		for _, x := range vs {
			h.Add(k, x)
		}
	}
	if got := h.Values(AudienceHeader); len(got) != 1 || got[0] != v.Audience {
		return nil, fmt.Errorf("%s must be exactly %s", AudienceHeader, v.Audience)
	}
	signed, err := signedHeaders(h.Get("Authorization"))
	if err != nil {
		return nil, err
	}
	for _, need := range []string{"host", strings.ToLower(AudienceHeader)} {
		if !slices.Contains(signed, need) {
			return nil, fmt.Errorf("SignedHeaders lacks %s", need)
		}
	}
	at, err := time.Parse(amzDate, h.Get("X-Amz-Date"))
	if err != nil {
		return nil, errors.New("X-Amz-Date is missing or malformed")
	}
	if skew := v.Now().Sub(at); skew > maxSigningSkew || skew < -maxSigningSkew {
		return nil, fmt.Errorf("signed at %s, more than %s from now", at.Format(time.RFC3339), maxSigningSkew)
	}
	h.Del("Host")
	h.Del("Content-Length")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(sr.Body))
	if err != nil {
		return nil, err
	}
	req.Header = h
	return req, nil
}

func signedHeaders(authorization string) ([]string, error) {
	rest, ok := strings.CutPrefix(authorization, "AWS4-HMAC-SHA256 ")
	if !ok {
		return nil, errors.New("Authorization is not AWS4-HMAC-SHA256")
	}
	for _, part := range strings.Split(rest, ",") {
		if list, ok := strings.CutPrefix(strings.TrimSpace(part), "SignedHeaders="); ok {
			return strings.Split(list, ";"), nil
		}
	}
	return nil, errors.New("Authorization has no SignedHeaders")
}

func (v *Verifier) callerARN(req *http.Request) (string, error) {
	resp, err := v.STS.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Code string `xml:"Error>Code"`
		}
		_ = xml.Unmarshal(b, &e)
		return "", fmt.Errorf("HTTP %d %s", resp.StatusCode, e.Code)
	}
	var out struct {
		Arn string `xml:"GetCallerIdentityResult>Arn"`
	}
	if err := xml.Unmarshal(b, &out); err != nil || out.Arn == "" {
		return "", errors.New("no Arn in the GetCallerIdentity response")
	}
	return out.Arn, nil
}

// principalARN maps the caller STS names to the ARN the registry federates: the role of
// an assumed-role session, or an IAM user as is.
func principalARN(arn string) (string, bool) {
	if m := assumedRole.FindStringSubmatch(arn); m != nil {
		return "arn:aws:iam::" + m[1] + ":role/" + m[2], true
	}
	if iamUser.MatchString(arn) {
		return arn, true
	}
	return "", false
}
```

- [ ] **Step 4: Dispatch it.** In `verifier.go`, `Resolve`, before the final `return`:

```go
	if enc, ok := strings.CutPrefix(auth, AWSScheme+" "); ok && enc != "" {
		return v.awsProof(r.Context(), enc, snap.Registry)
	}
```

- [ ] **Step 5: Run the tests**

Run: `go vet ./internal/workload/ && go test -race ./internal/workload/`
Expected: PASS.

- [ ] **Step 6: Commit** — message `feat(workload): verify signed GetCallerIdentity requests`

---
### Task 7: Server: the public handler

**Files:**
- Modify: `internal/audit/audit.go` (`Event`)
- Modify: `internal/server/server.go` (`Server`, `Handler`, `authenticate`, the three vending handlers; new `PublicHandler`, `vend`, `wrap`, `authenticateWorkload`, `workloadWhoami`)
- Test: `internal/server/public_test.go` (new)

**Interfaces:**
- Consumes: `workload.Verifier`, `workload.Identity`, `workload.AuthOIDC`/`AuthAssertion` (Task 5); `jwkstest.JSON` (Task 1).
- Produces: `Server.Workload *workload.Verifier`; `func (s *Server) PublicHandler() http.Handler`; public `GET /v1/whoami` body `{"auth","issuer","subject","client"?,"denied"?}`; audit fields `auth`, `issuer`, `subject`, `forwarded_for`.

- [ ] **Step 1: Audit fields.** In `audit.Event`, after `Login`:

```go
	// Auth, Issuer and Subject name a public-listener caller (workload.Identity);
	// ForwardedFor is the X-Forwarded-For Traefik sets, informational only.
	Auth         string `json:"auth,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
	Subject      string `json:"subject,omitempty"`
	ForwardedFor string `json:"forwarded_for,omitempty"`
```

- [ ] **Step 2: Write the failing test** `internal/server/public_test.go`

```go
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

func TestTailnetDoesNotAdmitAWorkloadProof(t *testing.T) {
	f := setupPublic(t)
	rec := do(f.s, "GET", "/v1/secret/github-packages-read", woodpecker, strings.TrimPrefix(f.saToken(t, updaterSA), "Bearer "), "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("%d %s, want 401", rec.Code, rec.Body)
	}
}
```

The `github token without grant` case is 400 because the empty body fails to decode, which `decode` refuses after authentication; it shows the vending handlers run unchanged behind the workload authenticator.

- [ ] **Step 3: Run it to see it fail**

Run: `go test ./internal/server/`
Expected: FAIL to compile, `s.PublicHandler undefined`.

- [ ] **Step 4: Implement.** In `internal/server/server.go`:

Package comment: `// Package server is the broker's HTTP API: Handler on its tailnet listener, PublicHandler on its public listener.`

Add to `Server` (after `UI`):

```go
	// Workload authenticates the public listener's callers.
	Workload *workload.Verifier
```

Replace `Handler` and its wrapper with:

```go
// authenticator turns a request into an authenticated call or writes and audits its
// refusal. The tailnet and the public listener differ only in theirs.
type authenticator func(w http.ResponseWriter, r *http.Request, engine, target string) (*call, bool)

// Handler serves the tailnet listener: the vending routes, whoami, the registry and the
// web UI, for CI handles and operators.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.vend(mux, s.authenticate)
	mux.HandleFunc("GET /v1/whoami", s.whoami)
	mux.HandleFunc("GET /v1/registry", s.registryView)
	mux.Handle("GET /ui/", s.UI)
	mux.Handle("GET /{$}", http.RedirectHandler("/ui/", http.StatusFound))
	return s.wrap(mux, false)
}

// PublicHandler serves the public listener: the vending routes and whoami, for workloads
// only. Nothing an operator reads is routed here.
func (s *Server) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	s.vend(mux, s.authenticateWorkload)
	mux.HandleFunc("GET /v1/whoami", s.workloadWhoami)
	return s.wrap(mux, true)
}

func (s *Server) vend(mux *http.ServeMux, auth authenticator) {
	mux.HandleFunc("POST /v1/github/token", func(w http.ResponseWriter, r *http.Request) { s.githubToken(w, r, auth) })
	mux.HandleFunc("POST /v1/aws/creds", func(w http.ResponseWriter, r *http.Request) { s.awsCreds(w, r, auth) })
	mux.HandleFunc("GET /v1/secret/{name}", func(w http.ResponseWriter, r *http.Request) { s.secret(w, r, auth) })
}

// wrap sets Cache-Control: no-store on every response (the UI handler relaxes it for its
// hashed assets), including the 404 and 405 that ServeMux writes itself, and audits
// those too: every request to an unknown route leaves one audit line.
func (s *Server) wrap(mux *http.ServeMux, public bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(rec, r)
		ev := audit.Event{Event: "deny", Peer: r.RemoteAddr, Engine: "route", Target: r.Method + " " + r.URL.Path, Status: rec.status, Reason: http.StatusText(rec.status)}
		if public {
			ev.ForwardedFor = r.Header.Get("X-Forwarded-For")
		}
		s.Audit.Log(ev)
	})
}
```

Give `githubToken`, `awsCreds` and `secret` a third parameter `auth authenticator` and replace their `s.authenticate(w, r, …)` call with `auth(w, r, …)`. `registryView` keeps calling `s.authenticate`.

Extract the denial conversion from `authenticate` and add the workload authenticator and whoami:

```go
// denied returns err as the refusal it carries, a 403 for any other error.
func denied(err error) *identity.Denied {
	var d *identity.Denied
	if !errors.As(err, &d) {
		d = &identity.Denied{Status: http.StatusForbidden, Reason: err.Error()}
	}
	return d
}

func workloadEvent(r *http.Request, id workload.Identity) audit.Event {
	return audit.Event{Peer: r.RemoteAddr, ForwardedFor: r.Header.Get("X-Forwarded-For"), Auth: id.Auth, Issuer: id.Issuer, Subject: id.Subject}
}

func (s *Server) authenticateWorkload(w http.ResponseWriter, r *http.Request, engine, target string) (*call, bool) {
	snap := s.Store.Get()
	client, id, err := s.Workload.Resolve(r, snap)
	ev := workloadEvent(r, id)
	ev.Engine, ev.Target = engine, target
	if err != nil {
		d := denied(err)
		s.refuse(w, ev, d.Status, d.Reason)
		return nil, false
	}
	ev.Client = client.Name
	return &call{snap: snap, client: client, event: ev}, true
}

type workloadWhoamiResponse struct {
	workload.Identity
	Client string `json:"client,omitempty"`
	Denied string `json:"denied,omitempty"`
}

// workloadWhoami tells a public caller how its proof verifies, including why it would be
// refused.
func (s *Server) workloadWhoami(w http.ResponseWriter, r *http.Request) {
	client, id, err := s.Workload.Resolve(r, s.Store.Get())
	ev := workloadEvent(r, id)
	ev.Event, ev.Engine, ev.Status = "whoami", "whoami", http.StatusOK
	out := workloadWhoamiResponse{Identity: id}
	if err != nil {
		out.Denied, ev.Reason = err.Error(), err.Error()
	} else {
		out.Client, ev.Client = client.Name, client.Name
	}
	s.Audit.Log(ev)
	writeJSON(w, http.StatusOK, out)
}
```

In `authenticate`, replace its inline `errors.As` block with `d := denied(err)`. Import `github.com/Les-Sherpas/sesame/internal/workload`.

Update `audit.go`'s `Event values` comment only if a new value was added (none is).

- [ ] **Step 5: Run the tests**

Run: `go vet ./... && go test -race ./internal/server/ ./internal/audit/`
Expected: PASS, the existing tailnet tests included.

- [ ] **Step 6: Commit** — message `feat(server): public handler for workloads`

---

### Task 8: Broker: the public listener

**Files:**
- Modify: `cmd/sesame-broker/main.go`
- Test: `cmd/sesame-broker/main_test.go`

**Interfaces:**
- Consumes: `Server.PublicHandler`, `Server.Workload` (Task 7); `workload.Verifier`, `workload.RemoteKeys` (Tasks 4–6).
- Produces: env `PUBLIC_ADDR` (e.g. `:8080`; empty = no public listener) and `PUBLIC_URL` (the audience); `func publicAudience(addr, origin string) (string, error)`.

- [ ] **Step 1: Write the failing test.** Append to `cmd/sesame-broker/main_test.go`:

```go
func TestPublicAudience(t *testing.T) {
	for _, tc := range []struct{ addr, origin, want string; ok bool }{
		{"", "", "", true},
		{":8080", "https://sesame.sherpas.com", "https://sesame.sherpas.com", true},
		{":8080", "https://sesame.sherpas.com/", "", false},
		{":8080", "http://sesame.sherpas.com", "", false},
		{":8080", "https://sesame.sherpas.com/v1", "", false},
		{":8080", "https://sesame.sherpas.com?x=1", "", false},
		{":8080", "", "", false},
		{"", "https://sesame.sherpas.com", "", false},
	} {
		got, err := publicAudience(tc.addr, tc.origin)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("publicAudience(%q, %q) = %q, %v", tc.addr, tc.origin, got, err)
		}
	}
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./cmd/sesame-broker/`
Expected: FAIL, `undefined: publicAudience`.

- [ ] **Step 3: Implement.** In `main.go`:

Package comment, second line: `// serving the API of internal/server on port 80 of its tailnet address and, with PUBLIC_ADDR set, the workload routes on a public listener behind the cluster's ingress.`

```go
// publicAudience checks the public listener's settings: both empty (no public listener),
// or an address and the https:// origin every proof must name as its audience.
func publicAudience(addr, origin string) (string, error) {
	if addr == "" {
		if origin != "" {
			return "", errors.New("PUBLIC_URL is set without PUBLIC_ADDR")
		}
		return "", nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("PUBLIC_URL %q must be an https:// origin with no path", origin)
	}
	return origin, nil
}
```

In `run`, right after the `appID` parse:

```go
	publicAddr := os.Getenv("PUBLIC_ADDR")
	audience, err := publicAudience(publicAddr, os.Getenv("PUBLIC_URL"))
	if err != nil {
		return err
	}
```

After `api` is built:

```go
	// One client for STS and the issuers' key sets: a redirect would send the request to
	// a host the broker did not check.
	outbound := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	api.Workload = &workload.Verifier{
		Audience: audience, Now: time.Now, Started: time.Now(), STS: outbound,
		JWKS: &workload.RemoteKeys{HTTP: outbound, Now: time.Now, OnError: func(uri string, err error) {
			log.Log(audit.Event{Event: "error", Engine: "jwks", Target: uri, Reason: err.Error()})
		}},
	}
```

Replace the single `hs` server and its shutdown goroutine with:

```go
	servers := []*http.Server{{Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second}}
	listeners := []net.Listener{ln}
	if audience != "" {
		pln, err := net.Listen("tcp", publicAddr)
		if err != nil {
			return fmt.Errorf("public listen: %w", err)
		}
		servers = append(servers, &http.Server{Handler: api.PublicHandler(), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10})
		listeners = append(listeners, pln)
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, hs := range servers {
			_ = hs.Shutdown(shutdown)
		}
	}()
	errs := make(chan error, len(servers))
	for i, hs := range servers {
		go func() { errs <- hs.Serve(listeners[i]) }()
	}
	for range servers {
		if err := <-errs; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	return nil
```

Imports: add `net`, `net/url`, `github.com/Les-Sherpas/sesame/internal/workload`.

- [ ] **Step 4: Run the tests**

Run: `go vet ./cmd/sesame-broker/ && go test ./cmd/sesame-broker/`
Expected: PASS.

- [ ] **Step 5: Commit** — message `feat(broker): public listener on PUBLIC_ADDR for PUBLIC_URL`

---
### Task 9: Client: `SESAME_AUTH` provers, `keygen`, workload `whoami`

**Files:**
- Create: `internal/client/prove.go`, `internal/client/prove_test.go`
- Modify: `internal/client/client.go` (`Client`, `FromEnv`, `WhoAmI`, `do`), `internal/client/client_test.go` (`FromEnv` returns an error)
- Modify: `cmd/sesame/main.go` (`run`, `usage`), `cmd/sesame/commands.go` (`cmdWhoami`, `cmdLs`, new `cmdKeygen`)
- Test: `cmd/sesame/main_test.go`

**Interfaces:**
- Consumes: `workload.SignedRequest`, `workload.STSBody`, `workload.AudienceHeader`, `workload.AWSScheme` (Task 6); `server.Server.PublicHandler` (Task 7) in tests.
- Produces:
  - `type client.Prover interface { Authorization(ctx context.Context) (string, error) }` (the full `Authorization` header value)
  - `client.K8sToken{Path}`, `client.GitHubActions{RequestURL, RequestToken, Audience string; HTTP *http.Client}`, `client.AWS{Audience, Region string; Credentials aws.CredentialsProvider; Now func() time.Time}`, `client.Assertion{Client, KeyFile, Audience string; Now func() time.Time}`
  - `const client.DefaultK8sToken = "/var/run/secrets/sesame/token"`
  - `func client.GenerateKey(path string) (publicKey string, err error)`, `func client.ReadKey(path string) (ed25519.PrivateKey, error)`
  - `func client.FromEnv(getenv func(string) string) (*Client, error)`

- [ ] **Step 1: Write the failing test** `internal/client/prove_test.go`

```go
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
	c, _ = FromEnv(env("SESAME_AUTH", "key:mac-build:/k.pem", "SESAME_URL", aud + "/"))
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
```

In `client_test.go`, `TestDefaultURLConnectsOnlyInsideTheTailnet`: change both `FromEnv(...)` calls to `c, err := FromEnv(...)` / `explicit, err := FromEnv(...)` with `if err != nil { t.Fatal(err) }`.

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./internal/client/`
Expected: FAIL to compile (`undefined: GenerateKey`, `FromEnv` returns one value).

- [ ] **Step 3: Implement** `internal/client/prove.go`

```go
package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/workload"
)

// DefaultK8sToken is where a pod mounts the projected ServiceAccount token whose
// audience is the broker's public URL.
const DefaultK8sToken = "/var/run/secrets/sesame/token"

// Prover gives the Authorization header that proves a workload's identity to the
// broker's public listener. It is called once per request: tokens rotate and assertions
// are single use.
type Prover interface {
	Authorization(ctx context.Context) (string, error)
}

// proverFromEnv builds the proof SESAME_AUTH names, for the broker whose public URL is
// audience.
func proverFromEnv(mode, audience string, getenv func(string) string) (Prover, error) {
	kind, arg, _ := strings.Cut(mode, ":")
	switch kind {
	case "k8s":
		if arg == "" {
			arg = DefaultK8sToken
		}
		return K8sToken{Path: arg}, nil
	case "github-actions":
		u, tok := getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		if arg != "" || u == "" || tok == "" {
			return nil, errors.New("SESAME_AUTH=github-actions needs ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN: give the job `permissions: id-token: write`")
		}
		return &GitHubActions{RequestURL: u, RequestToken: tok, Audience: audience, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
	case "aws":
		if arg != "" {
			return nil, errors.New("SESAME_AUTH=aws takes no argument: the region comes from AWS_REGION")
		}
		return &AWS{Audience: audience, Region: getenv("AWS_REGION"), Now: time.Now}, nil
	case "key":
		name, file, ok := strings.Cut(arg, ":")
		if !ok || name == "" || file == "" {
			return nil, errors.New("SESAME_AUTH=key:<client>:<private key file>")
		}
		return &Assertion{Client: name, KeyFile: file, Audience: audience, Now: time.Now}, nil
	}
	return nil, fmt.Errorf("SESAME_AUTH=%q: want k8s[:<token file>], github-actions, aws or key:<client>:<file>", mode)
}

// K8sToken presents the projected ServiceAccount token at Path, reread on every call
// because kubelet rotates it.
type K8sToken struct{ Path string }

func (k K8sToken) Authorization(context.Context) (string, error) {
	b, err := os.ReadFile(k.Path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("%s is empty", k.Path)
	}
	return "Bearer " + tok, nil
}

// GitHubActions asks the job's OIDC endpoint for a token whose audience is the broker.
type GitHubActions struct {
	RequestURL, RequestToken, Audience string
	HTTP                               *http.Client
}

func (g *GitHubActions) Authorization(ctx context.Context) (string, error) {
	u, err := url.Parse(g.RequestURL)
	if err != nil {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
	}
	q := u.Query()
	q.Set("audience", g.Audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "bearer "+g.RequestToken)
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("GitHub OIDC token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub OIDC token: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil || out.Value == "" {
		return "", errors.New("GitHub OIDC token: no value in the response")
	}
	return "Bearer " + out.Value, nil
}

// AWS signs a GetCallerIdentity request bound to the broker, with the SDK's default
// credentials unless Credentials is set. The broker sends it to STS.
type AWS struct {
	Audience, Region string
	Credentials      aws.CredentialsProvider
	Now              func() time.Time
}

func (a *AWS) Authorization(ctx context.Context) (string, error) {
	provider := a.Credentials
	if provider == nil {
		cfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return "", fmt.Errorf("AWS credentials: %w", err)
		}
		provider = cfg.Credentials
	}
	creds, err := provider.Retrieve(ctx)
	if err != nil {
		return "", fmt.Errorf("AWS credentials: %w", err)
	}
	host, region := "sts.amazonaws.com", "us-east-1"
	if a.Region != "" {
		host, region = "sts."+a.Region+".amazonaws.com", a.Region
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader(workload.STSBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set(workload.AudienceHeader, a.Audience)
	sum := sha256.Sum256([]byte(workload.STSBody))
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), "sts", region, a.Now()); err != nil {
		return "", err
	}
	b, err := json.Marshal(workload.SignedRequest{URL: req.URL.String(), Headers: req.Header, Body: workload.STSBody})
	if err != nil {
		return "", err
	}
	return workload.AWSScheme + " " + base64.RawURLEncoding.EncodeToString(b), nil
}

// Assertion signs a one-minute, single-use JWT with the workload's Ed25519 key.
type Assertion struct {
	Client, KeyFile, Audience string
	Now                       func() time.Time
}

func (a *Assertion) Authorization(context.Context) (string, error) {
	key, err := ReadKey(a.KeyFile)
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	now := a.Now()
	s, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{
		Issuer: a.Client, Subject: a.Client, Audience: jwt.ClaimStrings{a.Audience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: hex.EncodeToString(jti),
	}).SignedString(key)
	if err != nil {
		return "", err
	}
	return "Bearer " + s, nil
}

// GenerateKey writes a new Ed25519 private key to path (PKCS#8 PEM, mode 0600, never over
// an existing file) and returns its public key as the registry's public_key value.
func GenerateKey(path string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return "ed25519:" + base64.RawURLEncoding.EncodeToString(pub), nil
}

func ReadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s is not a PKCS#8 PEM private key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	ed, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, not an Ed25519 key", path, k)
	}
	return ed, nil
}
```

- [ ] **Step 4: Update** `internal/client/client.go`

`Client` gains, after `Handle`:

```go
	// Prover proves a workload on the public listener (SESAME_AUTH); Handle is then empty.
	Prover Prover
```

`FromEnv` becomes:

```go
// FromEnv reads SESAME_URL, SESAME_HANDLE (a CI repository's sesame_client secret) and
// SESAME_AUTH. With SESAME_AUTH the client is a workload: SESAME_URL must be the broker's
// public https:// URL, which is also the audience of every proof. Without either, the
// client calls DefaultURL and connects only to a tailnet address, whatever the name
// resolved to; an explicit SESAME_URL (a CI node's sesame proxy, a test broker) is used
// as given.
func FromEnv(getenv func(string) string) (*Client, error) {
	hc := &http.Client{Timeout: 30 * time.Second}
	base := strings.TrimRight(getenv("SESAME_URL"), "/")
	if mode := getenv("SESAME_AUTH"); mode != "" {
		if getenv("SESAME_HANDLE") != "" {
			return nil, errors.New("SESAME_AUTH and SESAME_HANDLE are exclusive: a workload has no handle")
		}
		if u, err := url.Parse(base); base == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, errors.New("SESAME_AUTH needs SESAME_URL, the broker's public https:// URL")
		}
		p, err := proverFromEnv(mode, base, getenv)
		if err != nil {
			return nil, err
		}
		return &Client{BaseURL: base, Prover: p, HTTP: hc}, nil
	}
	if base == "" {
		base = DefaultURL
		hc.Transport = tailnetOnly()
	}
	return &Client{BaseURL: base, Handle: getenv("SESAME_HANDLE"), HTTP: hc}, nil
}
```

`WhoAmI` gains:

```go
	// Auth, Issuer and Subject describe a workload's proof on the public listener.
	Auth    string `json:"auth"`
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
```

In `do`, replace the `Handle` header block with:

```go
	switch {
	case c.Prover != nil:
		h, err := c.Prover.Authorization(ctx)
		if err != nil {
			return fmt.Errorf("proof: %w", err)
		}
		req.Header.Set("Authorization", h)
	case c.Handle != "":
		req.Header.Set("Authorization", "Bearer "+c.Handle)
	}
```

Add `"errors"` to the imports.

- [ ] **Step 5: Run the client tests**

Run: `go test -race ./internal/client/`
Expected: PASS.

- [ ] **Step 6: CLI.** In `cmd/sesame/main.go`, `run`: drop the eager `c := client.FromEnv(getenv)`; the broker commands build it:

```go
	var err error
	switch args[0] {
	case "mint", "aws", "get", "whoami":
		var c *client.Client
		if c, err = client.FromEnv(getenv); err == nil {
			err = brokerCommand(ctx, c, args, stdout)
		}
	case "keygen":
		err = cmdKeygen(args[1:], stdout)
	case "ls":
	…(the other cases unchanged)
```

with

```go
func brokerCommand(ctx context.Context, c *client.Client, args []string, stdout io.Writer) error {
	switch args[0] {
	case "mint":
		return cmdMint(ctx, c, args[1:], stdout)
	case "aws":
		return cmdAWS(ctx, c, args[1:], stdout)
	case "get":
		return cmdGet(ctx, c, args[1:], stdout)
	default:
		return cmdWhoami(ctx, c, stdout)
	}
}
```

`usage` gains `  sesame keygen <private-key-file>` (after `whoami`) and a closing paragraph:

```
environment:
  SESAME_URL     broker URL (default: the tailnet name)
  SESAME_HANDLE  a CI repository's handle
  SESAME_AUTH    a workload's proof, with SESAME_URL=https://sesame.sherpas.com:
                 k8s[:<token file>] | github-actions | aws | key:<client>:<private key file>
```

In `cmd/sesame/commands.go`:

```go
// cmdKeygen writes a workload's new Ed25519 key and prints the registry line for it.
func cmdKeygen(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: sesame keygen <private-key-file>")
	}
	pub, err := client.GenerateKey(args[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "public_key: %s\n", pub)
	return nil
}
```

`cmdWhoami`, before the node line:

```go
	if w.Auth != "" {
		fmt.Fprintf(stdout, "auth:    %s\nissuer:  %s\nsubject: %s\n", w.Auth, w.Issuer, w.Subject)
	} else {
		// An operator pins node_key in the registry (node_keys) to be admitted from this device.
		fmt.Fprintf(stdout, "node:   %s\nkey:    %s\ntags:   %s\nlogin:  %s\n", w.Node, w.NodeKey, strings.Join(w.Tags, ","), w.Login)
	}
```

(the existing node line and comment move into the `else`).

`cmdLs`: the `who` column of a workload lists its identities:

```go
		switch c.Kind {
		case registry.KindOperator:
			who = c.HeadscaleLogin
		case registry.KindWorkload:
			who = federation(c)
		}
```

with

```go
func federation(c registry.Client) string {
	var out []string
	for _, f := range c.Federation {
		switch {
		case f.OIDC != nil:
			out = append(out, f.OIDC.Issuer+":"+f.OIDC.Subject)
		case f.AWS != nil:
			out = append(out, f.AWS.RoleARN)
		case f.Key != nil:
			out = append(out, "key")
		}
	}
	return strings.Join(out, " ")
}
```

and rename the header column `EVENTS / LOGIN` to `EVENTS / LOGIN / IDENTITY`. `cmdRegistry`'s summary adds `%d issuers` (`len(r.Issuers)`) before `%d clients`; in `TestRegistryCommands` the expected `ok: 5 clients` becomes `ok: 1 issuers, 5 clients`.

- [ ] **Step 7: CLI tests.** Append to `cmd/sesame/main_test.go`:

```go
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
```

Imports to add: `path/filepath`, `github.com/Les-Sherpas/sesame/internal/client`, `github.com/Les-Sherpas/sesame/internal/registry`.

- [ ] **Step 8: Run the tests**

Run: `go vet ./... && go test -race ./internal/client/ ./cmd/sesame/`
Expected: PASS.

- [ ] **Step 9: Commit** — message `feat(sesame): SESAME_AUTH workload proofs and keygen`

---

### Task 10: Documentation and full check

**Files:**
- Modify: `README.md`, `docs/specs/2026-12-14-workload-access-design.md`

- [ ] **Step 1: README.** After `## Registry rules`, add:

````markdown
## Workload access

Callers outside the tailnet use the public listener (`PUBLIC_ADDR`, behind the cluster's
ingress at `PUBLIC_URL`, `https://sesame.sherpas.com`). It serves `GET /v1/secret/{name}`,
`POST /v1/github/token`, `POST /v1/aws/creds` and `GET /v1/whoami`, to `kind: workload`
clients only. A workload proves who it is on every request; every proof names `PUBLIC_URL`
as its audience.

| `SESAME_AUTH` | Proof | Registry entry |
|---|---|---|
| `k8s[:<file>]` | projected ServiceAccount token (default `/var/run/secrets/sesame/token`) | `oidc: { issuer: k3s, subject: system:serviceaccount:<ns>:<sa> }` |
| `github-actions` | the job's OIDC token (`permissions: id-token: write`) | `oidc: { issuer: github-actions, subject: repo:Les-Sherpas/<repo>:…, claims: { repository_owner_id: "80389571" } }` |
| `aws` | `GetCallerIdentity` signed with the default credential chain | `aws: { role_arn: arn:aws:iam::<account>:role/<role> }` |
| `key:<client>:<file>` | a one-minute assertion signed with the key `sesame keygen <file>` wrote | `key: { public_key: ed25519:… }` |

Issuers are declared once under `issuers:` with an inline `jwks` (k3s:
`kubectl get --raw /openid/v1/jwks`, updated when the cluster's signing key rotates) or a
`jwks_uri`. A workload never holds a `*` grant and writes no protected repository; each
identity belongs to one workload.
````

- [ ] **Step 2: Spec.** In the spec's Registry validation list, replace "One identity, one client: the same `(issuer, subject, claims)`, `role_arn` or `public_key` in two entries is an error." with "One identity, one client: the same `(issuer, subject)` (whatever the claims), `role_arn` or `public_key` in two entries is an error."

- [ ] **Step 3: Full check**

Run: `gofmt -l . && go vet ./... && go test -race ./... && (cd web && pnpm run check && pnpm build)`
Expected: `gofmt -l` prints nothing; everything else passes.

- [ ] **Step 4: Commit** — message `docs: workload access`
