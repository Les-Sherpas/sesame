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
		"no federation": `
  - { name: w, kind: workload, allow: [] }`,
		"federation on a ci-repo": `
  - { name: a, kind: ci-repo, handle_events: [push], federation: [ ` + k3s + ` ], allow: [] }`,
		"federation on an operator": `
  - { name: o, kind: operator, headscale_login: x, federation: [ ` + k3s + ` ], allow: [] }`,
		"name with a colon": `
  - { name: "w:x", kind: workload, federation: [ ` + k3s + ` ], allow: [] }`,
		"handle_events": `
  - { name: w, kind: workload, handle_events: [push], federation: [ ` + k3s + ` ], allow: [] }`,
		"headscale_login": `
  - { name: w, kind: workload, headscale_login: x, federation: [ ` + k3s + ` ], allow: [] }`,
		"node_keys": `
  - { name: w, kind: workload, node_keys: ["nodekey:` + strings.Repeat("ab", 32) + `"], federation: [ ` + k3s + ` ], allow: [] }`,
		"wildcard static":           w(k3s, `{ static: { name: "*" } }`),
		"wildcard repo":             w(k3s, `{ github: { repo: "*", permissions: { contents: read } } }`),
		"wildcard role":             w(k3s, `{ aws: { role: "*" } }`),
		"write on a protected repo": w(k3s, `{ github: { repo: sherpas-gitops, permissions: { contents: write } } }`),
		"two methods in one entry":  w(`{ oidc: { issuer: k3s, subject: s }, aws: { role_arn: "arn:aws:iam::226016658082:role/r" } }`, ``),
		"empty entry":               w(`{}`, ``),
		"unknown issuer":            w(`{ oidc: { issuer: nope, subject: s } }`, ``),
		"empty subject":             w(`{ oidc: { issuer: k3s, subject: "" } }`, ``),
		"claim the broker checks":   w(`{ oidc: { issuer: k3s, subject: s, claims: { aud: x } } }`, ``),
		"empty claim value":         w(`{ oidc: { issuer: k3s, subject: s, claims: { repository: "" } } }`, ``),
		"role with a path":          w(`{ aws: { role_arn: "arn:aws:iam::226016658082:role/path/r" } }`, ``),
		"not an IAM ARN":            w(`{ aws: { role_arn: "arn:aws:sts::226016658082:assumed-role/r/s" } }`, ``),
		"short account id":          w(`{ aws: { role_arn: "arn:aws:iam::2260:role/r" } }`, ``),
		"key without prefix":        w(`{ key: { public_key: "`+strings.TrimPrefix(edKey, "ed25519:")+`" } }`, ``),
		"key too short":             w(`{ key: { public_key: "ed25519:AAAA" } }`, ``),
		"same subject twice": `
  - { name: w1, kind: workload, federation: [ { oidc: { issuer: k3s, subject: s } } ], allow: [] }
  - { name: w2, kind: workload, federation: [ { oidc: { issuer: k3s, subject: s, claims: { x: y } } } ], allow: [] }`,
		"same role twice": `
  - { name: w1, kind: workload, federation: [ { aws: { role_arn: "arn:aws:iam::226016658082:role/r" } } ], allow: [] }
  - { name: w2, kind: workload, federation: [ { aws: { role_arn: "arn:aws:iam::226016658082:role/r" } } ], allow: [] }`,
		"same key twice": `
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

// A workload signs apt Releases only as a GitHub Actions job of an environment running a
// pinned workflow file: every identity it holds must be one, since any of them reaches
// the grant.
func TestWorkloadAptSign(t *testing.T) {
	const release = `{ oidc: { issuer: gha, subject: "repo:Les-Sherpas@80389571/overlord@1494274056:environment:release", claims: { repository_owner_id: "80389571" }, workflow: .github/workflows/release.yml } }`
	signer := func(federation, allow string) string {
		return `
  - { name: overlord-release, kind: workload, federation: [ ` + federation + ` ], allow: [ ` + allow + ` ] }`
	}
	grant := `{ apt_sign: { key: apt-key, suites: [overlord] } }`
	cases := map[string]struct{ clients, want string }{
		"environment job, pinned workflow": {signer(release, grant), ""},
		"legacy subject form":              {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas/overlord:environment:release", workflow: .github/workflows/release.yml } }`, grant), ""},
		"owner id without repo id":         {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas@80389571/overlord:environment:release", workflow: .github/workflows/release.yml } }`, grant), "job of a GitHub environment"},
		"immutable branch subject":         {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas@80389571/overlord@1494274056:ref:refs/heads/main", workflow: .github/workflows/release.yml } }`, grant), "job of a GitHub environment"},
		"pinned workflow without apt_sign": {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas/sesame:ref:refs/heads/main", workflow: .github/workflows/ci.yaml } }`, ``), ""},
		"k3s service account":              {signer(`{ oidc: { issuer: k3s, subject: s } }`, grant), "GitHub Actions token only"},
		"Ed25519 key":                      {signer(`{ key: { public_key: "`+edKey+`" } }`, grant), "GitHub Actions token only"},
		"AWS role":                         {signer(`{ aws: { role_arn: "arn:aws:iam::226016658082:role/r" } }`, grant), "GitHub Actions token only"},
		"a second, non-GitHub identity":    {signer(release+`, { key: { public_key: "`+edKey+`" } }`, grant), "GitHub Actions token only"},
		"branch subject":                   {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas/overlord:ref:refs/heads/main", workflow: .github/workflows/release.yml } }`, grant), "job of a GitHub environment"},
		"pull request subject":             {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas/overlord:pull_request", workflow: .github/workflows/release.yml } }`, grant), "job of a GitHub environment"},
		"no workflow":                      {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas/overlord:environment:release" } }`, grant), "pins the workflow file"},
		"workflow outside .github":         {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas/overlord:environment:release", workflow: release.yml } }`, grant), "must match"},
		"workflow with a ref":              {signer(`{ oidc: { issuer: gha, subject: "repo:Les-Sherpas/overlord:environment:release", workflow: .github/workflows/release.yml@refs/heads/main } }`, grant), "must match"},
		"workflow on a k3s identity":       {signer(`{ oidc: { issuer: k3s, subject: s, workflow: .github/workflows/release.yml } }`, ``), "only a federation of the GitHub Actions issuer"},
		"wildcard suite":                   {signer(release, `{ apt_sign: { key: apt-key, suites: ["*"] } }`), "for operators only"},
		"wildcard key":                     {signer(release, `{ apt_sign: { key: "*", suites: [overlord] } }`), "for operators only"},
		"a static gpg-key besides":         {signer(release, grant+`, { static: { name: apt-key } }`), "a workload gets only a read-only static secret"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(issuersYAML(t) + p2base + tc.clients))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// A session of a role the broker vends, or the broker's own IAM user, proves no workload:
// whoever holds those credentials would become the workload (FCODE-9).
func TestWorkloadRefusesBrokerAWSPrincipals(t *testing.T) {
	cases := map[string]struct{ arn, want string }{
		"vended role":                {"arn:aws:iam::226016658082:role/apt-publisher", "a role the broker vends"},
		"vended role, cased":         {"arn:aws:iam::226016658082:role/Apt-Publisher", "a role the broker vends"},
		"vended role, other account": {"arn:aws:iam::111111111111:role/apt-publisher", "a role the broker vends"},
		"broker user":                {"arn:aws:iam::226016658082:user/sesame", "the broker's own IAM user"},
		"broker user, pathed":        {"arn:aws:iam::226016658082:user/service-users/sesame", "must match"},
		"vended role, pathed":        {"arn:aws:iam::226016658082:role/sesame/apt-publisher", "must match"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(issuersYAML(t) + base + `
  - { name: w, kind: workload, federation: [ { aws: { role_arn: "` + tc.arn + `" } } ], allow: [] }`))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := Parse([]byte(issuersYAML(t) + base + `
  - { name: w, kind: workload, federation: [ { aws: { role_arn: "arn:aws:iam::226016658082:user/sesame-reader" } } ], allow: [] }`)); err != nil {
		t.Fatalf("another user: %v", err)
	}
}

// A workload holds a static secret only when every scope of it is a read scope, and never
// a gpg-key.
func TestWorkloadStatics(t *testing.T) {
	cases := map[string]struct{ static, want string }{
		"write-scoped":  {"pkg-write", "a workload gets only a read-only static secret"},
		"gpg-key":       {"apt-key", "a workload gets only a read-only static secret"},
		"without scope": {"p12", "a workload gets only a read-only static secret"},
	}
	// apt-key is read-scoped: a gpg-key is refused whatever its scopes.
	statics := strings.Replace(base, "aws_roles:", `  - { name: apt-key, kind: gpg-key, scopes: [read:packages], owner: o, rotate_by: 2027-06-01 }
  - { name: p12, kind: signing-identity, owner: o, rotate_by: 2027-06-01 }
aws_roles:`, 1)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(issuersYAML(t) + statics + `
  - { name: w, kind: workload, federation: [ { oidc: { issuer: k3s, subject: s } } ], allow: [ { static: { name: ` + tc.static + ` } } ] }`))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := Parse([]byte(issuersYAML(t) + statics + `
  - { name: w, kind: workload, federation: [ { oidc: { issuer: k3s, subject: s } } ], allow: [ { static: { name: pkg-read } } ] }`)); err != nil {
		t.Fatalf("read-scoped: %v", err)
	}
}

// A workload-secret is shared by a team's services to authenticate one another: a workload
// or an operator holds it, a CI client never does, and it declares no scopes.
func TestWorkloadSecretStatic(t *testing.T) {
	statics := strings.Replace(base, "aws_roles:", `  - { name: cron-secret, kind: workload-secret, owner: o, rotate_by: 2027-06-01 }
  - { name: apt-key, kind: gpg-key, owner: o, rotate_by: 2027-06-01 }
aws_roles:`, 1)
	workload := func(static string) string {
		return `
  - { name: w, kind: workload, federation: [ { key: { public_key: "` + edKey + `" } } ], allow: [ { static: { name: ` + static + ` } } ] }`
	}
	cases := map[string]struct{ registry, want string }{
		"workload holds it":         {statics + workload("cron-secret"), ""},
		"operator holds it":         {statics + "\n  - { name: o, kind: operator, headscale_login: x, allow: [ { static: { name: cron-secret } } ] }", ""},
		"operator holds every":      {statics + "\n  - { name: o, kind: operator, headscale_login: x, allow: [ { static: { name: \"*\" } } ] }", ""},
		"workload gpg-key":          {statics + workload("apt-key"), "a workload gets only a read-only static secret"},
		"workload write PAT":        {statics + workload("pkg-write"), "a workload gets only a read-only static secret"},
		"ci-repo":                   {statics + "\n  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { static: { name: cron-secret } } ] }", "for workloads and operators only"},
		"ci-repo-pr":                {statics + "\n  - { name: a:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { static: { name: cron-secret } } ] }", "for workloads and operators only"},
		"scopes on workload-secret": {strings.Replace(statics, "kind: workload-secret,", "kind: workload-secret, scopes: [read:packages],", 1), "kind workload-secret takes no scopes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(issuersYAML(t) + tc.registry))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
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
