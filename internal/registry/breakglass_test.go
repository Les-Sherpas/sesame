package registry

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func authorizedKey(t *testing.T, k any) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func p256Key(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return authorizedKey(t, &k.PublicKey)
}

const p2base = `
static_secrets:
  - { name: pkg-read, kind: github-pat-classic, scopes: [read:packages], owner: o, rotate_by: 2027-06-01 }
  - { name: apt-key,  kind: gpg-key, owner: loup-peluso, rotate_by: 2027-06-01 }
aws_roles:
  - { name: apt-publisher }
clients:
`

func breakGlassOperator(daily, key string) string {
	return `
  - name: op
    kind: operator
    headscale_login: op
    allow: [` + daily + `]
    break_glass:
      step_up_keys: ["` + key + `"]
      allow:
        - github: { repo: "*", permissions: { contents: write } }
        - aws: { role: "*" }
        - static: { name: "*" }`
}

func TestBreakGlassAccepted(t *testing.T) {
	key := p256Key(t)
	r, err := Parse([]byte(p2base + breakGlassOperator(`{ github: { repo: "*", permissions: { contents: read } } }, { aws: { role: apt-publisher } }, { apt_sign: { key: apt-key, suites: [mimic] } }`, key) + `
  - { name: mimic, kind: ci-repo, owner: loup-peluso, handle_events: [tag], allow: [ { apt_sign: { key: apt-key, suites: [mimic, mimic-beta] } } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	op, _ := r.Client("op")
	if len(op.Grants(false)) != 3 || len(op.Grants(true)) != 6 {
		t.Fatalf("grants: daily %d, break-glass %d", len(op.Grants(false)), len(op.Grants(true)))
	}
	if w := r.Warnings(); len(w) != 0 {
		t.Fatalf("warnings = %v", w)
	}
}

func TestLegacyOperatorWildcardsWarn(t *testing.T) {
	// Today's registry: an operator without break_glass keeps its wildcards in allow.
	r, err := Load("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if w := r.Warnings(); len(w) != 3 {
		t.Fatalf("warnings = %v, want one per wide wildcard", w)
	}
}

func TestNamedGPGKeyStaticWarns(t *testing.T) {
	// Today's mimic grant: kept until mimic signs through apt_sign, flagged meanwhile.
	r, err := Parse([]byte(p2base + `
  - { name: mimic, kind: ci-repo, owner: loup-peluso, handle_events: [tag], allow: [ { static: { name: apt-key } } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	if w := r.Warnings(); len(w) != 1 || !strings.Contains(w[0], `static "apt-key" vends a gpg-key`) {
		t.Fatalf("warnings = %v", w)
	}
}

func TestRejectsP2(t *testing.T) {
	key := p256Key(t)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]string{
		"wildcard write in a daily allow next to break_glass":  breakGlassOperator(`{ github: { repo: "*", permissions: { contents: write } } }`, key),
		"wildcard role in a daily allow next to break_glass":   breakGlassOperator(`{ aws: { role: "*" } }`, key),
		"wildcard static in a daily allow next to break_glass": breakGlassOperator(`{ static: { name: "*" } }`, key),
		"wildcard suite in a daily allow next to break_glass":  breakGlassOperator(`{ apt_sign: { key: apt-key, suites: ["*"] } }`, key),
		"ed25519 step-up key (not hardware-held)":              breakGlassOperator(``, authorizedKey(t, edPub)),
		"step-up key with options":                             breakGlassOperator(``, `no-pty `+key),
		"step-up key garbage":                                  breakGlassOperator(``, "ecdsa-sha2-nistp256 AAAA"),
		"break_glass without keys": `
  - { name: op, kind: operator, headscale_login: op, allow: [], break_glass: { step_up_keys: [], allow: [ { aws: { role: "*" } } ] } }`,
		"break_glass without grants": `
  - { name: op, kind: operator, headscale_login: op, allow: [], break_glass: { step_up_keys: ["` + key + `"], allow: [] } }`,
		"break_glass on a CI client": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [], break_glass: { step_up_keys: ["` + key + `"], allow: [ { aws: { role: apt-publisher } } ] } }`,
		"step-up key on two operators": breakGlassOperator(``, key) + `
  - { name: op2, kind: operator, headscale_login: op2, allow: [], break_glass: { step_up_keys: ["` + key + `"], allow: [ { aws: { role: apt-publisher } } ] } }`,
		"apt_sign with a non-gpg key": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: pkg-read, suites: [a] } } ] }`,
		"apt_sign with an unknown key": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: nope, suites: [a] } } ] }`,
		"apt_sign without suites": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: apt-key, suites: [] } } ] }`,
		"apt_sign wildcard suite for a CI client": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: apt-key, suites: ["*"] } } ] }`,
		"apt_sign wildcard key for a CI client": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: "*", suites: [a] } } ] }`,
		"apt_sign bad suite": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: apt-key, suites: ["a b"] } } ] }`,
		"apt_sign for a pull-request client": `
  - { name: a:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { apt_sign: { key: apt-key, suites: [a] } } ] }`,
		"apt_sign next to another engine": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: apt-key, suites: [a] }, aws: { role: apt-publisher } } ] }`,
		// ARCH-13: the SSM document runs the owner of a static secret in a root shell.
		"client owner with a quote": `
  - { name: a, kind: ci-repo, owner: "x'; id; '", handle_events: [tag], allow: [] }`,
		"client owner with a space": `
  - { name: a, kind: ci-repo, owner: "loup peluso", handle_events: [tag], allow: [] }`,
		"client owner with a leading hyphen": `
  - { name: a, kind: ci-repo, owner: "-x", handle_events: [tag], allow: [] }`,
		"client owner too long": `
  - { name: a, kind: ci-repo, owner: "` + strings.Repeat("a", 40) + `", handle_events: [tag], allow: [] }`,
	}
	for name, clients := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(p2base + clients)); err == nil {
				t.Fatal("Parse accepted an invalid registry")
			}
		})
	}
	for name, owner := range map[string]string{
		"static owner with command substitution": "$(id)",
		"static owner with a quote":              "a'b",
		"static owner with a double hyphen":      "a--b",
		"static owner with a newline":            "a\\nb",
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(p2base, "owner: loup-peluso", `owner: "`+owner+`"`, 1)
			if _, err := Parse([]byte(bad)); err == nil {
				t.Fatalf("Parse accepted owner %q", owner)
			}
		})
	}
}

func TestOwnerAccepted(t *testing.T) {
	for _, owner := range []string{"loup-peluso", "sherpas-sesame-publisher", "Labiche12", "a", strings.Repeat("a", 39)} {
		reg := strings.Replace(p2base, "owner: loup-peluso", "owner: "+owner, 1)
		if _, err := Parse([]byte(reg)); err != nil {
			t.Fatalf("owner %q refused: %v", owner, err)
		}
	}
}
