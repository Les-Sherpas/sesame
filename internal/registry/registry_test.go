package registry

import (
	"strings"
	"testing"
	"time"
)

func TestLoadValid(t *testing.T) {
	r, err := Load("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Clients) != 6 {
		t.Fatalf("clients = %d, want 6", len(r.Clients))
	}
	s, ok := r.Static("github-packages-read")
	if !ok || s.RotateBy != "2027-06-01" {
		t.Fatalf("static github-packages-read = %+v, %v", s, ok)
	}
	if role, _ := r.Role("apt-publisher"); role.MaxSessionSeconds != 3600 {
		t.Fatalf("default max session = %d, want 3600", role.MaxSessionSeconds)
	}
	if role, _ := r.Role("ecr-push"); role.MaxSessionSeconds != 1800 {
		t.Fatalf("explicit max session = %d, want 1800", role.MaxSessionSeconds)
	}
	if c, ok := r.OperatorByLogin("loup"); !ok || c.Name != "loup" {
		t.Fatalf("operator by login = %+v, %v", c, ok)
	}
	if _, ok := r.OperatorByLogin("oh-my-pi"); ok {
		t.Fatal("a ci client must not resolve as an operator")
	}
	if c, _ := r.OperatorByLogin("loup"); len(c.NodeKeys) != 1 || c.NodeKeys[0] != "nodekey:41a2aef0edb2533d56636dd40a3d2c1f8c5f52eb9f98d68d5a09e25f28dc3122" {
		t.Fatalf("node_keys = %v", c.NodeKeys)
	}
}

func TestOperatorWithoutNodeKeysParses(t *testing.T) {
	// Optional at parse time: the broker refuses such an operator at request time.
	r, err := Parse([]byte(base + `
  - { name: o, kind: operator, headscale_login: x, allow: [] }`))
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := r.OperatorByLogin("x"); len(c.NodeKeys) != 0 {
		t.Fatalf("node_keys = %v", c.NodeKeys)
	}
}

const base = `
static_secrets:
  - { name: pkg-read,  kind: github-pat-classic, scopes: [read:packages],  owner: o, rotate_by: 2027-06-01 }
  - { name: pkg-write, kind: github-pat-classic, scopes: [write:packages], owner: o, rotate_by: 2027-06-01 }
aws_roles:
  - { name: apt-publisher }
clients:
`

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"pr client with write": `
  - { name: a:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { github: { repo: a, permissions: { contents: write } } } ] }`,
		"pr client with aws": `
  - { name: a:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { aws: { role: apt-publisher } } ] }`,
		"pr client with write-scoped static": `
  - { name: a:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { static: { name: pkg-write } } ] }`,
		"pr client on push": `
  - { name: a:pr, kind: ci-repo-pr, handle_events: [push], allow: [] }`,
		"ci-repo on pull_request": `
  - { name: a, kind: ci-repo, handle_events: [push, pull_request], allow: [] }`,
		"ci-repo without events": `
  - { name: a, kind: ci-repo, allow: [] }`,
		"ci-repo with :pr name": `
  - { name: a:pr, kind: ci-repo, handle_events: [push], allow: [] }`,
		"wildcard repo outside operator": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [ { github: { repo: "*", permissions: { contents: read } } } ] }`,
		"permission beyond the App": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [ { github: { repo: a, permissions: { checks: write } } } ] }`,
		"unknown permission": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [ { github: { repo: a, permissions: { secrets: read } } } ] }`,
		"unknown static": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [ { static: { name: nope } } ] }`,
		"unknown role": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [ { aws: { role: nope } } ] }`,
		"two engines in one grant": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [ { aws: { role: apt-publisher }, static: { name: pkg-read } } ] }`,
		"duplicate client": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [] }
  - { name: a, kind: ci-repo, handle_events: [push], allow: [] }`,
		"operator without login": `
  - { name: o, kind: operator, allow: [] }`,
		"duplicate operator login": `
  - { name: o1, kind: operator, headscale_login: x, allow: [] }
  - { name: o2, kind: operator, headscale_login: x, allow: [] }`,
		"unknown field": `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [], extra: 1 }`,
		"unknown kind": `
  - { name: a, kind: robot, allow: [] }`,
		"node_keys outside operator": `
  - { name: a, kind: ci-repo, handle_events: [push], node_keys: ["nodekey:` + strings.Repeat("ab", 32) + `"], allow: [] }`,
		"node key without prefix": `
  - { name: o, kind: operator, headscale_login: x, node_keys: ["` + strings.Repeat("ab", 32) + `"], allow: [] }`,
		"node key too short": `
  - { name: o, kind: operator, headscale_login: x, node_keys: ["nodekey:` + strings.Repeat("ab", 31) + `"], allow: [] }`,
		"node key uppercase hex": `
  - { name: o, kind: operator, headscale_login: x, node_keys: ["nodekey:` + strings.Repeat("AB", 32) + `"], allow: [] }`,
		"machine key, not node key": `
  - { name: o, kind: operator, headscale_login: x, node_keys: ["mkey:` + strings.Repeat("ab", 32) + `"], allow: [] }`,
		"duplicate node key": `
  - { name: o, kind: operator, headscale_login: x, node_keys: ["nodekey:` + strings.Repeat("ab", 32) + `", "nodekey:` + strings.Repeat("ab", 32) + `"], allow: [] }`,
		"node key pinned to two operators": `
  - { name: o1, kind: operator, headscale_login: x, node_keys: ["nodekey:` + strings.Repeat("ab", 32) + `"], allow: [] }
  - { name: o2, kind: operator, headscale_login: y, node_keys: ["nodekey:` + strings.Repeat("ab", 32) + `"], allow: [] }`,
		"role suffix with a second colon": `
  - { name: a:b:c, kind: ci-repo, handle_events: [manual], allow: [] }`,
		"ci write on sherpas-gitops": `
  - { name: sherpas-flock, kind: ci-repo, handle_events: [push], allow: [ { github: { repo: sherpas-gitops, permissions: { contents: write } } } ] }`,
		"ci write on sherpas-gitops even on tag": `
  - { name: sherpas-flock, kind: ci-repo, handle_events: [tag], allow: [ { github: { repo: sherpas-gitops, permissions: { pull_requests: write } } } ] }`,
		"ci write on sherpas-infrastructure": `
  - { name: a, kind: ci-repo, handle_events: [manual], allow: [ { github: { repo: sherpas-infrastructure, permissions: { contents: read, issues: write } } } ] }`,
		"ci write on sherpas-eks-gitops": `
  - { name: a, kind: ci-repo, handle_events: [cron], allow: [ { github: { repo: sherpas-eks-gitops, permissions: { contents: write } } } ] }`,
		"ci write on sesame from another repo": `
  - { name: a, kind: ci-repo, handle_events: [tag], allow: [ { github: { repo: sesame, permissions: { contents: write } } } ] }`,
		"own release client exposed beyond tag": `
  - { name: sesame, kind: ci-repo, handle_events: [manual, tag], allow: [ { github: { repo: sesame, permissions: { contents: write } } } ] }`,
		"role client writing its own protected repo": `
  - { name: sesame:release, kind: ci-repo, handle_events: [tag], allow: [ { github: { repo: sesame, permissions: { contents: write } } } ] }`,
	}
	for name, clients := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(base + clients)); err == nil {
				t.Fatal("Parse accepted an invalid registry")
			}
		})
	}
}

func TestProtectedRepoGrantsAccepted(t *testing.T) {
	r, err := Parse([]byte(base + `
  - { name: sesame, kind: ci-repo, handle_events: [tag], allow: [ { github: { repo: sesame, permissions: { contents: write } } } ] }
  - { name: sesame:smoke, kind: ci-repo, handle_events: [manual], allow: [ { github: { repo: sesame, permissions: { contents: read } } } ] }
  - { name: sherpas-api, kind: ci-repo, handle_events: [push], allow: [ { github: { repo: sherpas-eks-gitops, permissions: { contents: read } } } ] }
  - { name: o, kind: operator, headscale_login: x, allow: [ { github: { repo: sherpas-gitops, permissions: { contents: write } } } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := r.Client("sesame:smoke"); c.WoodpeckerSecret() != "sesame_client_smoke" {
		t.Fatalf("smoke secret = %s", c.WoodpeckerSecret())
	}
}

// A read-token is read-only by its kind; it is checked like any static and declares no scopes.
func TestReadTokenStatic(t *testing.T) {
	ok := `
static_secrets:
  - { name: npm-read, kind: read-token, owner: loup-peluso, rotate_by: 2027-06-01 }
clients:
`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"scopes":     strings.Replace(ok, "kind: read-token,", "kind: read-token, scopes: [read:packages],", 1),
		"rotate_by":  strings.Replace(ok, "2027-06-01", "soon", 1),
		"bad owner":  strings.Replace(ok, "loup-peluso", "-x-", 1),
		"bad name":   strings.Replace(ok, "npm-read", "npm read", 1),
		"duplicated": strings.Replace(ok, "clients:", "  - { name: npm-read, kind: read-token, owner: o, rotate_by: 2027-06-01 }\nclients:", 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: Parse accepted %s", name, bad)
		}
	}
}

func TestRejectsBadRotateBy(t *testing.T) {
	bad := strings.Replace(base, "rotate_by: 2027-06-01 }\n  - { name: pkg-write", "rotate_by: next-year }\n  - { name: pkg-write", 1)
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("Parse accepted rotate_by: next-year")
	}
}

func TestBreaches(t *testing.T) {
	r, err := Load("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got := r.Breaches(time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC))
	want := "static/github-packages-read static/github-packages-write"
	if strings.Join(got, " ") != want {
		t.Fatalf("breaches = %v, want %s", got, want)
	}
	if got := r.Breaches(time.Date(2027, 6, 1, 23, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Fatalf("rotate_by day itself is not a breach, got %v", got)
	}
}

func TestNames(t *testing.T) {
	if RepoOf("sherpas-api:pr") != "sherpas-api" || RepoOf("oh-my-pi") != "oh-my-pi" {
		t.Fatal("RepoOf")
	}
	if SSMName("sherpas-api:pr") != "sherpas-api__pr" {
		t.Fatal("SSMName")
	}
	r, _ := Load("testdata/valid.yaml")
	pr, _ := r.Client("sherpas-api:pr")
	push, _ := r.Client("sherpas-api")
	if pr.WoodpeckerSecret() != "sesame_client_pr" || push.WoodpeckerSecret() != "sesame_client" {
		t.Fatal("WoodpeckerSecret")
	}
	if c := (&Client{Name: "sesame:smoke-linux", Kind: KindCIRepo}); c.WoodpeckerSecret() != "sesame_client_smoke_linux" || RepoOf(c.Name) != "sesame" {
		t.Fatalf("role client: secret %s, repo %s", c.WoodpeckerSecret(), RepoOf(c.Name))
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a b"} {
		if ValidRepo(bad) {
			t.Fatalf("ValidRepo(%q) = true", bad)
		}
	}
	if !ValidRepo("sherpas-api") || !ValidRepo("Foo_Bar.js") {
		t.Fatal("ValidRepo rejects a real repository name")
	}
}
