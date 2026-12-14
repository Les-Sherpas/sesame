package authz

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"maps"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

func load(t *testing.T) *registry.Registry {
	t.Helper()
	r, err := registry.Load("../registry/testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGitHub(t *testing.T) {
	r := load(t)
	omp, _ := r.Client("oh-my-pi")
	pr, _ := r.Client("sherpas-api:pr")
	op, _ := r.Client("loup")
	cases := []struct {
		name   string
		client *registry.Client
		repo   string
		perms  map[string]string
		ok     bool
	}{
		{"granted write", omp, "homebrew-tap", map[string]string{"contents": "write"}, true},
		{"read under a write grant", omp, "homebrew-tap", map[string]string{"contents": "read"}, true},
		{"write where only read is granted", omp, "oh-my-pi", map[string]string{"contents": "write"}, false},
		{"repo not granted", omp, "sherpas-api", map[string]string{"contents": "read"}, false},
		{"permission not granted", omp, "homebrew-tap", map[string]string{"contents": "write", "issues": "write"}, false},
		{"pr client cannot write", pr, "sherpas-api", map[string]string{"contents": "write"}, false},
		{"pr client reads", pr, "sherpas-api", map[string]string{"contents": "read"}, true},
		{"operator wildcard", op, "anything", map[string]string{"contents": "write"}, true},
		{"operator still bounded by grant", op, "anything", map[string]string{"statuses": "write"}, false},
		{"beyond the App", op, "anything", map[string]string{"checks": "write"}, false},
		{"bad level", omp, "homebrew-tap", map[string]string{"contents": "admin"}, false},
		{"nothing requested", omp, "homebrew-tap", map[string]string{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := GitHub(tc.client, false, tc.repo, tc.perms)
			if tc.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if !maps.Equal(got, tc.perms) {
					t.Fatalf("got %v, want exactly %v", got, tc.perms)
				}
				return
			}
			var d *Denied
			if !errors.As(err, &d) {
				t.Fatalf("err = %v, want *Denied", err)
			}
		})
	}
}

func TestAWSAndStatic(t *testing.T) {
	r := load(t)
	omp, _ := r.Client("oh-my-pi")
	api, _ := r.Client("sherpas-api")
	op, _ := r.Client("loup")
	if AWS(omp, false, "apt-publisher") != nil || AWS(op, false, "ecr-push") != nil {
		t.Fatal("granted role refused")
	}
	if AWS(omp, false, "ecr-push") == nil || AWS(api, false, "apt-publisher") == nil {
		t.Fatal("ungranted role allowed")
	}
	static := func(name string) *registry.StaticSecret {
		s, _ := r.Static(name)
		return s
	}
	if Static(omp, false, static("macos-signing-p12")) != nil || Static(op, false, static("github-packages-write")) != nil {
		t.Fatal("granted static refused")
	}
	if Static(omp, false, static("github-packages-write")) == nil {
		t.Fatal("ungranted static allowed")
	}
}

func TestBreakGlass(t *testing.T) {
	r, err := registry.Parse([]byte(`
static_secrets:
  - { name: apt-key, kind: gpg-key, owner: o, rotate_by: 2027-06-01 }
  - { name: pat, kind: github-pat-classic, scopes: [read:packages], owner: o, rotate_by: 2027-06-01 }
aws_roles:
  - { name: apt-publisher }
clients:
  - name: op
    kind: operator
    headscale_login: op
    allow:
      - github: { repo: "*", permissions: { contents: read } }
      - aws: { role: apt-publisher }
    break_glass:
      step_up_keys: ["` + testStepUpKey(t) + `"]
      allow:
        - github: { repo: "*", permissions: { contents: write } }
        - aws: { role: "*" }
        - static: { name: "*" }
        - apt_sign: { key: apt-key, suites: ["*"] }
  - name: mimic
    kind: ci-repo
    handle_events: [tag]
    allow:
      - apt_sign: { key: apt-key, suites: [mimic] }
      - static: { name: apt-key }
`))
	if err != nil {
		t.Fatal(err)
	}
	op, _ := r.Client("op")
	if _, err := GitHub(op, false, "x", map[string]string{"contents": "read"}); err != nil {
		t.Fatalf("daily read refused: %v", err)
	}
	if _, err := GitHub(op, false, "x", map[string]string{"contents": "write"}); err == nil {
		t.Fatal("daily scope wrote to a repository")
	}
	if _, err := GitHub(op, true, "x", map[string]string{"contents": "write"}); err != nil {
		t.Fatalf("break-glass write refused: %v", err)
	}
	if AWS(op, false, "ecr-push") == nil || AWS(op, true, "ecr-push") != nil {
		t.Fatal("wildcard role: daily must refuse, break-glass must allow")
	}
	if AWS(op, false, "apt-publisher") != nil {
		t.Fatal("named daily role refused")
	}
	static := func(name string) *registry.StaticSecret {
		s, _ := r.Static(name)
		return s
	}
	if Static(op, false, static("pat")) == nil || Static(op, true, static("pat")) != nil {
		t.Fatal("wildcard static: daily must refuse, break-glass must allow")
	}
	// The apt signing key stays in the broker: a wildcard never vends it, even behind a
	// step-up; only a grant naming it does, until its consumer signs through apt_sign.
	if Static(op, true, static("apt-key")) == nil {
		t.Fatal("break-glass wildcard vended the gpg-key")
	}
	mimic, _ := r.Client("mimic")
	if Static(mimic, false, static("apt-key")) != nil {
		t.Fatal("named gpg-key grant refused")
	}
	if AptSign(mimic, false, "apt-key", nil) == nil {
		t.Fatal("an empty suite list was allowed")
	}
	if AptSign(mimic, false, "apt-key", []string{"mimic"}) != nil {
		t.Fatal("granted suite refused")
	}
	for _, suites := range [][]string{{"overlord"}, {"mimic", "overlord"}} {
		if AptSign(mimic, false, "apt-key", suites) == nil {
			t.Fatalf("suites %v allowed", suites)
		}
	}
	if AptSign(mimic, false, "other", []string{"mimic"}) == nil {
		t.Fatal("other key allowed")
	}
	if AptSign(op, false, "apt-key", []string{"x"}) == nil || AptSign(op, true, "apt-key", []string{"x"}) != nil {
		t.Fatal("operator apt_sign: daily must refuse, break-glass must allow")
	}
}

func testStepUpKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}
