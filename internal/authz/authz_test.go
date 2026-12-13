package authz

import (
	"errors"
	"maps"
	"testing"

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
			got, err := GitHub(tc.client, tc.repo, tc.perms)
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
	if AWS(omp, "apt-publisher") != nil || AWS(op, "ecr-push") != nil {
		t.Fatal("granted role refused")
	}
	if AWS(omp, "ecr-push") == nil || AWS(api, "apt-publisher") == nil {
		t.Fatal("ungranted role allowed")
	}
	if Static(omp, "macos-signing-p12") != nil || Static(op, "github-packages-write") != nil {
		t.Fatal("granted static refused")
	}
	if Static(omp, "github-packages-write") == nil {
		t.Fatal("ungranted static allowed")
	}
}
