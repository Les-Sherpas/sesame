package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	relCommit = "0123456789abcdef0123456789abcdef01234567"
	relHead   = "fedcba9876543210fedcba9876543210fedcba98"
)

// fakeRepo answers the calls VerifyRelease makes about Les-Sherpas/mimic.
func fakeRepo(t *testing.T, tagObj, cmpStatus string, rules string) (*Minter, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := "/repos/Les-Sherpas/mimic"
		switch {
		case r.URL.Path == p+"/installation":
			w.Write([]byte(`{"id":1}`))
		case r.URL.Path == "/app/installations/1/access_tokens":
			w.WriteHeader(201)
			w.Write([]byte(`{"token":"t","permissions":{"contents":"read","metadata":"read"},"repository_selection":"selected","repositories":[{"name":"mimic"}]}`))
		case r.Header.Get("Authorization") != "Bearer t":
			http.Error(w, `{"message":"bad"}`, 401)
		case r.URL.Path == p:
			w.Write([]byte(`{"default_branch":"main"}`))
		case r.URL.Path == p+"/branches/main":
			w.Write([]byte(`{"commit":{"sha":"` + relHead + `"}}`))
		case r.URL.Path == p+"/rules/branches/main":
			w.Write([]byte(rules))
		case r.URL.Path == p+"/git/ref/tags/proxyd-v1.0.0":
			w.Write([]byte(tagObj))
		case r.URL.Path == p+"/git/tags/tagobj":
			w.Write([]byte(`{"object":{"type":"commit","sha":"` + relCommit + `"}}`))
		case r.URL.Path == p+"/compare/"+relHead+"..."+relCommit:
			w.Write([]byte(`{"status":"` + cmpStatus + `"}`))
		default:
			http.Error(w, `{"message":"Not Found"}`, 404)
		}
	}))
	t.Cleanup(srv.Close)
	return &Minter{BaseURL: srv.URL, Owner: "Les-Sherpas", AppID: 1, HTTP: srv.Client(), Now: time.Now}, key
}

func TestVerifyRelease(t *testing.T) {
	direct := `{"object":{"type":"commit","sha":"` + relCommit + `"}}`
	annotated := `{"object":{"type":"tag","sha":"tagobj"}}`
	pr := `[{"type":"deletion"},{"type":"pull_request"}]`
	cases := []struct {
		name, tag, tagObj, cmp, rules, commit, refusal string
	}{
		{"lightweight tag on main", "proxyd-v1.0.0", direct, "behind", pr, relCommit, ""},
		{"annotated tag at the head", "proxyd-v1.0.0", annotated, "identical", pr, relCommit, ""},
		{"commit on a side branch", "proxyd-v1.0.0", direct, "diverged", pr, relCommit, "not on main"},
		{"commit ahead of main", "proxyd-v1.0.0", direct, "ahead", pr, relCommit, "not on main"},
		{"tag points elsewhere", "proxyd-v1.0.0", direct, "behind", pr, strings.Repeat("a", 40), "not commit"},
		{"unreviewed branch", "proxyd-v1.0.0", direct, "behind", `[{"type":"deletion"}]`, relCommit, "no active ruleset requires a pull request"},
		{"no such tag", "proxyd-v9.9.9", direct, "behind", pr, relCommit, "has no tag"},
		{"not a release tag", "main", direct, "behind", pr, relCommit, "not a release tag"},
		{"short commit", "proxyd-v1.0.0", direct, "behind", pr, "abc", "full lowercase SHA-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, key := fakeRepo(t, tc.tagObj, tc.cmp, tc.rules)
			rel, err := m.VerifyRelease(context.Background(), key, "mimic", tc.tag, tc.commit)
			if tc.refusal == "" {
				if err != nil || rel.Commit != relCommit || rel.BranchHead != relHead {
					t.Fatalf("%+v, %v", rel, err)
				}
				return
			}
			var ref *ReleaseRefusal
			if !errors.As(err, &ref) || !strings.Contains(ref.Reason, tc.refusal) {
				t.Fatalf("err = %v, want a refusal containing %q", err, tc.refusal)
			}
		})
	}
	// GitHub failing is an error, not a refusal.
	m, key := fakeRepo(t, direct, "behind", pr)
	m.BaseURL += "/nowhere"
	var ref *ReleaseRefusal
	if _, err := m.VerifyRelease(context.Background(), key, "mimic", "proxyd-v1.0.0", relCommit); err == nil || errors.As(err, &ref) {
		t.Fatalf("upstream failure = %v", err)
	}
}
