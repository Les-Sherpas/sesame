package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/awssts"
	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	woodpecker = "100.64.0.10:40000"
	ghRunner   = "100.64.0.11:40000"
	laptop     = "100.64.0.20:40000"
	stranger   = "100.64.0.21:40000"
	// A node someone registered under the operator's login with the Headscale API key.
	forged = "100.64.0.22:40000"
	nobody = "100.64.0.99:40000"

	laptopKey = "nodekey:41a2aef0edb2533d56636dd40a3d2c1f8c5f52eb9f98d68d5a09e25f28dc3122"
	forgedKey = "nodekey:3c9df4fa5cfba5bd47b6dd5bde4572a75143eb6ce87522a251fded89547f31b9"
)

func nodeKey(t *testing.T, s string) key.NodePublic {
	t.Helper()
	var k key.NodePublic
	if err := k.UnmarshalText([]byte(s)); err != nil {
		t.Fatal(err)
	}
	return k
}

type fakeWhoIs map[string]*apitype.WhoIsResponse

func (f fakeWhoIs) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if r, ok := f[addr]; ok {
		return r, nil
	}
	return nil, errors.New("no such peer")
}

type fakeGitHub struct {
	repo  string
	perms map[string]string
	err   error
	// releaseErr, when set, is what VerifyRelease answers; releaseArgs is its last call.
	releaseErr  error
	releaseArgs []string
}

func (f *fakeGitHub) VerifyRelease(_ context.Context, _ *rsa.PrivateKey, repo, tag, commit string) (*github.Release, error) {
	f.releaseArgs = []string{repo, tag, commit}
	if f.releaseErr != nil {
		return nil, f.releaseErr
	}
	return &github.Release{Repo: repo, Tag: tag, Commit: commit, Branch: "main", BranchHead: "b"}, nil
}

func (f *fakeGitHub) Mint(_ context.Context, _ *rsa.PrivateKey, repo string, perms map[string]string) (*github.Token, error) {
	f.repo, f.perms = repo, perms
	if f.err != nil {
		return nil, f.err
	}
	return &github.Token{Token: "ghs_SECRET", ExpiresAt: time.Now().Add(time.Hour), Permissions: perms}, nil
}

type fakeAWS struct {
	role    string
	seconds int32
	err     error
}

func (f *fakeAWS) Assume(_ context.Context, _ material.AWSKey, role registry.AWSRole, _ string, seconds int32, _ string) (*awssts.Creds, error) {
	f.role, f.seconds = role.Name, seconds
	if f.err != nil {
		return nil, f.err
	}
	return &awssts.Creds{AccessKeyID: "ASIAX", SecretAccessKey: "AWS_SECRET", SessionToken: "t", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func setup(t *testing.T) (*Server, *fakeGitHub, *fakeAWS, *bytes.Buffer) {
	t.Helper()
	reg, err := registry.Load("../registry/testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	store := &material.Store{}
	store.Set(&material.Snapshot{
		Registry: reg,
		AppKey:   key,
		AWSKey:   &material.AWSKey{AccessKeyID: "AKIA", SecretAccessKey: "k"},
		Handles: map[string]string{
			material.HashHandle("bh_omp"): "oh-my-pi",
			material.HashHandle("bh_pr"):  "sherpas-api:pr",
			material.HashHandle("bh_pub"): "sherpas-api:publish",
		},
		Static:    map[string]string{"macos-signing-p12": "P12_SECRET", "github-packages-read": "PAT_SECRET"},
		RotatedAt: map[string]time.Time{"macos-signing-p12": time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)},
		Digest:    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	})
	gh, aw := &fakeGitHub{}, &fakeAWS{}
	var logs bytes.Buffer
	s := &Server{
		Store: store, GitHub: gh, AWS: aw, Owner: "Les-Sherpas",
		Now:   func() time.Time { return time.Date(2027, 6, 15, 9, 30, 0, 0, time.UTC) },
		UI:    http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ui")) }),
		Audit: &audit.Logger{W: &logs, Now: time.Now},
		WhoIs: fakeWhoIs{
			woodpecker: {Node: &tailcfg.Node{Name: "woodpecker-r1.", Tags: []string{"tag:woodpecker"}}, UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"}},
			ghRunner:   {Node: &tailcfg.Node{Name: "gha.", Tags: []string{"tag:ci"}}},
			laptop:     {Node: &tailcfg.Node{Name: "loup-laptop.", Key: nodeKey(t, laptopKey)}, UserProfile: &tailcfg.UserProfile{LoginName: "loup"}},
			stranger:   {Node: &tailcfg.Node{Name: "other."}, UserProfile: &tailcfg.UserProfile{LoginName: "denis"}},
			forged:     {Node: &tailcfg.Node{Name: "loup-laptop.", Key: nodeKey(t, forgedKey)}, UserProfile: &tailcfg.UserProfile{LoginName: "loup"}},
		},
	}
	return s, gh, aw, &logs
}

func do(s *Server, method, path, from, bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = from
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestGitHubGrant(t *testing.T) {
	s, gh, _, _ := setup(t)
	rec := do(s, "POST", "/v1/github/token", woodpecker, "bh_omp", `{"repo":"homebrew-tap","permissions":{"contents":"write"}}`)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing Cache-Control: no-store")
	}
	var out struct {
		Token string `json:"token"`
		Repo  string `json:"repo"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Token != "ghs_SECRET" || out.Repo != "Les-Sherpas/homebrew-tap" {
		t.Fatalf("body = %s", rec.Body)
	}
	if gh.repo != "homebrew-tap" || gh.perms["contents"] != "write" || len(gh.perms) != 1 {
		t.Fatalf("minted %s %v", gh.repo, gh.perms)
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct {
		name, method, path, from, bearer, body string
		status                                 int
	}{
		{"write beyond grant", "POST", "/v1/github/token", woodpecker, "bh_omp", `{"repo":"oh-my-pi","permissions":{"contents":"write"}}`, 403},
		{"pr handle cannot write", "POST", "/v1/github/token", woodpecker, "bh_pr", `{"repo":"sherpas-api","permissions":{"contents":"write"}}`, 403},
		{"pr handle cannot get the write PAT", "GET", "/v1/secret/github-packages-write", woodpecker, "bh_pr", "", 403},
		{"ci client static not granted", "GET", "/v1/secret/github-packages-read", woodpecker, "bh_omp", "", 403},
		{"woodpecker without handle", "GET", "/v1/secret/macos-signing-p12", woodpecker, "", "", 401},
		{"unknown handle", "GET", "/v1/secret/macos-signing-p12", woodpecker, "bh_nope", "", 401},
		{"tag:ci peer", "GET", "/v1/secret/macos-signing-p12", ghRunner, "bh_omp", "", 403},
		{"operator with bearer", "GET", "/v1/secret/macos-signing-p12", laptop, "bh_omp", "", 403},
		{"unregistered login", "GET", "/v1/secret/macos-signing-p12", stranger, "", "", 403},
		{"operator login on an unpinned node", "GET", "/v1/secret/macos-signing-p12", forged, "", "", 403},
		{"unknown peer", "GET", "/v1/secret/macos-signing-p12", nobody, "", "", 403},
		{"path-escaping repo", "POST", "/v1/github/token", laptop, "", `{"repo":"../x","permissions":{"contents":"read"}}`, 400},
		{"unknown field", "POST", "/v1/github/token", laptop, "", `{"repo":"x","perms":{}}`, 400},
		{"tag:ci with bad body", "POST", "/v1/github/token", ghRunner, "", "{", 403},
		{"unknown peer with bad body", "POST", "/v1/aws/creds", nobody, "", "{", 403},
		{"role not in registry", "POST", "/v1/aws/creds", laptop, "", `{"role":"admin"}`, 403},
		{"role not granted", "POST", "/v1/aws/creds", woodpecker, "bh_omp", `{"role":"ecr-push"}`, 403},
		{"static with no value loaded", "GET", "/v1/secret/github-packages-write", laptop, "", "", 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _, _ := setup(t)
			rec := do(s, tc.method, tc.path, tc.from, tc.bearer, tc.body)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), `"error"`) {
				t.Fatalf("refusal without an error field: %s", rec.Body)
			}
		})
	}
}

func TestAWSAndStatic(t *testing.T) {
	s, _, aw, _ := setup(t)
	rec := do(s, "POST", "/v1/aws/creds", woodpecker, "bh_omp", `{"role":"apt-publisher","duration_seconds":1200}`)
	if rec.Code != 200 || aw.role != "apt-publisher" || aw.seconds != 1200 {
		t.Fatalf("aws: %d %s role=%s seconds=%d", rec.Code, rec.Body, aw.role, aw.seconds)
	}
	rec = do(s, "GET", "/v1/secret/macos-signing-p12", woodpecker, "bh_omp", "")
	var sec struct {
		Value     string     `json:"value"`
		RotatedAt *time.Time `json:"rotated_at"`
		RotateBy  string     `json:"rotate_by"`
	}
	json.Unmarshal(rec.Body.Bytes(), &sec)
	if rec.Code != 200 || sec.Value != "P12_SECRET" || sec.RotatedAt == nil || sec.RotateBy != "2027-12-01" {
		t.Fatalf("static: %d %s", rec.Code, rec.Body)
	}
}

func TestWhoami(t *testing.T) {
	s, _, _, _ := setup(t)
	rec := do(s, "GET", "/v1/whoami", stranger, "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"login":"denis"`) || !strings.Contains(rec.Body.String(), `"denied"`) {
		t.Fatalf("stranger whoami: %d %s", rec.Code, rec.Body)
	}
	rec = do(s, "GET", "/v1/whoami", woodpecker, "bh_omp", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"client":"oh-my-pi"`) {
		t.Fatalf("ci whoami: %d %s", rec.Code, rec.Body)
	}
}

func TestForgedOperatorNodeIsAudited(t *testing.T) {
	s, _, _, logs := setup(t)
	if rec := do(s, "POST", "/v1/aws/creds", forged, "", `{"role":"apt-publisher"}`); rec.Code != 403 {
		t.Fatalf("forged operator node: status %d", rec.Code)
	}
	var e audit.Event
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &e); err != nil {
		t.Fatal(err)
	}
	if e.Event != "deny" || e.Login != "loup" || e.NodeKey != forgedKey || !strings.HasPrefix(e.Reason, "operator node not pinned") {
		t.Fatalf("audit = %+v", e)
	}
	rec := do(s, "GET", "/v1/whoami", laptop, "", "")
	if !strings.Contains(rec.Body.String(), `"client":"loup"`) || !strings.Contains(rec.Body.String(), `"node_key":"`+laptopKey+`"`) {
		t.Fatalf("pinned laptop whoami: %s", rec.Body)
	}
}

func TestRevocation(t *testing.T) {
	s, _, _, _ := setup(t)
	next := *s.Store.Get()
	next.Handles = map[string]string{}
	s.Store.Set(&next)
	if rec := do(s, "GET", "/v1/secret/macos-signing-p12", woodpecker, "bh_omp", ""); rec.Code != 401 {
		t.Fatalf("revoked handle: status %d", rec.Code)
	}
}

func TestAuditHoldsNoValueAndEveryCall(t *testing.T) {
	s, _, _, logs := setup(t)
	do(s, "POST", "/v1/github/token", woodpecker, "bh_omp", `{"repo":"homebrew-tap","permissions":{"contents":"write"}}`)
	do(s, "POST", "/v1/aws/creds", woodpecker, "bh_omp", `{"role":"apt-publisher"}`)
	do(s, "GET", "/v1/secret/macos-signing-p12", woodpecker, "bh_omp", "")
	do(s, "GET", "/v1/secret/macos-signing-p12", ghRunner, "bh_omp", "")
	for _, secret := range []string{"ghs_SECRET", "AWS_SECRET", "P12_SECRET", "bh_omp"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("audit log holds %q", secret)
		}
	}
	var events []string
	sc := bufio.NewScanner(strings.NewReader(logs.String()))
	for sc.Scan() {
		var e audit.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("not JSON: %s", sc.Text())
		}
		events = append(events, e.Event+":"+e.Engine)
	}
	if strings.Join(events, " ") != "grant:github grant:aws grant:static deny:static" {
		t.Fatalf("events = %v", events)
	}
}

func TestCheckRotation(t *testing.T) {
	s, _, _, logs := setup(t)
	s.CheckRotation(time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC))
	if c := strings.Count(logs.String(), `"event":"rotate_by_breach"`); c != 2 {
		t.Fatalf("breach events = %d, want 2: %s", c, logs)
	}
}

func TestHeartbeat(t *testing.T) {
	s, _, _, logs := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	s.Heartbeat(ctx, time.Millisecond, func(context.Context) (string, string, error) {
		calls++
		switch calls {
		case 2:
			return "", "", errors.New("local API down")
		case 3:
			cancel() // the third beat is the last one
		}
		return "sesame.tail.sherpas.com.", "Running", nil
	})
	out := logs.String()
	if c := strings.Count(out, `"event":"heartbeat","node":"sesame.tail.sherpas.com.","reason":"Running"`); calls != 3 || c != 2 {
		t.Fatalf("calls = %d, heartbeats = %d, want 3 and 2: %s", calls, c, out)
	}
	if !strings.Contains(out, `"event":"error","engine":"tailnet","reason":"heartbeat: local API down"`) {
		t.Fatalf("no error event for the failed status: %s", out)
	}
}

func TestOnlyKnownRoutes(t *testing.T) {
	s, _, _, logs := setup(t)
	for path, status := range map[string]int{
		"/v1/github/token": http.StatusMethodNotAllowed, // GET on a POST route
		"/v1/nope":         http.StatusNotFound,
	} {
		rec := do(s, "GET", path, laptop, "", "")
		if rec.Code != status {
			t.Fatalf("GET %s: %d, want %d", path, rec.Code, status)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s: missing Cache-Control: no-store", path)
		}
	}
	if c := strings.Count(logs.String(), `"event":"deny"`); c != 2 {
		t.Fatalf("deny events = %d, want 2: %s", c, logs)
	}
}
