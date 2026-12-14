package server

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Les-Sherpas/sesame/internal/material"
)

// The golden files are the contract with the web UI: web/src/api/contract.test.ts
// parses each one with its Zod schema. Regenerate them with
//
//	go test ./internal/server -run Golden -update
var update = flag.Bool("update", false, "rewrite the golden files under web/src/api/fixtures")

const fixtures = "../../web/src/api/fixtures"

func golden(t *testing.T, name string, rec interface{ Bytes() []byte }) {
	t.Helper()
	var got bytes.Buffer
	if err := json.Indent(&got, rec.Bytes(), "", "  "); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	path := filepath.Join(fixtures, name)
	if *update {
		if err := os.WriteFile(path, got.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Errorf("%s differs from the golden file; rerun with -update and adapt web/src/api/schemas.ts\ngot:\n%s", name, got.String())
	}
}

func TestGoldenAPIResponses(t *testing.T) {
	s, _, _, _ := setup(t)
	cases := []struct {
		file, path, from, bearer string
		status                   int
	}{
		{"registry.json", "/v1/registry", laptop, "", http.StatusOK},
		{"registry-denied.json", "/v1/registry", woodpecker, "bh_omp", http.StatusForbidden},
		{"whoami-operator.json", "/v1/whoami", laptop, "", http.StatusOK},
		{"whoami-denied.json", "/v1/whoami", stranger, "", http.StatusOK},
	}
	for _, c := range cases {
		rec := do(s, http.MethodGet, c.path, c.from, c.bearer, "")
		if rec.Code != c.status {
			t.Fatalf("%s: %d %s", c.file, rec.Code, rec.Body)
		}
		golden(t, c.file, rec.Body)
	}
}

func TestRegistryView(t *testing.T) {
	s, _, _, logs := setup(t)
	rec := do(s, http.MethodGet, "/v1/registry", laptop, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	// Material values, handles and their hashes never leave the broker.
	for _, secret := range []string{
		"P12_SECRET", "PAT_SECRET", "AKIA", "bh_omp", "bh_pr", "PRIVATE KEY",
		material.HashHandle("bh_omp"), material.HashHandle("bh_pr"),
		"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", // the full snapshot digest
	} {
		if strings.Contains(body, secret) {
			t.Errorf("registry view leaks %q", secret)
		}
	}
	var v registryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Snapshot != "9f86d081884c" || !v.AppKeyLoaded || !v.AWSKeyLoaded {
		t.Errorf("material: %+v", v)
	}
	byName := map[string]clientView{}
	for _, c := range v.Clients {
		byName[c.Name] = c
	}
	if c := byName["oh-my-pi"]; c.HandleLoaded == nil || !*c.HandleLoaded || c.HeadscaleLogin != "" {
		t.Errorf("oh-my-pi: %+v", c)
	}
	if c := byName["sherpas-api"]; c.HandleLoaded == nil || *c.HandleLoaded {
		t.Errorf("sherpas-api has no handle loaded: %+v", c)
	}
	if c := byName["loup"]; c.HandleLoaded != nil || c.HandleEvents != nil || c.HeadscaleLogin != "loup" {
		t.Errorf("operator: %+v", c)
	}
	// A workload has no handle: its identities are what the UI shows.
	if c := byName["deploy-bot"]; c.Kind != "workload" || c.HandleLoaded != nil || c.HandleEvents != nil || len(c.Federation) != 3 ||
		c.Federation[0].Type != "oidc" || c.Federation[1].Type != "aws" || c.Federation[2].Type != "key" {
		t.Errorf("workload: %+v", c)
	}
	// Now is 2027-06-15: the two PATs (rotate_by 2027-06-01) are breached, the rest is not.
	for _, st := range v.StaticSecrets {
		wantBreach := strings.HasPrefix(st.Name, "github-packages-")
		wantLoaded := st.Name != "github-packages-write"
		if st.Breached != wantBreach || st.Loaded != wantLoaded {
			t.Errorf("%s: breached %v loaded %v", st.Name, st.Breached, st.Loaded)
		}
	}
	if !strings.Contains(logs.String(), `"event":"read"`) || !strings.Contains(logs.String(), `"engine":"registry"`) {
		t.Errorf("no read audit event: %s", logs)
	}
}

func TestRegistryViewRefusals(t *testing.T) {
	s, _, _, _ := setup(t)
	for _, c := range []struct{ from, bearer string }{
		{woodpecker, "bh_omp"}, // a CI handle
		{stranger, ""},         // an unregistered login
		{ghRunner, ""},         // a node tag that is not admitted
		{nobody, ""},           // no peer identity
	} {
		if rec := do(s, http.MethodGet, "/v1/registry", c.from, c.bearer, ""); rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", c.from, rec.Code, rec.Body)
		}
	}
}

func TestUIRoutes(t *testing.T) {
	s, _, _, _ := setup(t)
	if rec := do(s, http.MethodGet, "/", laptop, "", ""); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/ui/" {
		t.Errorf("GET /: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do(s, http.MethodGet, "/ui/clients", laptop, "", ""); rec.Body.String() != "ui" {
		t.Errorf("GET /ui/clients: %d %q", rec.Code, rec.Body)
	}
}
