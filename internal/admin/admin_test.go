package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

type fakeSSM struct {
	puts    []*ssm.PutParameterInput
	started []string
}

func (f *fakeSSM) PutParameter(_ context.Context, in *ssm.PutParameterInput, _ ...func(*ssm.Options)) (*ssm.PutParameterOutput, error) {
	f.puts = append(f.puts, in)
	return &ssm.PutParameterOutput{}, nil
}

func (f *fakeSSM) ListAssociations(_ context.Context, in *ssm.ListAssociationsInput, _ ...func(*ssm.Options)) (*ssm.ListAssociationsOutput, error) {
	if aws.ToString(in.AssociationFilterList[0].Value) != Association {
		return &ssm.ListAssociationsOutput{}, nil
	}
	return &ssm.ListAssociationsOutput{Associations: []types.Association{{AssociationId: aws.String("assoc-1")}}}, nil
}

func (f *fakeSSM) StartAssociationsOnce(_ context.Context, in *ssm.StartAssociationsOnceInput, _ ...func(*ssm.Options)) (*ssm.StartAssociationsOnceOutput, error) {
	f.started = append(f.started, in.AssociationIds...)
	return &ssm.StartAssociationsOnceOutput{}, nil
}

// woodpecker fakes the four Woodpecker 3.21 routes sesame admin uses.
type woodpecker struct {
	mu      sync.Mutex
	secrets map[string]Secret
	calls   []string
}

func (wp *woodpecker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer wp-token" {
		w.WriteHeader(401)
		return
	}
	wp.calls = append(wp.calls, r.Method+" "+r.URL.Path)
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/repos/lookup/Les-Sherpas/sherpas-api":
		w.Write([]byte(`{"id":12,"full_name":"Les-Sherpas/sherpas-api"}`))
	case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, "/api/repos/12/secrets/"):
		name := strings.TrimPrefix(r.URL.Path, "/api/repos/12/secrets/")
		if _, ok := wp.secrets[name]; !ok {
			w.WriteHeader(404)
			return
		}
		var s Secret
		json.NewDecoder(r.Body).Decode(&s)
		wp.secrets[name] = s
		w.Write([]byte(`{}`))
	case r.Method == "POST" && r.URL.Path == "/api/repos/12/secrets":
		var s Secret
		json.NewDecoder(r.Body).Decode(&s)
		wp.secrets[s.Name] = s
		w.Write([]byte(`{}`))
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/api/repos/12/secrets/"):
		delete(wp.secrets, strings.TrimPrefix(r.URL.Path, "/api/repos/12/secrets/"))
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
	}
}

func setup(t *testing.T) (*Admin, *fakeSSM, *woodpecker) {
	t.Helper()
	reg, err := registry.Load("../registry/testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	wp := &woodpecker{secrets: map[string]Secret{}}
	srv := httptest.NewServer(wp)
	t.Cleanup(srv.Close)
	s := &fakeSSM{}
	return &Admin{
		SSM: s, Registry: reg, Rand: rand.Reader, Out: &bytes.Buffer{}, KMSKeyID: DefaultKMSKeyID,
		WP: &Woodpecker{BaseURL: srv.URL, Token: "wp-token", HTTP: srv.Client()},
	}, s, wp
}

func TestIssueHandle(t *testing.T) {
	a, s, wp := setup(t)
	if err := a.IssueHandle(context.Background(), "sherpas-api:pr"); err != nil {
		t.Fatal(err)
	}
	sec := wp.secrets["sesame_client_pr"]
	if !strings.HasPrefix(sec.Value, "bh_") || len(sec.Value) != 46 || strings.Join(sec.Events, ",") != "pull_request" {
		t.Fatalf("woodpecker secret = %+v", sec)
	}
	put := s.puts[0]
	if aws.ToString(put.Name) != "/sherpas/sesame/handles/sherpas-api__pr" ||
		aws.ToString(put.Value) != "sha256:"+material.HashHandle(sec.Value) || !aws.ToBool(put.Overwrite) {
		t.Fatalf("ssm put = %s %s", aws.ToString(put.Name), aws.ToString(put.Value))
	}
	if strings.Join(s.started, ",") != "assoc-1" {
		t.Fatalf("reload = %v", s.started)
	}
	first := sec.Value
	if err := a.IssueHandle(context.Background(), "sherpas-api:pr"); err != nil {
		t.Fatal(err)
	}
	if wp.secrets["sesame_client_pr"].Value == first {
		t.Fatal("re-issuing must rotate the handle")
	}
	if !strings.Contains(strings.Join(wp.calls, " "), "PATCH /api/repos/12/secrets/sesame_client_pr") {
		t.Fatalf("re-issue must patch the existing secret: %v", wp.calls)
	}
}

func TestIssueHandleWritesNothingWhenWoodpeckerFails(t *testing.T) {
	a, s, _ := setup(t)
	a.WP.Token = "expired"
	if err := a.IssueHandle(context.Background(), "sherpas-api"); err == nil {
		t.Fatal("IssueHandle must fail when Woodpecker refuses the lookup")
	}
	if len(s.puts) != 0 || len(s.started) != 0 {
		t.Fatalf("a failed lookup must write nothing: puts %d, reloads %v", len(s.puts), s.started)
	}
}

func TestRevokeHandle(t *testing.T) {
	a, s, wp := setup(t)
	if err := a.IssueHandle(context.Background(), "sherpas-api"); err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeHandle(context.Background(), "sherpas-api"); err != nil {
		t.Fatal(err)
	}
	if _, ok := wp.secrets["sesame_client"]; ok {
		t.Fatal("the Woodpecker secret must be deleted")
	}
	last := s.puts[len(s.puts)-1]
	if aws.ToString(last.Name) != "/sherpas/sesame/handles/sherpas-api" || aws.ToString(last.Value) != material.Placeholder {
		t.Fatalf("revoke put = %s %s", aws.ToString(last.Name), aws.ToString(last.Value))
	}
	if len(s.started) != 2 {
		t.Fatalf("revoke must reload: %v", s.started)
	}
}

func TestRevokeHandleReloadsWhenWoodpeckerFails(t *testing.T) {
	a, s, _ := setup(t)
	a.WP.Token = "expired"
	if err := a.RevokeHandle(context.Background(), "sherpas-api"); err == nil {
		t.Fatal("RevokeHandle must report the Woodpecker failure")
	}
	if len(s.puts) != 1 || aws.ToString(s.puts[0].Value) != material.Placeholder {
		t.Fatalf("the placeholder must be written: %d puts", len(s.puts))
	}
	if len(s.started) != 1 {
		t.Fatalf("the broker must reload even when Woodpecker fails: %v", s.started)
	}
}

func TestHandleRefusesNonCIClients(t *testing.T) {
	a, _, _ := setup(t)
	for _, name := range []string{"loup", "deploy-bot", "ghost"} {
		if err := a.IssueHandle(context.Background(), name); err == nil {
			t.Fatalf("IssueHandle(%s) must fail", name)
		}
	}
}

func TestSetMaterial(t *testing.T) {
	a, s, _ := setup(t)
	if err := a.SetMaterial(context.Background(), "static/github-packages-read", []byte("ghp_x")); err != nil {
		t.Fatal(err)
	}
	if p := s.puts[0]; aws.ToString(p.Name) != "/sherpas/sesame/static/github-packages-read" || p.Tier != types.ParameterTierAdvanced {
		t.Fatalf("static put = %s tier %s", aws.ToString(p.Name), p.Tier)
	}
	if err := a.SetMaterial(context.Background(), "aws/key", []byte(`{"access_key_id":"AKIA","secret_access_key":"s"}`)); err != nil {
		t.Fatal(err)
	}
	for slot, value := range map[string]string{
		"static/ghost":                "x",
		"app/pem":                     "not a pem",
		"aws/key":                     `{"access_key_id":"AKIA"}`,
		"handles/sherpas-api":         "sha256:00",
		"headscale/woodpecker-x":      "k",
		"static/github-packages-read": "  \n",
	} {
		if err := a.SetMaterial(context.Background(), slot, []byte(value)); err == nil {
			t.Fatalf("SetMaterial(%s) accepted %q", slot, value)
		}
	}
	if len(s.puts) != 2 {
		t.Fatalf("refused slots must write nothing: %d puts", len(s.puts))
	}
}

func TestSetMaterialAppPEMIsAnRSAKey(t *testing.T) {
	a, s, _ := setup(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"EC key":                {Type: "PRIVATE KEY", Bytes: der},
		"PEM block of garbage":  {Type: "RSA PRIVATE KEY", Bytes: []byte("not DER")},
		"public key, not a key": {Type: "PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&rk.PublicKey)},
	} {
		if err := a.SetMaterial(context.Background(), "app/pem", pem.EncodeToMemory(block)); err == nil {
			t.Fatalf("app/pem accepted a %s the broker cannot sign with", name)
		}
	}
	if len(s.puts) != 0 {
		t.Fatalf("a refused app/pem must write nothing: %d puts", len(s.puts))
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	if err := a.SetMaterial(context.Background(), "app/pem", key); err != nil {
		t.Fatal(err)
	}
}

// Contract 2: an overwrite without KeyId re-encrypts the parameter under aws/ssm.
func TestEveryPutIsEncryptedUnderTheSesameKey(t *testing.T) {
	a, s, _ := setup(t)
	ctx := context.Background()
	if err := a.IssueHandle(ctx, "sherpas-api"); err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeHandle(ctx, "sherpas-api"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMaterial(ctx, "static/github-packages-read", []byte("ghp_x")); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMaterial(ctx, "headscale/broker", []byte("k")); err != nil {
		t.Fatal(err)
	}
	if len(s.puts) != 4 {
		t.Fatalf("puts = %d, want 4", len(s.puts))
	}
	for _, p := range s.puts {
		if aws.ToString(p.KeyId) != "alias/sherpas-sesame" || p.Type != types.ParameterTypeSecureString {
			t.Fatalf("put %s: KeyId %q type %q", aws.ToString(p.Name), aws.ToString(p.KeyId), p.Type)
		}
	}
	a.KMSKeyID = "alias/other"
	if err := a.SetMaterial(ctx, "headscale/broker", []byte("k")); err != nil || aws.ToString(s.puts[4].KeyId) != "alias/other" {
		t.Fatalf("override: %v", err)
	}
	a.KMSKeyID = ""
	if err := a.SetMaterial(ctx, "headscale/broker", []byte("k")); err == nil || len(s.puts) != 5 {
		t.Fatal("a put without a KMS key id must be refused before it reaches SSM")
	}
}
