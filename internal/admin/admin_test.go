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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

type fakeSSM struct {
	puts    []*ssm.PutParameterInput
	started []string
	// cutOver: the GKE cut-over removed the k3s association.
	cutOver bool
}

func (f *fakeSSM) PutParameter(_ context.Context, in *ssm.PutParameterInput, _ ...func(*ssm.Options)) (*ssm.PutParameterOutput, error) {
	f.puts = append(f.puts, in)
	return &ssm.PutParameterOutput{}, nil
}

func (f *fakeSSM) ListAssociations(_ context.Context, in *ssm.ListAssociationsInput, _ ...func(*ssm.Options)) (*ssm.ListAssociationsOutput, error) {
	if f.cutOver || aws.ToString(in.AssociationFilterList[0].Value) != Association {
		return &ssm.ListAssociationsOutput{}, nil
	}
	return &ssm.ListAssociationsOutput{Associations: []types.Association{{AssociationId: aws.String("assoc-1")}}}, nil
}

func (f *fakeSSM) StartAssociationsOnce(_ context.Context, in *ssm.StartAssociationsOnceInput, _ ...func(*ssm.Options)) (*ssm.StartAssociationsOnceOutput, error) {
	f.started = append(f.started, in.AssociationIds...)
	return &ssm.StartAssociationsOnceOutput{}, nil
}

// kubectl fakes the four kubectl calls of Reload against a cluster holding (or not) the
// CronJob of gke/apps/sesame-material in sherpas-gitops.
type kubectl struct {
	cronJob bool
	// conditions are the True condition types each `get job` returns in turn, the last
	// one repeating.
	conditions []string
	logs       string
	calls      [][]string
	jobs       []string
}

func (k *kubectl) Kubectl(_ context.Context, args ...string) ([]byte, error) {
	k.calls = append(k.calls, args)
	if len(args) < 3 || args[0] != "-n" || args[1] != MaterialNamespace {
		return nil, fmt.Errorf("kubectl %v: not in namespace %s", args, MaterialNamespace)
	}
	switch verb := args[2:]; {
	case verb[0] == "get" && verb[1] == "cronjob":
		if k.cronJob {
			return []byte("cronjob.batch/sesame-material\n"), nil
		}
		return nil, nil
	case verb[0] == "create" && verb[1] == "job" && verb[3] == "--from=cronjob/sesame-material":
		k.jobs = append(k.jobs, verb[2])
		return []byte("job.batch/" + verb[2] + " created\n"), nil
	case verb[0] == "get" && verb[1] == "job":
		c := k.conditions[0]
		if len(k.conditions) > 1 {
			k.conditions = k.conditions[1:]
		}
		return []byte(c), nil
	case verb[0] == "logs":
		return []byte(k.logs), nil
	}
	return nil, fmt.Errorf("kubectl %v: unexpected", args)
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
	jobPoll = time.Millisecond
	s := &fakeSSM{}
	k := &kubectl{cronJob: true, conditions: []string{"SuccessCriteriaMet Complete"}, logs: "sesame objects are in place\n"}
	return &Admin{
		SSM: s, Kube: k, Registry: reg, Rand: rand.Reader, Out: &bytes.Buffer{}, KMSKeyID: DefaultKMSKeyID,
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

// After the cut-over to GKE, reload starts the writer as `kubectl create job --from=cronjob` does,
// and says whether it worked.
func TestReloadCreatesAJobFromTheCronJobAndWaits(t *testing.T) {
	a, s, _ := setup(t)
	k := &kubectl{cronJob: true, conditions: []string{"", "", "SuccessCriteriaMet Complete"},
		logs: "sesame objects are in place: 3 handles, 2 statics\n"}
	a.Kube = k
	if err := a.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(k.jobs) != 1 || !strings.HasPrefix(k.jobs[0], "reload-") {
		t.Fatalf("jobs created = %v", k.jobs)
	}
	if polls := len(k.calls) - 3; polls != 3 {
		t.Fatalf("polled the job %d times, want 3: %v", polls, k.calls)
	}
	out := a.Out.(*bytes.Buffer).String()
	if !strings.Contains(out, "reload done on GKE: sesame objects are in place: 3 handles, 2 statics") {
		t.Fatalf("output = %q", out)
	}
	if strings.Join(s.started, ",") != "assoc-1" {
		t.Fatalf("the k3s association must start while it exists: %v", s.started)
	}
}

func TestReloadAfterTheCutOverStartsOnlyTheJob(t *testing.T) {
	a, s, _ := setup(t)
	s.cutOver = true
	if err := a.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k := a.Kube.(*kubectl); len(k.jobs) != 1 || len(s.started) != 0 {
		t.Fatalf("jobs %v, associations %v", k.jobs, s.started)
	}
}

func TestReloadWithoutTheCronJobStartsOnlyTheAssociation(t *testing.T) {
	a, s, _ := setup(t)
	k := &kubectl{}
	a.Kube = k
	if err := a.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(k.jobs) != 0 || strings.Join(s.started, ",") != "assoc-1" {
		t.Fatalf("jobs %v, associations %v", k.jobs, s.started)
	}
}

func TestReloadWithNeitherWriterFails(t *testing.T) {
	a, s, _ := setup(t)
	a.Kube = &kubectl{}
	s.cutOver = true
	if err := a.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "nothing to reload") {
		t.Fatalf("err = %v", err)
	}
}

func TestReloadReportsAFailedJob(t *testing.T) {
	a, s, _ := setup(t)
	a.Kube = &kubectl{cronJob: true, conditions: []string{"", "FailureTarget Failed"},
		logs: "AccessDenied: kms:Sign on alias/sesame-material-signing\n"}
	err := a.Reload(context.Background())
	if err == nil || !strings.Contains(err.Error(), "failed: AccessDenied: kms:Sign") {
		t.Fatalf("err = %v", err)
	}
	if len(s.started) != 1 {
		t.Fatalf("the association must still start: %v", s.started)
	}
}
