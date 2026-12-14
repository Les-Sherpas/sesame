package material

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dirs(t *testing.T) (policy, runtime string) {
	t.Helper()
	policy, runtime = t.TempDir(), t.TempDir()
	reg, err := os.ReadFile("../registry/testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write(t, policy, RegistryFile, string(reg))
	return policy, runtime
}

// write replaces a file atomically, as a Kubernetes volume update does, so the
// watcher never reads it half-written. The hidden temp name is skipped by Load.
func write(t *testing.T, dir, name, content string) {
	t.Helper()
	tmp := filepath.Join(dir, ".tmp-"+name)
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func pemKey(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

func TestLoadFull(t *testing.T) {
	policy, runtime := dirs(t)
	write(t, runtime, "app.pem", pemKey(t))
	write(t, runtime, "aws.json", `{"access_key_id":"AKIAX","secret_access_key":"s"}`)
	write(t, runtime, "handles.json", `{"`+HashHandle("bh_omp")+`":"oh-my-pi"}`)
	write(t, runtime, "static.macos-signing-p12", "cDEy")
	write(t, runtime, "static.github-packages-read", Placeholder)
	write(t, runtime, "static-meta.json", `{"macos-signing-p12":"2026-12-12T10:00:00Z"}`)
	s, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if s.AppKey == nil || s.AWSKey.AccessKeyID != "AKIAX" {
		t.Fatal("app key or aws key not loaded")
	}
	if s.Handles[HashHandle("bh_omp")] != "oh-my-pi" {
		t.Fatalf("handles = %v", s.Handles)
	}
	if s.Static["macos-signing-p12"] != "cDEy" {
		t.Fatal("static not loaded")
	}
	if _, ok := s.Static["github-packages-read"]; ok {
		t.Fatal("a placeholder must read as absent")
	}
	if s.RotatedAt["macos-signing-p12"].IsZero() {
		t.Fatal("rotated_at not loaded")
	}
}

func TestLoadEmptyRuntimeIsUnconfigured(t *testing.T) {
	policy, runtime := dirs(t)
	s, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if s.AppKey != nil || s.AWSKey != nil || len(s.Handles) != 0 || len(s.Static) != 0 {
		t.Fatal("empty runtime must load as unconfigured")
	}
}

func TestLoadRejects(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"handle for an operator":   {"handles.json": `{"` + HashHandle("x") + `":"loup"}`},
		"handle for a workload":    {"handles.json": `{"` + HashHandle("x") + `":"deploy-bot"}`},
		"handle key not a sha256":  {"handles.json": `{"abc":"oh-my-pi"}`},
		"aws.json missing a field": {"aws.json": `{"access_key_id":"AKIAX"}`},
		"app.pem not a key":        {"app.pem": "not a PEM block\n"},
	} {
		t.Run(name, func(t *testing.T) {
			policy, runtime := dirs(t)
			for f, c := range files {
				write(t, runtime, f, c)
			}
			if _, err := (Options{}).Load(policy, runtime); err == nil {
				t.Fatal("Load accepted invalid material")
			}
		})
	}
}

func TestLoadSkipsHandleOfUnknownClient(t *testing.T) {
	// The registry ConfigMap and the runtime Secret update independently: a client
	// just removed from the registry can still have a handle for one reload.
	policy, runtime := dirs(t)
	write(t, runtime, "handles.json", `{"`+HashHandle("x")+`":"ghost","`+HashHandle("bh_omp")+`":"oh-my-pi"}`)
	s, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Handles[HashHandle("x")]; ok {
		t.Fatal("a handle of a client absent from the registry must be dropped")
	}
	if s.Handles[HashHandle("bh_omp")] != "oh-my-pi" {
		t.Fatalf("handles = %v", s.Handles)
	}
}

func TestKubernetesMountLayout(t *testing.T) {
	// A Secret volume holds ..data/ and symlinks to it; hidden entries are skipped.
	// Files are read through ..data, so a top-level symlink kubelet has not yet
	// removed (here: dangling) never mixes two versions or fails the load.
	policy, runtime := dirs(t)
	data := filepath.Join(runtime, "..2026_12_12")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, data, "static.macos-signing-p12", "v")
	if err := os.Symlink(data, filepath.Join(runtime, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "static.macos-signing-p12"), filepath.Join(runtime, "static.macos-signing-p12")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "aws.json"), filepath.Join(runtime, "aws.json")); err != nil {
		t.Fatal(err)
	}
	s, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if s.Static["macos-signing-p12"] != "v" {
		t.Fatal("symlinked file not read")
	}
	if s.AWSKey != nil {
		t.Fatal("a dangling top-level symlink must not be read")
	}
}

func TestWatchReloadsAndRefusesEveryHandleOnABadHandlesFile(t *testing.T) {
	policy, runtime := dirs(t)
	first, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	var store Store
	store.Set(first)
	events := make(chan string, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The watcher reports a still-invalid file on every tick: drop what the test does not read.
	send := func(e string) {
		select {
		case events <- e:
		default:
		}
	}
	go Options{}.Watch(ctx, policy, runtime, 10*time.Millisecond, &store, func(s *Snapshot, err error) {
		if err != nil {
			send("error")
			return
		}
		send("reload")
	})
	write(t, runtime, "handles.json", `{"`+HashHandle("bh_omp")+`":"oh-my-pi"}`)
	if e := <-events; e != "reload" {
		t.Fatalf("got %s, want reload", e)
	}
	if store.Get().Handles[HashHandle("bh_omp")] != "oh-my-pi" {
		t.Fatal("store not updated")
	}
	write(t, runtime, "handles.json", `{"`+HashHandle("bh_omp")+`":"loup"}`)
	if e := <-events; e != "error" {
		t.Fatalf("got %s, want error", e)
	}
	// Keeping the previous handles would keep a revoked one alive: refuse them all.
	if h := store.Get().Handles; len(h) != 0 {
		t.Fatalf("handles = %v, want none after handles.json failed to load", h)
	}
	if store.Get().Registry == nil {
		t.Fatal("the registry must stay in service")
	}
}

func TestReloadWithoutPreviousSnapshot(t *testing.T) {
	policy, runtime := dirs(t)
	write(t, runtime, "app.pem", "not a PEM block\n")
	write(t, runtime, "handles.json", `{"`+HashHandle("bh_omp")+`":"oh-my-pi"}`)
	s, err := Options{}.Reload(nil, policy, runtime)
	if err == nil || s == nil || s.AppKey != nil || s.Handles[HashHandle("bh_omp")] != "oh-my-pi" {
		t.Fatalf("Options{}.Reload(nil) = %+v, %v: want the handles, no App key and the error", s, err)
	}
	write(t, policy, RegistryFile, "clients: [ { name: x, kind: robot } ]\n")
	if s, err := (Options{}).Reload(nil, policy, runtime); s != nil || err == nil {
		t.Fatal("with no registry to serve, Reload must return no snapshot")
	}
}

func TestReloadReportsTheSHA256OfTheRegistryInService(t *testing.T) {
	policy, runtime := dirs(t)
	reg, err := os.ReadFile(filepath.Join(policy, RegistryFile))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(reg)
	want := hex.EncodeToString(sum[:])
	s, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if s.RegistrySHA256 != want {
		t.Fatalf("registry sha256 = %q, want %q", s.RegistrySHA256, want)
	}
	// A registry that does not parse leaves the previous one in service, and its hash.
	write(t, policy, RegistryFile, "clients: [ { name: x, kind: robot } ]\n")
	next, err := Options{}.Reload(s, policy, runtime)
	if err == nil || next.RegistrySHA256 != want {
		t.Fatalf("broken registry: sha256 = %q, err %v; want the previous %q", next.RegistrySHA256, err, want)
	}
	// A changed registry that parses is reported by its own hash.
	changed := append(reg, []byte("# reviewed change\n")...)
	write(t, policy, RegistryFile, string(changed))
	next, err = Options{}.Reload(s, policy, runtime)
	sum = sha256.Sum256(changed)
	if err != nil || next.RegistrySHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("changed registry: sha256 = %q, err %v", next.RegistrySHA256, err)
	}
}

func TestTagOnlyWritesWarnsUntilEnforced(t *testing.T) {
	policy, runtime := dirs(t)
	live, err := os.ReadFile("../registry/testdata/live-2026-12-14.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write(t, policy, RegistryFile, string(live))
	// Off: the broker starts on today's registry and reports each push client's write PAT.
	s, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.RegistryWarnings) != 4 || !strings.Contains(s.RegistryWarnings[0], `client "periscope"`) {
		t.Fatalf("warnings = %q", s.RegistryWarnings)
	}
	// On: it refuses to start on it...
	enforce := Options{EnforceTagOnlyWrites: true}
	if s, err := enforce.Load(policy, runtime); s != nil || err == nil || !strings.Contains(err.Error(), "sherpas-flock:publish") {
		t.Fatalf("enforced Load = %v, %v", s, err)
	}
	// ...starts on a registry without faults...
	dirsOK, _ := dirs(t)
	ok, err := enforce.Load(dirsOK, runtime)
	if err != nil || len(ok.RegistryWarnings) != 0 {
		t.Fatalf("clean registry: %v, %v", ok, err)
	}
	// ...and keeps serving it when a reload brings the faults back.
	next, err := enforce.Reload(ok, policy, runtime)
	if err == nil || next.Registry != ok.Registry || len(next.RegistryWarnings) != 0 {
		t.Fatalf("faulty reload: %v, %v", next, err)
	}
}

func TestHashHandle(t *testing.T) {
	h := HashHandle("bh_x")
	if len(h) != 64 || strings.ToLower(h) != h {
		t.Fatalf("HashHandle = %q", h)
	}
}

// firstReport starts a watcher on a store holding good and returns what its first
// reload reported. The files are broken before the watcher starts, so its first tick
// sees the whole change at once, as one Secret update does.
func firstReport(t *testing.T, policy, runtime string, good *Snapshot) (*Store, error) {
	t.Helper()
	var store Store
	store.Set(good)
	errs := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go Options{}.Watch(ctx, policy, runtime, 10*time.Millisecond, &store, func(_ *Snapshot, err error) {
		select {
		case errs <- err:
		default:
		}
	})
	select {
	case err := <-errs:
		cancel()
		return &store, err
	case <-time.After(5 * time.Second):
		t.Fatal("no reload reported")
		return nil, nil
	}
}

// CODE-1: revoking a handle must take effect within one reload even when the same
// update carries another file that fails to load. Each item keeps its own last good
// value; the handles never do.
func TestRevocationAppliesDespiteUnrelatedLoadError(t *testing.T) {
	for name, brk := range map[string]func(t *testing.T, policy, runtime string){
		"static-meta.json": func(t *testing.T, _, runtime string) { write(t, runtime, "static-meta.json", `{"x":"not-a-time"}`) },
		"app.pem":          func(t *testing.T, _, runtime string) { write(t, runtime, "app.pem", "not a PEM block\n") },
		"aws.json":         func(t *testing.T, _, runtime string) { write(t, runtime, "aws.json", `{"access_key_id":"AKIAX"}`) },
		"registry": func(t *testing.T, policy, _ string) {
			write(t, policy, RegistryFile, "clients: [ { name: x, kind: robot } ]\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			policy, runtime := dirs(t)
			leaked := HashHandle("bh_leaked")
			write(t, runtime, "app.pem", pemKey(t))
			write(t, runtime, "aws.json", `{"access_key_id":"AKIAX","secret_access_key":"s"}`)
			write(t, runtime, "static-meta.json", `{"macos-signing-p12":"2026-12-12T10:00:00Z"}`)
			write(t, runtime, "handles.json", `{"`+leaked+`":"oh-my-pi","`+HashHandle("bh_pr")+`":"sherpas-api:pr"}`)
			good, err := Options{}.Load(policy, runtime)
			if err != nil {
				t.Fatal(err)
			}
			// The operator revokes oh-my-pi; the same update breaks another file.
			write(t, runtime, "handles.json", `{"`+HashHandle("bh_pr")+`":"sherpas-api:pr"}`)
			brk(t, policy, runtime)
			store, err := firstReport(t, policy, runtime, good)
			if err == nil {
				t.Fatal("the broken file must be reported")
			}
			got := store.Get()
			if client, ok := got.Handles[leaked]; ok {
				t.Fatalf("revoked handle still resolves to %q after a failed reload (%v)", client, err)
			}
			if got.Handles[HashHandle("bh_pr")] != "sherpas-api:pr" {
				t.Fatalf("handles = %v, want the new handles.json", got.Handles)
			}
			if got.Registry == nil || got.AppKey == nil || got.AWSKey == nil || got.RotatedAt["macos-signing-p12"].IsZero() {
				t.Fatalf("an item that failed to load must keep its last good value: %+v", got)
			}
		})
	}
}
