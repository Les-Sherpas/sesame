package material

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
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
	s, err := Load(policy, runtime)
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
	s, err := Load(policy, runtime)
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
		"handle key not a sha256":  {"handles.json": `{"abc":"oh-my-pi"}`},
		"aws.json missing a field": {"aws.json": `{"access_key_id":"AKIAX"}`},
		"app.pem not a key":        {"app.pem": "not a PEM block\n"},
	} {
		t.Run(name, func(t *testing.T) {
			policy, runtime := dirs(t)
			for f, c := range files {
				write(t, runtime, f, c)
			}
			if _, err := Load(policy, runtime); err == nil {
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
	s, err := Load(policy, runtime)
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
	s, err := Load(policy, runtime)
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

func TestWatchReloadsAndKeepsLastGood(t *testing.T) {
	policy, runtime := dirs(t)
	first, err := Load(policy, runtime)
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
	go Watch(ctx, policy, runtime, 10*time.Millisecond, &store, func(s *Snapshot, err error) {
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
	if store.Get().Handles[HashHandle("bh_omp")] != "oh-my-pi" {
		t.Fatal("a failed reload must keep the last good snapshot")
	}
}

func TestHashHandle(t *testing.T) {
	h := HashHandle("bh_x")
	if len(h) != 64 || strings.ToLower(h) != h {
		t.Fatalf("HashHandle = %q", h)
	}
}
