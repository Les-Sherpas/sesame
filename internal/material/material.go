// Package material loads the broker's mounted policy and runtime files into an
// immutable snapshot and swaps it in when the files change. The broker never writes
// them: the SSM document of environments/aws/k3s/sesame.tf does.
package material

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	Placeholder  = "PLACEHOLDER_SET_EXTERNALLY"
	RegistryFile = "machine-credentials.yaml"
)

type AWSKey struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

type Snapshot struct {
	Registry  *registry.Registry
	AppKey    *rsa.PrivateKey
	AWSKey    *AWSKey
	Handles   map[string]string // lowercase hex SHA-256 of a handle -> client name
	Static    map[string]string
	RotatedAt map[string]time.Time
	Digest    string
	// RegistrySHA256 is the lowercase hex SHA-256 of the machine-credentials.yaml bytes
	// in service: `sha256sum machine-credentials.yaml` on the reviewed commit matches it.
	RegistrySHA256 string
}

func HashHandle(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return hex.EncodeToString(sum[:])
}

// Load reads the mounted files into a snapshot and fails on any file that does not
// load: the broker refuses to start on material it cannot trust.
func Load(policyDir, runtimeDir string) (*Snapshot, error) {
	s, err := Reload(nil, policyDir, runtimeDir)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Reload builds the snapshot to serve from the mounted files, loading each item on
// its own so that one broken file never freezes the others. The handles are the
// revocation path: they always come from the current handles.json, and a handles.json
// that does not load (or a runtime directory that cannot be read) leaves no handle
// at all. Any other item that fails keeps its value from prev. The error joins every
// failure; the snapshot is nil only when prev is nil and the registry did not load.
func Reload(prev *Snapshot, policyDir, runtimeDir string) (*Snapshot, error) {
	var errs []error
	s := &Snapshot{Handles: map[string]string{}, Static: map[string]string{}, RotatedAt: map[string]time.Time{}}
	policy, err := readDir(policyDir)
	if err == nil {
		s.Registry, err = registry.Parse(policy[RegistryFile])
	}
	if err != nil {
		if prev == nil {
			return nil, err
		}
		errs = append(errs, err)
		s.Registry, s.RegistrySHA256 = prev.Registry, prev.RegistrySHA256
	} else {
		sum := sha256.Sum256(policy[RegistryFile])
		s.RegistrySHA256 = hex.EncodeToString(sum[:])
	}
	runtime, err := readDir(runtimeDir)
	s.Digest = digest(policy, runtime)
	if err != nil {
		if prev != nil {
			s.AppKey, s.AWSKey, s.Static, s.RotatedAt = prev.AppKey, prev.AWSKey, prev.Static, prev.RotatedAt
		}
		return s, errors.Join(append(errs, err)...)
	}
	keep := func(item string, err error, restore func(*Snapshot)) {
		errs = append(errs, fmt.Errorf("%s: %w", item, err))
		if prev != nil {
			restore(prev)
		}
	}
	if b, ok := runtime["app.pem"]; ok {
		if s.AppKey, err = ParseRSA(b); err != nil {
			keep("app.pem", err, func(p *Snapshot) { s.AppKey = p.AppKey })
		}
	}
	if b, ok := runtime["aws.json"]; ok {
		if s.AWSKey, err = parseAWSKey(b); err != nil {
			keep("aws.json", err, func(p *Snapshot) { s.AWSKey = p.AWSKey })
		}
	}
	if b, ok := runtime["handles.json"]; ok {
		if s.Handles, err = parseHandles(b, s.Registry); err != nil {
			errs = append(errs, fmt.Errorf("handles.json (every handle refused until it loads): %w", err))
			s.Handles = map[string]string{}
		}
	}
	if b, ok := runtime["static-meta.json"]; ok {
		if err := json.Unmarshal(b, &s.RotatedAt); err != nil {
			s.RotatedAt = map[string]time.Time{}
			keep("static-meta.json", err, func(p *Snapshot) { s.RotatedAt = p.RotatedAt })
		}
	}
	for _, st := range s.Registry.StaticSecrets {
		if b, ok := runtime["static."+st.Name]; ok && string(b) != Placeholder {
			s.Static[st.Name] = string(b)
		}
	}
	return s, errors.Join(errs...)
}

func parseAWSKey(b []byte) (*AWSKey, error) {
	// The decoder's own error can quote the secret's bytes: name the cause instead.
	var k AWSKey
	if json.Unmarshal(b, &k) != nil {
		return nil, errors.New(`not a JSON object: want {"access_key_id":…,"secret_access_key":…}`)
	}
	if k.AccessKeyID == "" || k.SecretAccessKey == "" {
		return nil, errors.New(`a field is missing or empty: want {"access_key_id":…,"secret_access_key":…}`)
	}
	return &k, nil
}

// parseHandles reads handles.json against the registry in service. Any invalid entry
// rejects the whole file.
func parseHandles(b []byte, reg *registry.Registry) (map[string]string, error) {
	var handles map[string]string
	if err := json.Unmarshal(b, &handles); err != nil {
		return nil, err
	}
	if handles == nil {
		handles = map[string]string{}
	}
	for hash, name := range handles {
		if _, err := hex.DecodeString(hash); err != nil || len(hash) != 64 {
			return nil, fmt.Errorf("the key for %q is not a SHA-256", name)
		}
		c, ok := reg.Client(name)
		if !ok {
			// The registry ConfigMap and this Secret are two volumes updated
			// independently: a client just removed from the registry can still
			// have a handle. Drop it; identity.Resolve answers 401 for it anyway.
			delete(handles, hash)
			continue
		}
		if c.Kind == registry.KindOperator {
			return nil, fmt.Errorf("%q is an operator, not a CI client", name)
		}
	}
	return handles, nil
}

// readDir reads every visible regular file of dir. A Kubernetes volume holds a
// hidden ..data symlink to the current version's directory and top-level symlinks
// into it; kubelet swaps ..data atomically but adds and removes the top-level
// symlinks around that swap. Reading from ..data, resolved once, sees exactly one
// version.
func readDir(dir string) (map[string][]byte, error) {
	if d, err := filepath.EvalSymlinks(filepath.Join(dir, "..data")); err == nil {
		dir = d
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if out[e.Name()], err = os.ReadFile(path); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func digest(policy, runtime map[string][]byte) string {
	h := sha256.New()
	for _, set := range []struct {
		tag   string
		files map[string][]byte
	}{{"p", policy}, {"r", runtime}} {
		names := make([]string, 0, len(set.files))
		for n := range set.files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(h, "%s/%s\x00%d\x00", set.tag, n, len(set.files[n]))
			h.Write(set.files[n])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ParseRSA reads the GitHub App private key the broker signs with; `sesame admin
// material set app/pem` checks a new key with it before writing it to SSM.
func ParseRSA(b []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("not an RSA private key (PKCS#1 or PKCS#8)")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return rk, nil
}

type Store struct{ p atomic.Pointer[Snapshot] }

func (s *Store) Get() *Snapshot  { return s.p.Load() }
func (s *Store) Set(v *Snapshot) { s.p.Store(v) }

// Watch reloads the files every interval (see Reload) and reports each snapshot it
// puts in service. A reload with a failing item still puts its snapshot in service,
// so a revocation is never held back, and is reported with its error on every tick
// until the files are fixed; a clean reload with an unchanged digest reports nothing.
func Watch(ctx context.Context, policyDir, runtimeDir string, every time.Duration, s *Store, report func(*Snapshot, error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur := s.Get()
		next, err := Reload(cur, policyDir, runtimeDir)
		if next == nil {
			report(nil, err)
			continue
		}
		if err == nil && cur != nil && cur.Digest == next.Digest {
			continue
		}
		s.Set(next)
		report(next, err)
	}
}
