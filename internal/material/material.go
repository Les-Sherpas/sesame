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
}

func HashHandle(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return hex.EncodeToString(sum[:])
}

func Load(policyDir, runtimeDir string) (*Snapshot, error) {
	policy, err := readDir(policyDir)
	if err != nil {
		return nil, err
	}
	runtime, err := readDir(runtimeDir)
	if err != nil {
		return nil, err
	}
	reg, err := registry.Parse(policy[RegistryFile])
	if err != nil {
		return nil, err
	}
	s := &Snapshot{
		Registry:  reg,
		Handles:   map[string]string{},
		Static:    map[string]string{},
		RotatedAt: map[string]time.Time{},
		Digest:    digest(policy, runtime),
	}
	if b, ok := runtime["app.pem"]; ok {
		if s.AppKey, err = parseRSA(b); err != nil {
			return nil, fmt.Errorf("app.pem: %w", err)
		}
	}
	if b, ok := runtime["aws.json"]; ok {
		var k AWSKey
		if json.Unmarshal(b, &k) != nil || k.AccessKeyID == "" || k.SecretAccessKey == "" {
			return nil, errors.New(`aws.json: want {"access_key_id":…,"secret_access_key":…}`)
		}
		s.AWSKey = &k
	}
	if b, ok := runtime["handles.json"]; ok {
		if err := json.Unmarshal(b, &s.Handles); err != nil {
			return nil, fmt.Errorf("handles.json: %w", err)
		}
		for hash, name := range s.Handles {
			if _, err := hex.DecodeString(hash); err != nil || len(hash) != 64 {
				return nil, fmt.Errorf("handles.json: the key for %q is not a SHA-256", name)
			}
			c, ok := reg.Client(name)
			if !ok {
				// The registry ConfigMap and this Secret are two volumes updated
				// independently: a client just removed from the registry can still
				// have a handle. Drop it; identity.Resolve answers 401 for it anyway.
				delete(s.Handles, hash)
				continue
			}
			if c.Kind == registry.KindOperator {
				return nil, fmt.Errorf("handles.json: %q is an operator, not a CI client", name)
			}
		}
	}
	if b, ok := runtime["static-meta.json"]; ok {
		if err := json.Unmarshal(b, &s.RotatedAt); err != nil {
			return nil, fmt.Errorf("static-meta.json: %w", err)
		}
	}
	for _, st := range reg.StaticSecrets {
		if b, ok := runtime["static."+st.Name]; ok && string(b) != Placeholder {
			s.Static[st.Name] = string(b)
		}
	}
	return s, nil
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

func parseRSA(b []byte) (*rsa.PrivateKey, error) {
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

// Watch reloads the files every interval. A load that fails is reported and the
// last good snapshot stays in service; an unchanged digest reports nothing.
func Watch(ctx context.Context, policyDir, runtimeDir string, every time.Duration, s *Store, report func(*Snapshot, error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		next, err := Load(policyDir, runtimeDir)
		if err != nil {
			report(nil, err)
			continue
		}
		if cur := s.Get(); cur != nil && cur.Digest == next.Digest {
			continue
		}
		s.Set(next)
		report(next, nil)
	}
}
