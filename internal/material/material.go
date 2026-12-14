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

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/Les-Sherpas/sesame/internal/aptsign"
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
	// RegistrySignedAt and HandlesSignedAt are the signing times of the registry and the
	// handles in service, zero when Options.SigningKey is nil.
	RegistrySignedAt time.Time
	HandlesSignedAt  time.Time
	// RegistryWarnings lists what the registry in service breaks but the broker still
	// serves (registry.TagOnlyWrites without Options.EnforceTagOnlyWrites).
	RegistryWarnings []string
	// AptKeys holds the parsed OpenPGP key of every gpg-key static secret an apt_sign
	// grant names, by static name: the apt signing oracle signs with them.
	AptKeys map[string]*openpgp.Entity
}

func HashHandle(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return hex.EncodeToString(sum[:])
}

// Load reads the mounted files into a snapshot and fails on any file that does not
// load: the broker refuses to start on material it cannot trust.
func (o Options) Load(policyDir, runtimeDir string) (*Snapshot, error) {
	s, err := o.Reload(nil, policyDir, runtimeDir)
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
//
// With o.SigningKey set, the registry and handles.json load only with a valid signature
// (signature.go): an unsigned registry is a registry that did not load, and unsigned
// handles are no handles.
func (o Options) Reload(prev *Snapshot, policyDir, runtimeDir string) (*Snapshot, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	var errs []error
	s := &Snapshot{Handles: map[string]string{}, Static: map[string]string{}, RotatedAt: map[string]time.Time{}, AptKeys: map[string]*openpgp.Entity{}}
	var prevRegistryAt, prevHandlesAt time.Time
	if prev != nil {
		prevRegistryAt, prevHandlesAt = prev.RegistrySignedAt, prev.HandlesSignedAt
	}
	s.HandlesSignedAt = prevHandlesAt
	policy, err := readDir(policyDir)
	if err == nil && o.SigningKey != nil {
		s.RegistrySignedAt, err = o.verify(RegistryFile, policy[RegistryFile], policy[RegistryFile+SignatureSuffix], prevRegistryAt)
	}
	if err == nil {
		s.Registry, err = registry.Parse(policy[RegistryFile])
	}
	if err == nil {
		if faults := s.Registry.TagOnlyWrites(); len(faults) != 0 {
			if o.EnforceTagOnlyWrites {
				s.Registry, err = nil, fmt.Errorf("registry: %w", errors.Join(faults...))
			} else {
				for _, f := range faults {
					s.RegistryWarnings = append(s.RegistryWarnings, f.Error())
				}
			}
		}
	}
	if err != nil {
		if prev == nil {
			return nil, err
		}
		errs = append(errs, err)
		s.Registry, s.RegistrySHA256, s.RegistrySignedAt, s.RegistryWarnings = prev.Registry, prev.RegistrySHA256, prev.RegistrySignedAt, prev.RegistryWarnings
	} else {
		sum := sha256.Sum256(policy[RegistryFile])
		s.RegistrySHA256 = hex.EncodeToString(sum[:])
	}
	runtime, err := readDir(runtimeDir)
	s.Digest = digest(policy, runtime)
	if err != nil {
		if prev != nil {
			s.AppKey, s.AWSKey, s.Static, s.RotatedAt, s.AptKeys = prev.AppKey, prev.AWSKey, prev.Static, prev.RotatedAt, prev.AptKeys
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
	if b, ok := runtime[HandlesFile]; ok {
		err = nil
		if o.SigningKey != nil {
			s.HandlesSignedAt, err = o.verify(HandlesFile, b, runtime[HandlesFile+SignatureSuffix], prevHandlesAt)
		}
		if err == nil {
			s.Handles, err = parseHandles(b, s.Registry)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("handles.json (every handle refused until it loads): %w", err))
			s.Handles, s.HandlesSignedAt = map[string]string{}, prevHandlesAt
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
	for name := range aptKeyNames(s.Registry) {
		v, ok := s.Static[name]
		if !ok {
			continue
		}
		if s.AptKeys[name], err = aptsign.ParseKey(v); err != nil {
			delete(s.AptKeys, name)
			keep("static."+name, err, func(p *Snapshot) {
				if k, ok := p.AptKeys[name]; ok {
					s.AptKeys[name] = k
				}
			})
		}
	}
	return s, errors.Join(errs...)
}

// aptKeyNames lists the gpg-key static secrets some apt_sign grant names: only those
// are parsed, so a key no grant uses never fails a reload.
func aptKeyNames(r *registry.Registry) map[string]bool {
	out := map[string]bool{}
	for _, c := range r.Clients {
		for _, g := range c.Grants(true) {
			if g.AptSign == nil {
				continue
			}
			if g.AptSign.Key != registry.Wildcard {
				out[g.AptSign.Key] = true
				continue
			}
			for _, st := range r.StaticSecrets {
				if st.Kind == registry.KindGPGKey {
					out[st.Name] = true
				}
			}
		}
	}
	return out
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
		if !c.IsCI() {
			return nil, fmt.Errorf("%q is a %s client, not a CI client", name, c.Kind)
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
func (o Options) Watch(ctx context.Context, policyDir, runtimeDir string, every time.Duration, s *Store, report func(*Snapshot, error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur := s.Get()
		next, err := o.Reload(cur, policyDir, runtimeDir)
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
