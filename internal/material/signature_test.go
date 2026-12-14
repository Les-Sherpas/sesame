package material

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

var t0 = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// signer signs as the SSM document does with KMS (ECDSA_SHA_256 over the RAW message).
type signer struct{ k *ecdsa.PrivateKey }

func newSigner(t *testing.T) signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{k}
}

func (s signer) sig(t *testing.T, file string, content []byte, at time.Time) string {
	t.Helper()
	sum := sha256.Sum256(content)
	h := hex.EncodeToString(sum[:])
	signedAt := at.UTC().Format(time.RFC3339)
	digest := sha256.Sum256(SignedMessage(file, h, signedAt))
	der, err := ecdsa.SignASN1(rand.Reader, s.k, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(signatureFile{V: 1, File: file, SHA256: h, SignedAt: signedAt, Sig: base64.StdEncoding.EncodeToString(der)})
	return string(b)
}

func (s signer) opts(now time.Time) Options {
	return Options{SigningKey: &s.k.PublicKey, Now: func() time.Time { return now }}
}

func signedDirs(t *testing.T, s signer, at time.Time, handles string) (policy, runtime string) {
	t.Helper()
	policy, runtime = dirs(t)
	reg, _ := os.ReadFile(filepath.Join(policy, RegistryFile))
	write(t, policy, RegistryFile+SignatureSuffix, s.sig(t, RegistryFile, reg, at))
	write(t, runtime, HandlesFile, handles)
	write(t, runtime, HandlesFile+SignatureSuffix, s.sig(t, HandlesFile, []byte(handles), at))
	return policy, runtime
}

var ompHandles = `{"` + HashHandle("bh_omp") + `":"oh-my-pi"}`

func TestSignedMaterialLoads(t *testing.T) {
	s := newSigner(t)
	policy, runtime := signedDirs(t, s, t0, ompHandles)
	snap, err := s.opts(t0.Add(time.Hour)).Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Handles[HashHandle("bh_omp")] != "oh-my-pi" || !snap.RegistrySignedAt.Equal(t0) || !snap.HandlesSignedAt.Equal(t0) {
		t.Fatalf("snapshot = handles %v, registry signed %s, handles signed %s", snap.Handles, snap.RegistrySignedAt, snap.HandlesSignedAt)
	}
}

func TestParseSigningKey(t *testing.T) {
	s := newSigner(t)
	der, _ := x509.MarshalPKIXPublicKey(&s.k.PublicKey)
	k, err := ParseSigningKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil || !k.Equal(&s.k.PublicKey) {
		t.Fatalf("ParseSigningKey = %v, %v", k, err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ = x509.MarshalPKIXPublicKey(&p384.PublicKey)
	for name, in := range map[string][]byte{
		"not PEM": []byte("x"),
		"P-384":   pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
	} {
		if _, err := ParseSigningKey(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A signing key pinned: unsigned, forged, swapped, stale or rolled-back material is
// refused, the registry at start (the broker does not start) and the handles always
// (every handle refused), as P0 does for a handles.json that does not load.
func TestSignedMaterialRefusals(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	regSig := func(t *testing.T, policy string) []byte {
		b, _ := os.ReadFile(filepath.Join(policy, RegistryFile+SignatureSuffix))
		return b
	}
	cases := map[string]func(t *testing.T, policy, runtime string){
		"registry unsigned": func(t *testing.T, policy, _ string) {
			os.Remove(filepath.Join(policy, RegistryFile+SignatureSuffix))
		},
		"registry signed by another key": func(t *testing.T, policy, _ string) {
			reg, _ := os.ReadFile(filepath.Join(policy, RegistryFile))
			write(t, policy, RegistryFile+SignatureSuffix, other.sig(t, RegistryFile, reg, t0))
		},
		"registry edited after signing": func(t *testing.T, policy, _ string) {
			reg, _ := os.ReadFile(filepath.Join(policy, RegistryFile))
			write(t, policy, RegistryFile, string(reg)+"\n# edited\n")
		},
		"registry carries the handles' signature": func(t *testing.T, policy, runtime string) {
			reg, _ := os.ReadFile(filepath.Join(policy, RegistryFile))
			write(t, policy, RegistryFile+SignatureSuffix, s.sig(t, HandlesFile, reg, t0))
		},
		"registry signature too old": func(t *testing.T, policy, _ string) {
			reg, _ := os.ReadFile(filepath.Join(policy, RegistryFile))
			write(t, policy, RegistryFile+SignatureSuffix, s.sig(t, RegistryFile, reg, t0.Add(-9*24*time.Hour)))
		},
		"registry signed in the future": func(t *testing.T, policy, _ string) {
			reg, _ := os.ReadFile(filepath.Join(policy, RegistryFile))
			write(t, policy, RegistryFile+SignatureSuffix, s.sig(t, RegistryFile, reg, t0.Add(2*time.Hour)))
		},
		"registry signature tampered": func(t *testing.T, policy, _ string) {
			write(t, policy, RegistryFile+SignatureSuffix, strings.Replace(string(regSig(t, policy)), `"v":1`, `"v":2`, 1))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			policy, runtime := signedDirs(t, s, t0, ompHandles)
			mutate(t, policy, runtime)
			if snap, err := s.opts(t0.Add(time.Hour)).Load(policy, runtime); err == nil || snap != nil {
				t.Fatalf("Load = %v, %v: want no snapshot", snap, err)
			}
		})
	}
	handleCases := map[string]func(t *testing.T, runtime string){
		"handles unsigned": func(t *testing.T, runtime string) { os.Remove(filepath.Join(runtime, HandlesFile+SignatureSuffix)) },
		"handles signed by another key": func(t *testing.T, runtime string) {
			write(t, runtime, HandlesFile+SignatureSuffix, other.sig(t, HandlesFile, []byte(ompHandles), t0))
		},
		"handles edited after signing": func(t *testing.T, runtime string) {
			write(t, runtime, HandlesFile, `{"`+HashHandle("bh_other")+`":"oh-my-pi"}`)
		},
		"handles carry the registry's signature": func(t *testing.T, runtime string) {
			write(t, runtime, HandlesFile+SignatureSuffix, s.sig(t, RegistryFile, []byte(ompHandles), t0))
		},
	}
	for name, mutate := range handleCases {
		t.Run(name, func(t *testing.T) {
			policy, runtime := signedDirs(t, s, t0, ompHandles)
			mutate(t, runtime)
			snap, err := s.opts(t0.Add(time.Hour)).Reload(nil, policy, runtime)
			if err == nil || snap == nil || len(snap.Handles) != 0 {
				t.Fatalf("Load = %v, %v: want a snapshot with no handle and the error", snap, err)
			}
		})
	}
}

// A revoked handle must not come back by replaying an older, validly signed handles.json.
func TestSignedHandlesRollbackRefused(t *testing.T) {
	s := newSigner(t)
	policy, runtime := signedDirs(t, s, t0, ompHandles)
	o := s.opts(t0.Add(time.Hour))
	first, err := o.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	oldSig, _ := os.ReadFile(filepath.Join(runtime, HandlesFile+SignatureSuffix))
	// Revocation: a newer handles.json without the handle.
	write(t, runtime, HandlesFile, `{}`)
	write(t, runtime, HandlesFile+SignatureSuffix, s.sig(t, HandlesFile, []byte(`{}`), t0.Add(30*time.Minute)))
	revoked, err := o.Reload(first, policy, runtime)
	if err != nil || len(revoked.Handles) != 0 {
		t.Fatalf("revocation: %v, %v", revoked.Handles, err)
	}
	// Replay of the older signed file.
	write(t, runtime, HandlesFile, ompHandles)
	write(t, runtime, HandlesFile+SignatureSuffix, string(oldSig))
	replayed, err := o.Reload(revoked, policy, runtime)
	if err == nil || len(replayed.Handles) != 0 || !replayed.HandlesSignedAt.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("replay: handles %v, signed %s, err %v", replayed.Handles, replayed.HandlesSignedAt, err)
	}
	// And the refusal holds on the next reload too.
	again, err := o.Reload(replayed, policy, runtime)
	if err == nil || len(again.Handles) != 0 {
		t.Fatalf("second reload: %v, %v", again.Handles, err)
	}
}

func TestSignedRegistryRollbackKeepsCurrent(t *testing.T) {
	s := newSigner(t)
	policy, runtime := signedDirs(t, s, t0, ompHandles)
	o := s.opts(t0.Add(time.Hour))
	oldReg, _ := os.ReadFile(filepath.Join(policy, RegistryFile))
	oldSig, _ := os.ReadFile(filepath.Join(policy, RegistryFile+SignatureSuffix))
	newReg := string(oldReg) + "\n# newer\n"
	write(t, policy, RegistryFile, newReg)
	write(t, policy, RegistryFile+SignatureSuffix, s.sig(t, RegistryFile, []byte(newReg), t0.Add(10*time.Minute)))
	cur, err := o.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	write(t, policy, RegistryFile, string(oldReg))
	write(t, policy, RegistryFile+SignatureSuffix, string(oldSig))
	next, err := o.Reload(cur, policy, runtime)
	if err == nil || next.RegistrySHA256 != cur.RegistrySHA256 {
		t.Fatalf("rollback: sha %s (in service %s), err %v", next.RegistrySHA256, cur.RegistrySHA256, err)
	}
}

func TestUnsignedModeIgnoresSignatures(t *testing.T) {
	policy, runtime := dirs(t)
	write(t, runtime, HandlesFile, ompHandles)
	write(t, runtime, HandlesFile+SignatureSuffix, "garbage")
	snap, err := Options{}.Load(policy, runtime)
	if err != nil || len(snap.Handles) != 1 {
		t.Fatalf("Load = %v, %v", snap, err)
	}
}

func armoredSecretKey(t *testing.T) string {
	t.Helper()
	e, err := openpgp.NewEntity("apt", "", "apt@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w, _ := armor.Encode(&b, openpgp.PrivateKeyType, nil)
	if err := e.SerializePrivate(w, nil); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return b.String()
}

func TestAptKeysLoadForGrantedKeysOnly(t *testing.T) {
	policy, runtime := t.TempDir(), t.TempDir()
	write(t, policy, RegistryFile, `
static_secrets:
  - { name: apt-key,   kind: gpg-key, owner: o, rotate_by: 2027-06-01 }
  - { name: other-key, kind: gpg-key, owner: o, rotate_by: 2027-06-01 }
clients:
  - { name: mimic, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: apt-key, suites: [mimic] } } ] }
`)
	write(t, runtime, "static.apt-key", armoredSecretKey(t))
	write(t, runtime, "static.other-key", "not a key: no grant uses it, so it never fails a reload")
	snap, err := Options{}.Load(policy, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if snap.AptKeys["apt-key"] == nil || len(snap.AptKeys) != 1 {
		t.Fatalf("apt keys = %v", snap.AptKeys)
	}
	// A broken key keeps the one in service and reports it.
	write(t, runtime, "static.apt-key", "broken")
	next, err := Options{}.Reload(snap, policy, runtime)
	if err == nil || next.AptKeys["apt-key"] != snap.AptKeys["apt-key"] {
		t.Fatalf("broken key: %v, %v", next.AptKeys, err)
	}
}
