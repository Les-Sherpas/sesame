package aptsign

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const release = `Origin: apt.sherpas.com
Label: mimic
Suite: mimic
Codename: mimic
Date: Mon, 14 Dec 2026 10:00:00 UTC
Architectures: amd64 arm64
Components: main
SHA256:
 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 main/binary-amd64/Packages
`

// TestKey is an unprotected ed25519 key generated in-process.
func testKey(t *testing.T) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("apt test", "", "apt@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w, _ := armor.Encode(&b, openpgp.PrivateKeyType, nil)
	if err := e.SerializePrivate(w, nil); err != nil {
		t.Fatal(err)
	}
	w.Close()
	parsed, err := ParseKey(b.String())
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestSignVerifies(t *testing.T) {
	e := testKey(t)
	in, det, err := Sign(e, []byte(release), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := clearsign.Decode(in)
	if block == nil {
		t.Fatal("InRelease is not clearsigned")
	}
	if string(block.Plaintext) != strings.TrimSuffix(release, "\n") {
		t.Fatalf("InRelease content differs from Release:\n%s", block.Plaintext)
	}
	ring := openpgp.EntityList{e}
	if _, err := block.VerifySignature(ring, nil); err != nil {
		t.Fatalf("InRelease: %v", err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(ring, strings.NewReader(release), bytes.NewReader(det), nil); err != nil {
		t.Fatalf("Release.gpg: %v", err)
	}
	if !bytes.Contains(in, []byte("Hash: SHA512")) {
		t.Fatalf("InRelease hash header: %s", in)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(ring, strings.NewReader(release+"x"), bytes.NewReader(det), nil); err == nil {
		t.Fatal("a detached signature verified other content")
	}
}

// TestGpgvAcceptsOutput signs with a key gpg made, as the production key was, and has
// gpgv (apt's verifier) check both outputs. Skipped without gpg.
func TestGpgvAcceptsOutput(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("no gpg")
	}
	if _, err := exec.LookPath("gpgv"); err != nil {
		t.Skip("no gpgv")
	}
	dir := t.TempDir()
	// gpg-agent's socket path must stay short (104 bytes on macOS): not under t.TempDir.
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run()
		os.RemoveAll(home)
	})
	gpg := func(stdin []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command("gpg", append([]string{"--batch", "--homedir", home, "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		cmd.Stdin = bytes.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("gpg %v: %v", args, err)
		}
		return out
	}
	gpg(nil, "--quick-gen-key", "apt test <apt@example.com>", "ed25519", "sign", "never")
	secret := gpg(nil, "--armor", "--export-secret-keys")
	pub := gpg(nil, "--export")
	keyring := filepath.Join(dir, "keyring.gpg")
	os.WriteFile(keyring, pub, 0o600)

	e, err := ParseKey(string(secret))
	if err != nil {
		t.Fatal(err)
	}
	in, det, err := Sign(e, []byte(release), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rel, inRel, sig := write("Release", []byte(release)), write("InRelease", in), write("Release.gpg", det)
	for _, args := range [][]string{{inRel}, {sig, rel}} {
		out, err := exec.Command("gpgv", append([]string{"--keyring", keyring}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("gpgv %v: %v\n%s", args, err, out)
		}
		if !strings.Contains(string(out), Fingerprint(e)[24:]) && !strings.Contains(string(out), "Good signature") {
			t.Fatalf("gpgv %v: %s", args, out)
		}
	}
	plain := gpg(in, "--decrypt")
	if string(plain) != release {
		t.Fatalf("InRelease content is not the Release file:\n%q", plain)
	}
}

func TestParseKeyRefuses(t *testing.T) {
	e, _ := openpgp.NewEntity("x", "", "x@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	var pubOnly, locked bytes.Buffer
	w, _ := armor.Encode(&pubOnly, openpgp.PublicKeyType, nil)
	e.Serialize(w)
	w.Close()
	if err := e.EncryptPrivateKeys([]byte("pass"), nil); err != nil {
		t.Fatal(err)
	}
	w, _ = armor.Encode(&locked, openpgp.PrivateKeyType, nil)
	e.SerializePrivateWithoutSigning(w, nil)
	w.Close()
	for name, in := range map[string]string{"garbage": "not a key", "public only": pubOnly.String(), "passphrase": locked.String()} {
		if _, err := ParseKey(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSuites(t *testing.T) {
	ok := map[string][]string{
		"Suite: mimic\nCodename: mimic\n":              {"mimic"},
		"Codename: omp\nFoo: bar\n":                    {"omp"},
		"Suite: stable\nCodename: overlord\n":          {"stable", "overlord"},
		"Suite: mimic\n\nSuite: other\n":               {"mimic"},
		"Origin: x\nDescription: a\n more\nSuite: a\n": {"a"},
	}
	for in, want := range ok {
		got, err := Suites([]byte(in))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Suites(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	bad := []string{
		"",
		"Origin: x\n",
		"Suite: a\nSuite: b\n",
		"Suite:\n",
		"not a field\n",
		"-----BEGIN PGP SIGNED MESSAGE-----\nSuite: a\n",
		"Suite: a\x00\n",
		strings.Repeat("a", MaxRelease+1),
	}
	for _, in := range bad {
		if got, err := Suites([]byte(in)); err == nil {
			t.Errorf("Suites(%.40q) = %v, want an error", in, got)
		}
	}
}
