// Package aptsign is the broker's apt signing oracle: it signs an apt Release file
// (InRelease, clearsigned; Release.gpg, detached) with a custodied OpenPGP key that the
// caller never receives.
package aptsign

import (
	"bufio"
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// MaxRelease bounds a Release file; a real one is a few KiB per architecture.
const MaxRelease = 1 << 20

// ParseKey reads an ASCII-armored OpenPGP secret key with an unprotected signing key.
func ParseKey(armored string) (*openpgp.Entity, error) {
	keys, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil {
		return nil, errors.New("not an ASCII-armored OpenPGP key")
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("holds %d keys, want 1", len(keys))
	}
	e := keys[0]
	k, ok := e.SigningKey(time.Now())
	if !ok || k.PrivateKey == nil {
		return nil, errors.New("holds no valid signing secret key")
	}
	if k.PrivateKey.Encrypted {
		return nil, errors.New("its signing key is passphrase-protected")
	}
	return e, nil
}

// Fingerprint is the primary key's fingerprint as gpg prints it (uppercase hex).
func Fingerprint(e *openpgp.Entity) string {
	return fmt.Sprintf("%X", e.PrimaryKey.Fingerprint)
}

// Suites reads the Suite and Codename fields of a Release file's first paragraph
// (deb822) and returns the distinct values present, Suite first. It refuses a file
// that names neither.
func Suites(release []byte) ([]string, error) {
	if len(release) == 0 || len(release) > MaxRelease {
		return nil, fmt.Errorf("a Release file is 1 byte to %d bytes", MaxRelease)
	}
	if !utf8.Valid(release) || bytes.IndexByte(release, 0) >= 0 {
		return nil, errors.New("a Release file is UTF-8 text")
	}
	if bytes.HasPrefix(release, []byte("-----BEGIN PGP")) {
		return nil, errors.New("this is already signed: send the Release file itself")
	}
	fields := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(release))
	sc.Buffer(make([]byte, 0, 64<<10), MaxRelease)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break // end of the first paragraph
		}
		if line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
			continue // a continuation line or a comment
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %q is not a deb822 field", line)
		}
		name = strings.ToLower(name)
		fields[name] = append(fields[name], strings.TrimSpace(value))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var out []string
	for _, f := range []string{"suite", "codename"} {
		switch len(fields[f]) {
		case 0:
			continue
		case 1:
		default:
			return nil, fmt.Errorf("the Release file has %d %s fields", len(fields[f]), f)
		}
		v := fields[f][0]
		if v == "" {
			return nil, fmt.Errorf("the Release file's %s is empty", f)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the Release file names no Suite or Codename")
	}
	return out, nil
}

// Sign returns the armored clearsigned InRelease and the armored detached Release.gpg
// of release, both SHA-512 signatures by e's signing key made at now.
func Sign(e *openpgp.Entity, release []byte, now time.Time) (inRelease, releaseGPG []byte, err error) {
	off := false
	cfg := &packet.Config{
		DefaultHash: crypto.SHA512,
		Time:        func() time.Time { return now },
		// apt's verifiers expect a plain v4 signature: no salt notation.
		NonDeterministicSignaturesViaNotation: &off,
	}
	k, ok := e.SigningKey(now)
	if !ok || k.PrivateKey == nil {
		return nil, nil, errors.New("the key holds no valid signing secret key")
	}
	var in bytes.Buffer
	w, err := clearsign.Encode(&in, k.PrivateKey, cfg)
	if err != nil {
		return nil, nil, err
	}
	// The line break before the armor header is the clearsign framing, as gpg writes it:
	// the encoder adds its own, so the Release file's last one is left out.
	if _, err := w.Write(bytes.TrimSuffix(release, []byte("\n"))); err != nil {
		return nil, nil, err
	}
	if err := w.Close(); err != nil {
		return nil, nil, err
	}
	var det bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&det, e, bytes.NewReader(release), cfg); err != nil {
		return nil, nil, err
	}
	det.WriteByte('\n')
	return in.Bytes(), det.Bytes(), nil
}
