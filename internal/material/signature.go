package material

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// SignatureSuffix names the file that carries a material file's signature, in the same
// volume, so that kubelet's atomic ..data swap keeps the two paired.
const SignatureSuffix = ".sig"

// Signed files: the registry ConfigMap and the handles of the runtime Secret. The SSM
// document of environments/aws/k3s/sesame.tf signs each with the KMS key
// alias/sesame-material-signing (ECDSA P-256, SHA-256), which only that document may use.
const HandlesFile = "handles.json"

// Options tells Reload how to trust the mounted files.
type Options struct {
	// SigningKey is the pinned public key of the material signing key. Nil keeps the
	// unsigned behaviour; set, an unsigned or invalid registry or handles.json is refused.
	SigningKey *ecdsa.PublicKey
	// MaxAge bounds how old a signature may be (replay of an old, still validly signed
	// file). Zero means DefaultMaxAge.
	MaxAge time.Duration
	Now    func() time.Time
	// EnforceTagOnlyWrites refuses a registry that registry.TagOnlyWrites faults, as
	// `sesame registry check` does. Off, the broker serves it and logs the faults
	// (Snapshot.RegistryWarnings) until the live registry has moved its write statics to
	// tag-only clients.
	EnforceTagOnlyWrites bool
}

// DefaultMaxAge: the SSM association re-signs at least daily; eight days leave a week
// to fix a failing association before every handle is refused.
const DefaultMaxAge = 8 * 24 * time.Hour

// maxSkew is how far in the future a signed_at may be (the node's clock against the pod's).
const maxSkew = 5 * time.Minute

// ParseSigningKey reads the PEM SubjectPublicKeyInfo of a P-256 key.
func ParseSigningKey(b []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("not a SubjectPublicKeyInfo: %w", err)
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 public key")
	}
	return ek, nil
}

type signatureFile struct {
	V        int    `json:"v"`
	File     string `json:"file"`
	SHA256   string `json:"sha256"`
	SignedAt string `json:"signed_at"`
	Sig      string `json:"sig"`
}

// SignedMessage is the message KMS signs (MessageType RAW, ECDSA_SHA_256) for file.
func SignedMessage(file, sha256Hex, signedAt string) []byte {
	return fmt.Appendf(nil, "sesame-material-v1\n%s\n%s\n%s\n", file, sha256Hex, signedAt)
}

// verify checks that sig signs data as name, no earlier than notBefore (the signature
// already in service: an older one is a rollback) and no older than the maximum age.
// It returns the signing time.
func (o Options) verify(name string, data, sig []byte, notBefore time.Time) (time.Time, error) {
	if sig == nil {
		return time.Time{}, fmt.Errorf("%s is not signed (no %s%s)", name, name, SignatureSuffix)
	}
	var s signatureFile
	if err := json.Unmarshal(sig, &s); err != nil {
		return time.Time{}, fmt.Errorf("%s%s is not JSON", name, SignatureSuffix)
	}
	if s.V != 1 {
		return time.Time{}, fmt.Errorf("%s%s: version %d is not 1", name, SignatureSuffix, s.V)
	}
	if s.File != name {
		return time.Time{}, fmt.Errorf("%s%s signs %q, not %s", name, SignatureSuffix, s.File, name)
	}
	sum := sha256.Sum256(data)
	if s.SHA256 != hex.EncodeToString(sum[:]) {
		return time.Time{}, fmt.Errorf("%s%s is for other content than %s", name, SignatureSuffix, name)
	}
	at, err := time.Parse(time.RFC3339, s.SignedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s%s: signed_at %q is not RFC 3339", name, SignatureSuffix, s.SignedAt)
	}
	der, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s%s: sig is not base64", name, SignatureSuffix)
	}
	digest := sha256.Sum256(SignedMessage(s.File, s.SHA256, s.SignedAt))
	if !ecdsa.VerifyASN1(o.SigningKey, digest[:], der) {
		return time.Time{}, fmt.Errorf("%s%s does not verify against the pinned material signing key", name, SignatureSuffix)
	}
	now := o.Now()
	maxAge := o.MaxAge
	if maxAge == 0 {
		maxAge = DefaultMaxAge
	}
	switch {
	case at.After(now.Add(maxSkew)):
		return time.Time{}, fmt.Errorf("%s was signed in the future (%s)", name, s.SignedAt)
	case now.Sub(at) > maxAge:
		return time.Time{}, fmt.Errorf("%s was signed at %s, more than %s ago", name, s.SignedAt, maxAge)
	case at.Before(notBefore):
		return time.Time{}, fmt.Errorf("%s was signed at %s, before the one in service (%s): a rollback", name, s.SignedAt, notBefore.Format(time.RFC3339))
	}
	return at, nil
}
