package stepup

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// skSigner plays a FIDO authenticator holding an sk-ecdsa key: it signs the digest of
// the application, its flags, a counter and the message's digest (PROTOCOL.u2f).
type skSigner struct {
	key   *ecdsa.PrivateKey
	app   string
	flags byte
}

func (s skSigner) publicKey(t *testing.T) string {
	t.Helper()
	blob := ssh.Marshal(struct {
		Name, Curve string
		KeyBytes    []byte
		Application string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", elliptic.Marshal(elliptic.P256(), s.key.X, s.key.Y), s.app})
	k, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func (s skSigner) Sign(msg []byte) (*ssh.Signature, error) {
	app, data := sha256.Sum256([]byte(s.app)), sha256.Sum256(msg)
	signed := ssh.Marshal(struct {
		App     []byte `ssh:"rest"`
		Flags   byte
		Counter uint32
		Data    []byte `ssh:"rest"`
	}{app[:], s.flags, 1, data[:]})
	digest := sha256.Sum256(signed)
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{
		Format: ssh.KeyAlgoSKECDSA256,
		Blob:   ssh.Marshal(struct{ R, S *big.Int }{r, sv}),
		Rest:   ssh.Marshal(struct {
			Flags   byte
			Counter uint32
		}{s.flags, 1}),
	}, nil
}

// A FIDO step-up key counts only with the authenticator's user-presence flag: a signature
// made without a touch does not unlock break_glass.
func TestFIDOKeyNeedsUserPresence(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		flags byte
		ok    bool
	}{{0x01, true}, {0x00, false}, {0x04, false}} {
		s := skSigner{key: key, app: "ssh:", flags: c.flags}
		req, _ := http.NewRequest(http.MethodGet, "http://sesame/v1/secret/x", nil)
		if err := Sign(req, nil, s, now); err != nil {
			t.Fatal(err)
		}
		v := &Verifier{Now: func() time.Time { return now }}
		_, err := v.Verify(req, nil, []string{s.publicKey(t)})
		if (err == nil) != c.ok {
			t.Errorf("flags %#x: err %v, want ok %v", c.flags, err, c.ok)
		}
	}
}
