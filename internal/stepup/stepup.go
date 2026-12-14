// Package stepup is the break-glass step-up: an operator's request for its break_glass
// grants carries a signature, over the request and a fresh nonce, by a hardware-held key
// its registry entry pins. The key is a Secure Enclave P-256 key behind Touch ID, which
// an ssh-agent (Secretive, or macOS's own for a FIDO key) holds; the CLI reaches it
// through the agent protocol, so it needs no cgo.
//
// The broker checks the signature, the time and the nonce. For an sk-ecdsa (FIDO) key,
// x/crypto's Verify also refuses a signature whose authenticator flags lack user
// presence (no step-up key may carry the no-touch-required option). For an ecdsa-sha2-nistp256
// Secure Enclave key, Touch ID is the key's own access control: the broker cannot see it,
// and the registry should pin such a key only when it was created to require it.
package stepup

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	HeaderTime      = "Sesame-Step-Up-Time"
	HeaderNonce     = "Sesame-Step-Up-Nonce"
	HeaderSignature = "Sesame-Step-Up-Signature"
	// Window bounds the skew between the signing laptop's clock and the broker's.
	Window = time.Minute
)

// KeyTypes are the key types a step-up key may have: P-256, the one curve the Secure
// Enclave holds, and its FIDO variant.
var KeyTypes = []string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256}

var nonceFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// ParseKey reads one authorized_keys line without options, of a type in KeyTypes.
func ParseKey(line string) (ssh.PublicKey, error) {
	k, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("step-up key %q: %w", line, err)
	}
	if len(options) != 0 || len(rest) != 0 {
		return nil, fmt.Errorf("step-up key %q: one key per line, without options", line)
	}
	if !slices.Contains(KeyTypes, k.Type()) {
		return nil, fmt.Errorf("step-up key %q: type %s is not one of %v", line, k.Type(), KeyTypes)
	}
	return k, nil
}

// Message is what a step-up signs: the request's method, escaped path and body, the
// Unix time and the nonce, after a prefix no SSH authentication payload starts with.
func Message(method, path string, body []byte, unix int64, nonce string) []byte {
	sum := sha256.Sum256(body)
	return fmt.Appendf(nil, "sesame-step-up-v1\n%s\n%s\n%x\n%d\n%s\n", method, path, sum, unix, nonce)
}

// Present says whether a request asks for a step-up.
func Present(h http.Header) bool {
	return h.Get(HeaderTime) != "" || h.Get(HeaderNonce) != "" || h.Get(HeaderSignature) != ""
}

// Signer signs a step-up message with a hardware-held key.
type Signer interface {
	Sign(msg []byte) (*ssh.Signature, error)
}

// Sign sets the step-up headers on req, whose body is body.
func Sign(req *http.Request, body []byte, s Signer, now time.Time) error {
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		return err
	}
	nonce := base64.RawURLEncoding.EncodeToString(n[:])
	unix := now.Unix()
	sig, err := s.Sign(Message(req.Method, req.URL.EscapedPath(), body, unix, nonce))
	if err != nil {
		return fmt.Errorf("step-up signature: %w", err)
	}
	req.Header.Set(HeaderTime, strconv.FormatInt(unix, 10))
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(ssh.Marshal(sig)))
	return nil
}

// Verifier checks step-ups and remembers the nonces it accepted within the window, so
// a captured request cannot be replayed.
type Verifier struct {
	Now  func() time.Time
	mu   sync.Mutex
	seen map[string]time.Time
}

// Verify checks the step-up of r, whose body is body, against keys (the client's
// break_glass.step_up_keys) and returns the SHA-256 fingerprint of the key that signed.
func (v *Verifier) Verify(r *http.Request, body []byte, keys []string) (string, error) {
	now := v.Now()
	unix, err := strconv.ParseInt(r.Header.Get(HeaderTime), 10, 64)
	if err != nil {
		return "", errors.New("step-up time is not a Unix time")
	}
	if d := now.Sub(time.Unix(unix, 0)); d > Window || d < -Window {
		return "", fmt.Errorf("step-up time is %s away from the broker's clock (at most %s)", d.Round(time.Second), Window)
	}
	nonce := r.Header.Get(HeaderNonce)
	if !nonceFormat.MatchString(nonce) {
		return "", errors.New("step-up nonce is not 16 random bytes in base64url")
	}
	raw, err := base64.StdEncoding.DecodeString(r.Header.Get(HeaderSignature))
	if err != nil {
		return "", errors.New("step-up signature is not base64")
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(raw, sig); err != nil {
		return "", errors.New("step-up signature is not an SSH signature")
	}
	msg := Message(r.Method, r.URL.EscapedPath(), body, unix, nonce)
	signer := ""
	for _, line := range keys {
		k, err := ParseKey(line)
		if err != nil || sig.Format != k.Type() {
			continue
		}
		if k.Verify(msg, sig) == nil {
			signer = ssh.FingerprintSHA256(k)
			break
		}
	}
	if signer == "" {
		return "", errors.New("step-up signature does not verify against any step_up_keys of this operator")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for n, t := range v.seen {
		if now.Sub(t) > 2*Window {
			delete(v.seen, n)
		}
	}
	if _, dup := v.seen[nonce]; dup {
		return "", errors.New("step-up nonce already used")
	}
	if v.seen == nil {
		v.seen = map[string]time.Time{}
	}
	v.seen[nonce] = now
	return signer, nil
}

// AgentSigner signs through the ssh-agent listening on socket with its one key of a
// type in KeyTypes, or, when fingerprint is set (SHA256:…), with that key.
type AgentSigner struct {
	Socket      string
	Fingerprint string
}

func (a AgentSigner) Sign(msg []byte) (*ssh.Signature, error) {
	if a.Socket == "" {
		return nil, errors.New("no ssh-agent: set SESAME_STEP_UP_AGENT or SSH_AUTH_SOCK to the agent holding the step-up key")
	}
	conn, err := net.Dial("unix", a.Socket)
	if err != nil {
		return nil, fmt.Errorf("ssh-agent %s: %w", a.Socket, err)
	}
	defer conn.Close()
	ag := agent.NewClient(conn)
	keys, err := ag.List()
	if err != nil {
		return nil, fmt.Errorf("ssh-agent %s: %w", a.Socket, err)
	}
	var match []*agent.Key
	for _, k := range keys {
		if !slices.Contains(KeyTypes, k.Type()) {
			continue
		}
		if a.Fingerprint == "" || ssh.FingerprintSHA256(k) == a.Fingerprint {
			match = append(match, k)
		}
	}
	switch {
	case len(match) == 0:
		return nil, fmt.Errorf("ssh-agent %s holds no %v key%s", a.Socket, KeyTypes, a.fingerprintNote())
	case len(match) > 1:
		return nil, fmt.Errorf("ssh-agent %s holds %d %v keys: set SESAME_STEP_UP_KEY to the fingerprint (SHA256:…) of the one to use", a.Socket, len(match), KeyTypes)
	}
	return ag.Sign(match[0], msg)
}

func (a AgentSigner) fingerprintNote() string {
	if a.Fingerprint == "" {
		return ""
	}
	return " with fingerprint " + a.Fingerprint
}
