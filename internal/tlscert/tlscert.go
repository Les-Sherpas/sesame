// Package tlscert serves the broker's TLS certificate from the files cert-manager writes:
// the Secret sesame-tls projected into a directory as tls.crt and tls.key. Kubelet
// replaces them on renewal by an atomic swap of the directory's ..data symlink, so the
// broker polls their content and serves the new pair without a restart.
package tlscert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// Cert holds the pair in service. GetCertificate is safe for concurrent handshakes;
// Reload and Watch run from one goroutine.
type Cert struct {
	dir string
	cur atomic.Pointer[tls.Certificate]
	sum [sha256.Size]byte // of the files behind cur
}

// Load reads dir/tls.crt and dir/tls.key and fails unless they form a valid pair.
func Load(dir string) (*Cert, error) {
	c := &Cert{dir: dir}
	if _, err := c.Reload(); err != nil {
		return nil, err
	}
	return c, nil
}

// GetCertificate is a tls.Config.GetCertificate serving the pair in service.
func (c *Cert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.cur.Load(), nil
}

// Leaf is the certificate in service.
func (c *Cert) Leaf() *x509.Certificate { return c.cur.Load().Leaf }

// Reload reads the files again and puts them in service if they changed and form a
// valid pair; otherwise the last good pair stays in service and Reload returns why.
func (c *Cert) Reload() (changed bool, err error) {
	crt, key, sum, err := c.read()
	if err == nil && sum == c.sum {
		return false, nil
	}
	var pair tls.Certificate
	if err == nil {
		if pair, err = tls.X509KeyPair(crt, key); err != nil {
			// A swap of ..data between the two reads pairs one renewal's certificate with
			// the other's key; a second read sees the settled pair.
			if crt2, key2, sum2, err2 := c.read(); err2 == nil && sum2 != sum {
				sum = sum2
				pair, err = tls.X509KeyPair(crt2, key2)
			}
		}
	}
	if err != nil {
		return false, fmt.Errorf("tls %s: %w", c.dir, err)
	}
	c.sum = sum
	c.cur.Store(&pair)
	return true, nil
}

func (c *Cert) read() (crt, key []byte, sum [sha256.Size]byte, err error) {
	if crt, err = os.ReadFile(filepath.Join(c.dir, "tls.crt")); err != nil {
		return nil, nil, sum, err
	}
	if key, err = os.ReadFile(filepath.Join(c.dir, "tls.key")); err != nil {
		return nil, nil, sum, err
	}
	h := sha256.New()
	h.Write(crt)
	h.Write([]byte{0})
	h.Write(key)
	h.Sum(sum[:0])
	return crt, key, sum, nil
}

// Watch calls Reload every interval until ctx ends. It reports each new pair put in
// service with a nil error, and each failure once until a reload succeeds again, with
// the certificate still in service.
func (c *Cert) Watch(ctx context.Context, every time.Duration, report func(*x509.Certificate, error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	var failed string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed, err := c.Reload()
		switch {
		case err != nil:
			if err.Error() != failed {
				failed = err.Error()
				report(c.Leaf(), err)
			}
		case changed:
			failed = ""
			report(c.Leaf(), nil)
		default:
			failed = ""
		}
	}
}
