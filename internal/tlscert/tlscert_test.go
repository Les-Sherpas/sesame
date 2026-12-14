package tlscert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// pair returns a self-signed tls.crt and tls.key for sesame.nodes.sherpas.com.
func pair(t *testing.T, serial int64) (crt, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "sesame.nodes.sherpas.com"},
		DNSNames:     []string{"sesame.nodes.sherpas.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// project lays out dir as kubelet projects a Secret: tls.crt and tls.key are symlinks
// through ..data into a timestamped directory, and an update swaps ..data atomically.
func project(t *testing.T, dir, version string, crt, key []byte) {
	t.Helper()
	ts := filepath.Join(dir, "..ts_"+version)
	if err := os.Mkdir(ts, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"tls.crt": crt, "tls.key": key} {
		if err := os.WriteFile(filepath.Join(ts, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); os.IsNotExist(err) {
			if err := os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(filepath.Base(ts), tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
}

func serial(t *testing.T, c *Cert) int64 {
	t.Helper()
	got, err := c.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || got == nil || got.Leaf == nil {
		t.Fatalf("GetCertificate = %v, %v", got, err)
	}
	return got.Leaf.SerialNumber.Int64()
}

func TestLoadRefusesAMissingOrInvalidPair(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err == nil {
		t.Fatal("loaded an empty directory")
	}
	crt, _ := pair(t, 1)
	_, otherKey := pair(t, 2)
	project(t, dir, "1", crt, otherKey)
	if _, err := Load(dir); err == nil {
		t.Fatal("loaded a certificate with another certificate's key")
	}
}

func TestReloadServesARenewalAndKeepsTheLastGoodPair(t *testing.T) {
	dir := t.TempDir()
	crt1, key1 := pair(t, 1)
	project(t, dir, "1", crt1, key1)
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if serial(t, c) != 1 {
		t.Fatal("initial pair not in service")
	}
	if changed, err := c.Reload(); changed || err != nil {
		t.Fatalf("unchanged files: changed=%v err=%v", changed, err)
	}

	crt2, key2 := pair(t, 2)
	project(t, dir, "2", crt2, key2)
	if changed, err := c.Reload(); !changed || err != nil {
		t.Fatalf("renewal: changed=%v err=%v", changed, err)
	}
	if serial(t, c) != 2 {
		t.Fatal("renewed pair not in service")
	}

	_, key3 := pair(t, 3)
	project(t, dir, "3", crt2, key3) // a key that does not match
	if changed, err := c.Reload(); changed || err == nil {
		t.Fatalf("mismatched pair: changed=%v err=%v", changed, err)
	}
	if serial(t, c) != 2 {
		t.Fatal("a failed reload replaced the pair in service")
	}
}

func TestWatchReportsARenewalAndAFailureOnce(t *testing.T) {
	dir := t.TempDir()
	crt1, key1 := pair(t, 1)
	project(t, dir, "1", crt1, key1)
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	type report struct {
		serial int64
		err    error
	}
	var mu sync.Mutex
	var got []report
	reported := make(chan struct{}, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Watch(ctx, 5*time.Millisecond, func(leaf *x509.Certificate, err error) {
		mu.Lock()
		got = append(got, report{leaf.SerialNumber.Int64(), err})
		mu.Unlock()
		reported <- struct{}{}
	})
	wait := func() {
		t.Helper()
		select {
		case <-reported:
		case <-time.After(5 * time.Second):
			t.Fatal("no report")
		}
	}

	crt2, key2 := pair(t, 2)
	project(t, dir, "2", crt2, key2)
	wait()
	_, key3 := pair(t, 3)
	project(t, dir, "3", crt2, key3)
	wait()
	time.Sleep(50 * time.Millisecond) // ten more polls of the same bad pair
	cancel()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0].serial != 2 || got[0].err != nil || got[1].serial != 2 || got[1].err == nil {
		t.Fatalf("reports = %+v, want the renewal then one failure still serving it", got)
	}
}
