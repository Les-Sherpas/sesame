package workload

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
)

type jwksServer struct {
	*httptest.Server
	hits atomic.Int32
	fail atomic.Bool
	doc  atomic.Value // string
}

func newJWKSServer(t *testing.T, keys map[string]crypto.PublicKey) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.doc.Store(jwkstest.JSON(keys))
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		if s.fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(s.doc.Load().(string)))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestRemoteKeysCachesAndRefetches(t *testing.T) {
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv := newJWKSServer(t, map[string]crypto.PublicKey{"k1": &k1.PublicKey})
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	var errs []string
	r := &RemoteKeys{HTTP: srv.Client(), Now: func() time.Time { return now }, OnError: func(uri string, err error) { errs = append(errs, err.Error()) }}
	uri := srv.URL + "/jwks"
	ctx := context.Background()

	if set, err := r.Keys(ctx, uri, "k1"); err != nil || set["k1"] == nil || srv.hits.Load() != 1 {
		t.Fatalf("first: %v, %v, hits %d", set, err, srv.hits.Load())
	}
	if _, err := r.Keys(ctx, uri, "k1"); err != nil || srv.hits.Load() != 1 {
		t.Fatalf("cached: %v, hits %d", err, srv.hits.Load())
	}
	// The issuer rotated: an unknown kid refetches, at most once a minute.
	srv.doc.Store(jwkstest.JSON(map[string]crypto.PublicKey{"k1": &k1.PublicKey, "k2": &k2.PublicKey}))
	now = now.Add(2 * time.Minute)
	if set, _ := r.Keys(ctx, uri, "k2"); set["k2"] == nil || srv.hits.Load() != 2 {
		t.Fatalf("rotation: %v, hits %d", set, srv.hits.Load())
	}
	now = now.Add(2 * time.Minute)
	if _, _ = r.Keys(ctx, uri, "k9"); srv.hits.Load() != 3 {
		t.Fatalf("unknown kid: hits %d, want 3", srv.hits.Load())
	}
	if _, _ = r.Keys(ctx, uri, "k9"); srv.hits.Load() != 3 {
		t.Fatalf("unknown kid within a minute: hits %d, want 3", srv.hits.Load())
	}
	// After an hour the set is refetched; a failure keeps the cached set and is reported.
	srv.fail.Store(true)
	now = now.Add(time.Hour)
	if set, err := r.Keys(ctx, uri, "k1"); err != nil || set["k1"] == nil || srv.hits.Load() != 4 || len(errs) != 1 {
		t.Fatalf("failed refresh: %v, %v, hits %d, errs %v", set, err, srv.hits.Load(), errs)
	}
}

func TestRemoteKeysWithoutASet(t *testing.T) {
	srv := newJWKSServer(t, nil)
	srv.fail.Store(true)
	r := &RemoteKeys{HTTP: srv.Client(), Now: time.Now}
	if _, err := r.Keys(context.Background(), srv.URL, "k1"); err == nil {
		t.Fatal("no set and a failing fetch must be an error")
	}
}
