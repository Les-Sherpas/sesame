package workload

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/Les-Sherpas/sesame/internal/jwks"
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
	errs := make(chan string, 4)
	r := &RemoteKeys{HTTP: srv.Client(), Now: func() time.Time { return now }, OnError: func(uri string, err error) { errs <- err.Error() }}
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
	// After an hour the set is refetched in the background; a failure keeps the cached
	// set and is reported.
	srv.fail.Store(true)
	now = now.Add(time.Hour)
	if set, err := r.Keys(ctx, uri, "k1"); err != nil || set["k1"] == nil {
		t.Fatalf("stale set: %v, %v", set, err)
	}
	select {
	case <-errs:
	case <-time.After(5 * time.Second):
		t.Fatal("the failed refetch was not reported")
	}
	if srv.hits.Load() != 4 || len(errs) != 0 {
		t.Fatalf("failed refresh: hits %d, more errors %d", srv.hits.Load(), len(errs))
	}
	if set, err := r.Keys(ctx, uri, "k1"); err != nil || set["k1"] == nil {
		t.Fatalf("after a failed refetch: %v, %v", set, err)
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

// Over the global limit, a set that cannot serve the token is not fetched: the refusal
// costs no outbound call.
func TestRemoteKeysLimitRefusesWithoutFetching(t *testing.T) {
	srv := newJWKSServer(t, nil)
	r := &RemoteKeys{HTTP: srv.Client(), Now: time.Now, Limit: rate.NewLimiter(0, 0)}
	_, err := r.Keys(context.Background(), srv.URL, "k1")
	if err == nil || !strings.Contains(err.Error(), "rate limited") || srv.hits.Load() != 0 {
		t.Fatalf("err %v, hits %d", err, srv.hits.Load())
	}
}

// While a fetch is in flight, a token whose kid the cached set holds is served at once,
// and tokens naming the new kid wait for that one fetch instead of starting their own.
func TestRemoteKeysOneFetchAtATime(t *testing.T) {
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	var hits atomic.Int32
	var doc atomic.Value
	doc.Store(jwkstest.JSON(map[string]crypto.PublicKey{"k1": &k1.PublicKey}))
	started, release := make(chan struct{}, 8), make(chan struct{})
	var gate atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if gate.Load() {
			started <- struct{}{}
			<-release
		}
		_, _ = w.Write([]byte(doc.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	open := sync.OnceFunc(func() { close(release) })
	t.Cleanup(open) // runs before srv.Close, which waits for the handler
	var mu sync.Mutex
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	r := &RemoteKeys{HTTP: srv.Client(), Now: clock}
	ctx := context.Background()
	if _, err := r.Keys(ctx, srv.URL, "k1"); err != nil {
		t.Fatal(err)
	}
	doc.Store(jwkstest.JSON(map[string]crypto.PublicKey{"k1": &k1.PublicKey, "k2": &k2.PublicKey}))
	gate.Store(true)
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()

	const n = 8
	results := make(chan jwks.Set, n)
	go func() { set, _ := r.Keys(ctx, srv.URL, "k2"); results <- set }()
	<-started
	for range n - 1 {
		go func() { set, _ := r.Keys(ctx, srv.URL, "k2"); results <- set }()
	}
	known := make(chan jwks.Set, 1)
	go func() { set, _ := r.Keys(ctx, srv.URL, "k1"); known <- set }()
	select {
	case set := <-known:
		if set["k1"] == nil {
			t.Fatalf("a known kid during the fetch: %v", set)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a known kid waited for the fetch in flight")
	}
	time.Sleep(50 * time.Millisecond) // let the others reach the wait
	open()
	for range n {
		if set := <-results; set["k2"] == nil {
			t.Fatalf("a caller missed the new key: %v", set)
		}
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("hits %d, want 2: one first fetch, one refetch for all", got)
	}
}

// A set past its hour that holds the caller's kid is served at once: the refetch it
// triggers runs in the background, so a slow issuer stalls nobody holding a known key.
func TestRemoteKeysStaleSetServesKnownKidAtOnce(t *testing.T) {
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	var hits atomic.Int32
	var gate atomic.Bool
	started, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if gate.Load() {
			started <- struct{}{}
			<-release
		}
		_, _ = w.Write([]byte(jwkstest.JSON(map[string]crypto.PublicKey{"k1": &k1.PublicKey})))
	}))
	t.Cleanup(srv.Close)
	open := sync.OnceFunc(func() { close(release) })
	t.Cleanup(open)
	var mu sync.Mutex
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	r := &RemoteKeys{HTTP: srv.Client(), Now: clock}
	ctx := context.Background()
	if _, err := r.Keys(ctx, srv.URL, "k1"); err != nil {
		t.Fatal(err)
	}
	gate.Store(true)
	mu.Lock()
	now = now.Add(2 * time.Hour)
	mu.Unlock()
	done := make(chan jwks.Set, 1)
	go func() { set, _ := r.Keys(ctx, srv.URL, "k1"); done <- set }()
	select {
	case set := <-done:
		if set["k1"] == nil {
			t.Fatalf("stale set: %v", set)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a known kid waited for the refetch of a stale set")
	}
	<-started // the refetch did start, in the background
	open()
}
