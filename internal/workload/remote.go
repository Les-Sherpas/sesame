package workload

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/Les-Sherpas/sesame/internal/jwks"
)

const (
	remoteTTL    = time.Hour
	refetchEvery = time.Minute
	maxJWKSBytes = 1 << 20
)

// RemoteKeys fetches and caches the key sets of issuers declared with jwks_uri. HTTP
// should refuse redirects: a redirect could lead the fetch to a server the registry
// does not name.
type RemoteKeys struct {
	HTTP    *http.Client
	Now     func() time.Time
	OnError func(uri string, err error)
	// Limit, when set, bounds the fetches of all uris together: a fetch is an outbound
	// call an unauthenticated caller triggers with a token naming an unknown kid.
	Limit *rate.Limiter

	mu   sync.Mutex
	sets map[string]*remoteSet
}

// DefaultJWKSLimit lets 5 fetches through at once, then one every 10 seconds.
func DefaultJWKSLimit() *rate.Limiter { return rate.NewLimiter(rate.Every(10*time.Second), 5) }

type remoteSet struct {
	mu      sync.Mutex
	keys    jwks.Set
	fetched time.Time
	tried   time.Time
	// done is closed when the fetch in flight ends; nil when none is.
	done chan struct{}
}

// holds reports whether the cached set has kid (any key when kid is empty).
func (s *remoteSet) holds(kid string) bool {
	if s.keys == nil {
		return false
	}
	if kid == "" {
		return true
	}
	_, ok := s.keys[kid]
	return ok
}

// Keys returns the set at uri. The cached set serves while under an hour old and while
// it holds kid (any key when kid is empty); otherwise the set is refetched, at most once
// a minute per uri and within Limit. A failed fetch keeps the cached set and is reported
// to OnError.
//
// One fetch per uri runs at a time, without the lock. A caller whose kid the cached set
// holds is always served at once: a refetch it starts because the set is stale runs in
// the background. Any other caller waits for the fetch in flight, which may bring its key.
func (r *RemoteKeys) Keys(ctx context.Context, uri, kid string) (jwks.Set, error) {
	s := r.set(uri)
	s.mu.Lock()
	now := r.Now()
	if s.done == nil && (!s.holds(kid) || now.Sub(s.fetched) >= remoteTTL) && now.Sub(s.tried) >= refetchEvery {
		if r.Limit == nil || r.Limit.Allow() {
			s.tried, s.done = now, make(chan struct{})
			if s.holds(kid) {
				go r.refresh(context.WithoutCancel(ctx), uri, s, now)
			} else {
				s.mu.Unlock()
				r.refresh(ctx, uri, s, now)
				s.mu.Lock()
			}
		} else if !s.holds(kid) {
			s.mu.Unlock()
			return nil, fmt.Errorf("rate limited: key set fetches over the global limit, %s not fetched", uri)
		}
	}
	for s.done != nil && !s.holds(kid) {
		done := s.done
		s.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		s.mu.Lock()
	}
	keys := s.keys
	s.mu.Unlock()
	if keys == nil {
		return nil, fmt.Errorf("no key set from %s yet", uri)
	}
	return keys, nil
}

// refresh runs the fetch s.done announces, without s.mu, then stores its result and
// closes s.done. The caller set s.tried and s.done under s.mu.
func (r *RemoteKeys) refresh(ctx context.Context, uri string, s *remoteSet, now time.Time) {
	keys, err := r.fetch(context.WithoutCancel(ctx), uri)
	if err != nil && r.OnError != nil {
		r.OnError(uri, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.keys, s.fetched = keys, now
	}
	close(s.done)
	s.done = nil
}

func (r *RemoteKeys) set(uri string) *remoteSet {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sets == nil {
		r.sets = map[string]*remoteSet{}
	}
	s, ok := r.sets[uri]
	if !ok {
		s = &remoteSet{}
		r.sets[uri] = s
	}
	return s
}

func (r *RemoteKeys) fetch(ctx context.Context, uri string) (jwks.Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", uri, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, err
	}
	return jwks.Parse(b)
}
