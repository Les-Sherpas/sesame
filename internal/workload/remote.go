package workload

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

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

	mu   sync.Mutex
	sets map[string]*remoteSet
}

type remoteSet struct {
	mu      sync.Mutex
	keys    jwks.Set
	fetched time.Time
	tried   time.Time
}

// Keys returns the set at uri. The cached set serves while under an hour old and while
// it holds kid (any key when kid is empty); otherwise the set is refetched, at most once
// a minute per uri. A failed fetch keeps the cached set and is reported to OnError.
func (r *RemoteKeys) Keys(ctx context.Context, uri, kid string) (jwks.Set, error) {
	s := r.set(uri)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := r.Now()
	known := s.keys != nil
	if kid != "" {
		_, known = s.keys[kid]
	}
	if (!known || now.Sub(s.fetched) >= remoteTTL) && now.Sub(s.tried) >= refetchEvery {
		s.tried = now
		keys, err := r.fetch(context.WithoutCancel(ctx), uri)
		if err != nil {
			if r.OnError != nil {
				r.OnError(uri, err)
			}
		} else {
			s.keys, s.fetched = keys, now
		}
	}
	if s.keys == nil {
		return nil, fmt.Errorf("no key set from %s yet", uri)
	}
	return s.keys, nil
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
