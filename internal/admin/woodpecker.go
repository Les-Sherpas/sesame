package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Woodpecker is the slice of the Woodpecker 3.21 API sesame admin uses, called with an
// operator's admin token. Pipelines never hold such a token.
type Woodpecker struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

type Secret struct {
	Name   string   `json:"name"`
	Value  string   `json:"value,omitempty"`
	Events []string `json:"events"`
	Images []string `json:"images"`
}

func (w *Woodpecker) RepoID(ctx context.Context, fullName string) (int64, error) {
	var repo struct {
		ID int64 `json:"id"`
	}
	status, err := w.call(ctx, http.MethodGet, "/api/repos/lookup/"+fullName, nil, &repo)
	if err != nil {
		return 0, err
	}
	if status != http.StatusOK || repo.ID == 0 {
		return 0, fmt.Errorf("woodpecker: repository %s: HTTP %d (is it activated in Woodpecker?)", fullName, status)
	}
	return repo.ID, nil
}

// UpsertSecret patches the repository secret, creating it when it does not exist.
func (w *Woodpecker) UpsertSecret(ctx context.Context, repoID int64, s Secret) error {
	base := fmt.Sprintf("/api/repos/%d/secrets", repoID)
	status, err := w.call(ctx, http.MethodPatch, base+"/"+url.PathEscape(s.Name), s, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		if status, err = w.call(ctx, http.MethodPost, base, s, nil); err != nil {
			return err
		}
	}
	if status/100 != 2 {
		return fmt.Errorf("woodpecker: secret %s on repository %d: HTTP %d", s.Name, repoID, status)
	}
	return nil
}

// DeleteSecret deletes the repository secret. found is false when Woodpecker answers
// 404, which it also answers when the token lacks push on the repository.
func (w *Woodpecker) DeleteSecret(ctx context.Context, repoID int64, name string) (found bool, err error) {
	status, err := w.call(ctx, http.MethodDelete, fmt.Sprintf("/api/repos/%d/secrets/%s", repoID, url.PathEscape(name)), nil, nil)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if status/100 != 2 {
		return false, fmt.Errorf("woodpecker: delete secret %s on repository %d: HTTP %d", name, repoID, status)
	}
	return true, nil
}

func (w *Woodpecker) call(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, w.BaseURL+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+w.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := w.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("woodpecker %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode/100 == 2 {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("woodpecker %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}
