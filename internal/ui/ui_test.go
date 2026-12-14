package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestHandlerServesBuild(t *testing.T) {
	h := Handler(fstest.MapFS{
		"index.html":          {Data: []byte("<!doctype html><title>sesame</title>")},
		"favicon.svg":         {Data: []byte("<svg/>")},
		"assets/app-abc.js":   {Data: []byte("console.log(1)")},
		"assets/sub/x.css":    {Data: []byte("a{}")},
		"assets/dir/.gitkeep": {Data: nil},
	})
	cases := []struct {
		path, body, cache string
		status            int
	}{
		{"/ui/", "<title>sesame</title>", "", 200},
		{"/ui/clients/oh-my-pi", "<title>sesame</title>", "", 200}, // client route: index.html
		{"/ui/index.html", "<title>sesame</title>", "", 200},       // no redirect loop
		{"/ui/favicon.svg", "<svg/>", "", 200},
		{"/ui/assets/app-abc.js", "console.log(1)", "immutable", 200},
		{"/ui/assets/missing.js", "", "", 404}, // a missing asset is not index.html
		{"/ui/assets/dir", "", "", 404},        // nor is a directory listed
	}
	for _, c := range cases {
		rec := get(h, c.path)
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.body) {
			t.Errorf("%s: %d %q", c.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), c.cache) {
			t.Errorf("%s: Cache-Control %q, want %q", c.path, rec.Header().Get("Cache-Control"), c.cache)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s: no CSP", c.path)
		}
	}
	if ct := get(h, "/ui/clients").Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("fallback Content-Type %q", ct)
	}
}

func TestHandlerWithoutBuild(t *testing.T) {
	h := Handler(fstest.MapFS{".gitkeep": {}})
	if rec := get(h, "/ui/"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("unbuilt UI: %d, want 503", rec.Code)
	}
}
