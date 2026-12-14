// Package ui serves the read-only web interface built from web/ (Vite writes it to
// dist/, which the broker binary embeds). The page itself holds no data: it reads
// /v1/whoami and /v1/registry with the visitor's own tailnet identity.
package ui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var dist embed.FS

// Prefix is where the broker mounts the UI; web/vite.config.ts builds for the same base.
const Prefix = "/ui/"

// Dist is the embedded build. It holds only dist/.gitkeep until `pnpm build` has run
// in web/, and the handler then answers 503.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // "dist" is a valid literal path: fs.Sub cannot fail on it
	}
	return sub
}

const csp = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// Handler serves fsys under Prefix: a file under assets/ as itself (hashed names,
// cached for good), any other path as index.html so the client router can resolve it.
func Handler(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")

		name := path.Clean(strings.TrimPrefix(r.URL.Path, Prefix))
		if strings.HasPrefix(name, "assets/") {
			if !isFile(fsys, name) {
				http.NotFound(w, r)
				return
			}
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
			http.ServeFileFS(w, r, fsys, name)
			return
		}
		if !isFile(fsys, "index.html") {
			http.Error(w, "the web UI was not built into this binary (run pnpm build in web/)", http.StatusServiceUnavailable)
			return
		}
		if name != "." && name != "index.html" && isFile(fsys, name) {
			http.ServeFileFS(w, r, fsys, name)
			return
		}
		// ServeFileFS would redirect a request path ending in /index.html; serve the bytes.
		b, err := fs.ReadFile(fsys, "index.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})
}

func isFile(fsys fs.FS, name string) bool {
	st, err := fs.Stat(fsys, name)
	return err == nil && st.Mode().IsRegular()
}
