// Package panel serves the admin panel, a single-page app that is built from
// web/ and embedded in the binary. Nothing is read from disk at run time.
//
// The built files are not committed. A checkout that was not built holds only
// dist/.gitkeep, and then the handler answers with a page that says so.
package panel

import (
	"embed"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/secheaders"
)

// Path is where the panel is served. It does not overlap /t/, /system,
// /api/v1/ or /metrics.
const Path = "/admin/"

//go:embed all:dist
var embedded embed.FS

// policy lets scripts, styles, images and requests come from Tugra itself and
// from nowhere else. There is no inline script or style and no eval. The panel
// is never framed, and its forms and base URL stay on its own origin. The one
// exception is `data:` for images: the settings screen shows the logo of a
// tenant, which the API stores as a data URI, and previews a file before it is
// saved. An image cannot run code, and `data:` is allowed for no other kind.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
	"manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

const notBuilt = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Tugra admin panel</title>
</head>
<body>
<main>
<h1>The admin panel was not built</h1>
<p>This binary was built without the panel. Use the container image, or build the panel with <code>npm ci --ignore-scripts &amp;&amp; npm run build</code> in <code>web/</code> and then build the binary again.</p>
</main>
</body>
</html>
`

// Built reports whether the binary holds the built panel.
func Built() bool {
	return built(dist())
}

func dist() fs.FS {
	files, err := fs.Sub(embedded, "dist")
	if err != nil { // only if the name is wrong, which every test would show
		panic(err)
	}
	return files
}

func built(files fs.FS) bool {
	info, err := fs.Stat(files, "index.html")
	return err == nil && info.Mode().IsRegular()
}

// Handler serves the panel at Path. A file that the build made is answered as it
// is. A path without a file extension that is not a file belongs to the app,
// which does its own routing, and gets the start page. Any other path is 404,
// and so is everything outside the build. Methods other than GET and HEAD are
// refused.
func Handler() http.Handler {
	return handler(dist())
}

func handler(files fs.FS) http.Handler {
	isBuilt := built(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setHeaders(w)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isBuilt {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, notBuilt)
			return
		}
		name, found := lookup(files, r.URL.Path)
		if !found {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		f, err := files.Open(name)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		defer func() { _ = f.Close() }()
		content, ok := f.(io.ReadSeeker)
		if !ok {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if name != "index.html" {
			// Vite puts a hash of the content in the name of every file below
			// assets/, so a changed file gets a new name. Files of public/ would
			// not, and there are none.
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			w.Header().Del("Pragma")
		}
		w.Header().Set("Content-Type", contentType(name))
		http.ServeContent(w, r, "", time.Time{}, content)
	})
}

// setHeaders sets what every answer has: the same protections as the built-in
// pages, except that scripts and styles from the panel itself are allowed, and
// that the cache rules follow the kind of file. No application opens the panel
// in a popup, so its window is isolated from other origins. The start page is never
// cached; files with a hash in the name replace this value.
func setHeaders(w http.ResponseWriter) {
	h := w.Header()
	secheaders.Default(h)
	secheaders.IsolateWindow(h)
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
}

func contentType(name string) string {
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

// lookup maps a request path to a file of the build.
func lookup(files fs.FS, p string) (string, bool) {
	rel, ok := strings.CutPrefix(p, Path)
	if !ok {
		return "", false
	}
	rel = strings.TrimSuffix(rel, "/")
	if rel == "" {
		return "index.html", true
	}
	if rel != strings.TrimPrefix(path.Clean("/"+rel), "/") || strings.Contains(rel, "\\") {
		return "", false
	}
	if info, err := fs.Stat(files, rel); err == nil && info.Mode().IsRegular() && !strings.HasPrefix(path.Base(rel), ".") {
		return rel, true
	}
	if path.Ext(rel) == "" {
		return "index.html", true
	}
	return "", false
}
