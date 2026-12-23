package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// webDir writes a small fake build: index.html, version.json, one current
// hashed asset listed in the manifest, one asset left over from an older
// build (on disk but not in the manifest) and an unhashed file under assets/.
func webDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"index.html":                 `<!doctype html><script type="module" src="/assets/index-AbC123.js"></script>`,
		"version.json":               `{"build":"b1"}`,
		"favicon.svg":                `<svg/>`,
		"assets/index-AbC123.js":     `console.log(1)`,
		"assets/index-AbC123.css":    `body{}`,
		"assets/Stale-Old999.js":     `console.log(0)`,
		"assets/plain.js":            `console.log(2)`,
		".vite/manifest.json":        `{"index.html":{"file":"assets/index-AbC123.js","css":["assets/index-AbC123.css"],"isEntry":true},"x":{"file":"../outside.js"}}`,
		"assets/sub/nested-Zz11.png": `png`,
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func staticGet(t *testing.T, s *Server, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	return rr
}

func staticServer(t *testing.T) *Server {
	s := newTest(t)
	s.WebDir = webDir(t)
	s.Token = "secret-token"
	return s
}

func TestStaticEntryNoCache(t *testing.T) {
	s := staticServer(t)
	for _, p := range []string{"/", "/index.html"} {
		rr := staticGet(t, s, p, nil)
		if rr.Code != 200 || !strings.Contains(rr.Body.String(), "<!doctype html>") {
			t.Fatalf("%s: %d %q", p, rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("%s: Cache-Control %q", p, got)
		}
		if rr.Header().Get("Last-Modified") == "" || rr.Header().Get("ETag") == "" {
			t.Fatalf("%s: validators missing: %v", p, rr.Header())
		}
	}
	rr := staticGet(t, s, "/version.json", nil)
	if rr.Code != 200 || rr.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("version.json: %d %v", rr.Code, rr.Header())
	}
}

func TestStaticConditional304(t *testing.T) {
	s := staticServer(t)
	first := staticGet(t, s, "/", nil)
	etag, lm := first.Header().Get("ETag"), first.Header().Get("Last-Modified")
	rr := staticGet(t, s, "/", map[string]string{"If-None-Match": etag})
	if rr.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match: %d", rr.Code)
	}
	if rr.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("304 Cache-Control %q", rr.Header().Get("Cache-Control"))
	}
	rr = staticGet(t, s, "/", map[string]string{"If-Modified-Since": lm})
	if rr.Code != http.StatusNotModified {
		t.Fatalf("If-Modified-Since: %d", rr.Code)
	}
	// A changed file is served again.
	idx := filepath.Join(s.WebDir, "index.html")
	later := time.Now().Add(time.Hour)
	if err := os.WriteFile(idx, []byte("<!doctype html>new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(idx, later, later); err != nil {
		t.Fatal(err)
	}
	rr = staticGet(t, s, "/", map[string]string{"If-None-Match": etag})
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "new") {
		t.Fatalf("changed index: %d %q", rr.Code, rr.Body.String())
	}
}

func TestStaticHashedAssetImmutable(t *testing.T) {
	s := staticServer(t)
	for _, p := range []string{"/assets/index-AbC123.js", "/assets/index-AbC123.css"} {
		// Older builds have a manifest but no compressed files.
		for _, accept := range []string{"", "br, gzip"} {
			rr := staticGet(t, s, p, map[string]string{"Accept-Encoding": accept})
			if rr.Code != 200 || rr.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || rr.Header().Get("Content-Encoding") != "" {
				t.Fatalf("%s: %d %v", p, rr.Code, rr.Header())
			}
		}
	}
}

func TestStaticUnrecognisedNotImmutable(t *testing.T) {
	s := staticServer(t)
	// On disk but not in the current manifest: a plain name, an older build's
	// hashed-looking name, a nested file, the favicon.
	for _, p := range []string{"/assets/plain.js", "/assets/Stale-Old999.js", "/assets/sub/nested-Zz11.png", "/favicon.svg"} {
		rr := staticGet(t, s, p, nil)
		if rr.Code != 200 {
			t.Fatalf("%s: %d", p, rr.Code)
		}
		if cc := rr.Header().Get("Cache-Control"); strings.Contains(cc, "immutable") || cc != "no-cache" {
			t.Fatalf("%s: Cache-Control %q", p, cc)
		}
	}
	// No manifest at all: nothing is immutable.
	if err := os.Remove(filepath.Join(s.WebDir, ".vite", "manifest.json")); err != nil {
		t.Fatal(err)
	}
	rr := staticGet(t, s, "/assets/index-AbC123.js", nil)
	if strings.Contains(rr.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("immutable without manifest: %v", rr.Header())
	}
}

func TestStaticMissingIs404NotIndex(t *testing.T) {
	s := staticServer(t)
	for _, p := range []string{
		"/assets/RulesPage-Gone42.js", // an old chunk removed by the upgrade
		"/lists",                      // no SPA fallback
		"/nope/deeper.js",
		"/.vite/manifest.json", // build internals are not served
		"/etc/passwd",
	} {
		rr := staticGet(t, s, p, nil)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", p, rr.Code)
		}
		if strings.Contains(rr.Body.String(), "<!doctype html>") || strings.Contains(rr.Header().Get("Content-Type"), "html") {
			t.Fatalf("%s answered with HTML: %v %q", p, rr.Header(), rr.Body.String())
		}
		if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: Cache-Control %q", p, cc)
		}
	}
}

func TestStaticNoDirectoryListing(t *testing.T) {
	s := staticServer(t)
	for _, p := range []string{"/assets", "/assets/", "/assets/sub/"} {
		rr := staticGet(t, s, p, nil)
		if rr.Code != http.StatusNotFound || strings.Contains(rr.Body.String(), "index-AbC123") {
			t.Fatalf("%s: %d %q", p, rr.Code, rr.Body.String())
		}
	}
}

func TestStaticAPIUnaffected(t *testing.T) {
	s := staticServer(t)
	if rr := staticGet(t, s, "/api/health", nil); rr.Code != 200 {
		t.Fatalf("health: %d", rr.Code)
	}
	if rr := staticGet(t, s, "/api/topology", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("topology without token: %d", rr.Code)
	}
	rr := staticGet(t, s, "/api/topology", map[string]string{"Authorization": "Bearer secret-token"})
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "<!doctype html>") {
		t.Fatalf("topology with token: %d", rr.Code)
	}
	// The static files need no token (the login page loads before one exists).
	if rr := staticGet(t, s, "/version.json", nil); rr.Code != 200 {
		t.Fatalf("version.json: %d", rr.Code)
	}
}

func TestStaticPrecompressedAssets(t *testing.T) {
	s := staticServer(t)
	h := s.Handler()
	const js = "/assets/index-AbC123.js"
	const css = "/assets/index-AbC123.css"
	// Equal sizes and timestamps force validators to distinguish encodings.
	stamp := time.Unix(1700000000, 0)
	for name, content := range map[string]string{
		js + ".br":                   "brotli",
		js + ".gz":                   "gzip!!",
		css + ".gz":                  "style",
		"/assets/gone.js.br":         "orphan",
		"/assets/Stale-Old999.js.br": "stale",
	} {
		p := filepath.Join(s.WebDir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	get := func(method, url, accept string, headers ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, url, nil)
		if accept != "" {
			req.Header.Set("Accept-Encoding", accept)
		}
		for i := 0; i < len(headers); i += 2 {
			req.Header.Add(headers[i], headers[i+1])
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	for _, tc := range []struct{ accept, encoding, body string }{
		{"", "", "console.log(1)"},
		{"deflate", "", "console.log(1)"},
		{"gzip, br", "br", "brotli"},
		{"GZIP; Q=0.8, Br;q=0.3", "gzip", "gzip!!"},
		{"br;q=0, *;q=0.2", "gzip", "gzip!!"},
		{"gzip;q=0, br;q=0", "", "console.log(1)"},
		{"br;q=bad, gzip;q=1.2", "", "console.log(1)"},
		{"br;q=0.5, identity;q=0.8", "", "console.log(1)"},
		{"*;q=0, identity;q=1", "", "console.log(1)"},
		{"*", "br", "brotli"},
	} {
		rr := get("GET", js, tc.accept)
		hdr := rr.Header()
		if rr.Code != 200 || rr.Body.String() != tc.body || hdr.Get("Content-Encoding") != tc.encoding ||
			!strings.Contains(hdr.Get("Content-Type"), "javascript") || hdr.Get("Content-Length") != strconv.Itoa(len(tc.body)) ||
			hdr.Get("Vary") != "Accept-Encoding" || hdr.Get("Cache-Control") != cacheImmutable {
			t.Errorf("Accept-Encoding %q: %d %v %q", tc.accept, rr.Code, hdr, rr.Body.String())
		}
	}
	br := get("GET", js, "gzip", "Accept-Encoding", "br")
	tag := br.Header().Get("ETag")
	if br.Header().Get("Content-Encoding") != "br" || tag == "" {
		t.Fatalf("multiple headers: %v", br.Header())
	}
	for _, enc := range []string{"", "gzip", "br"} {
		rr := get("GET", js, enc, "If-None-Match", tag)
		if enc == "br" {
			if rr.Code != 304 || rr.Body.Len() != 0 || rr.Header().Get("Vary") != "Accept-Encoding" || rr.Header().Get("ETag") != tag || rr.Header().Get("Cache-Control") != cacheImmutable {
				t.Errorf("revalidation: %d %v", rr.Code, rr.Header())
			}
		} else if rr.Code != 200 || rr.Header().Get("ETag") == tag {
			t.Errorf("validator reused for %q: %d %v", enc, rr.Code, rr.Header())
		}
	}
	head := get("HEAD", js, "br")
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != "6" || head.Header().Get("Content-Encoding") != "br" || head.Header().Get("ETag") != tag {
		t.Errorf("HEAD: %d %v %q", head.Code, head.Header(), head.Body.String())
	}
	part := get("GET", js, "br", "Range", "bytes=1-3")
	if part.Code != 206 || part.Body.String() != "ons" || part.Header().Get("Content-Range") != "bytes 1-3/14" || part.Header().Get("Content-Encoding") != "" {
		t.Errorf("range: %d %v %q", part.Code, part.Header(), part.Body.String())
	}
	full := get("GET", js, "br, identity;q=0", "Range", "bytes=1-3")
	if full.Code != 200 || full.Body.String() != "brotli" || full.Header().Get("Content-Encoding") != "br" {
		t.Errorf("range without identity: %d %v %q", full.Code, full.Header(), full.Body.String())
	}
	if rr := get("GET", js, "br", "If-Match", `"old"`); rr.Code != 412 || rr.Header().Get("Content-Encoding") != "" || rr.Header().Get("Content-Length") != "" {
		t.Errorf("failed precondition: %d %v", rr.Code, rr.Header())
	}
	style := get("GET", css, "br, gzip")
	if style.Code != 200 || style.Body.String() != "style" || style.Header().Get("Content-Encoding") != "gzip" || !strings.HasPrefix(style.Header().Get("Content-Type"), "text/css") {
		t.Errorf("secondary encoding: %d %v %q", style.Code, style.Header(), style.Body.String())
	}
	if rr := get("GET", css, "br, identity;q=0"); rr.Code != 406 || rr.Header().Get("Cache-Control") != cacheNone {
		t.Errorf("identity refused: %d %v", rr.Code, rr.Header())
	}
	for _, path := range []string{js + ".br", js + ".gz", "/assets/gone.js", "/assets/gone.js.br"} {
		if rr := get("GET", path, "br, gzip"); rr.Code != 404 || rr.Header().Get("Cache-Control") != cacheNone {
			t.Errorf("%s: %d %v", path, rr.Code, rr.Header())
		}
	}
	for _, path := range []string{"/api/health", "/version.json", "/assets/Stale-Old999.js"} {
		if rr := get("GET", path, "br, gzip"); rr.Code != 200 || rr.Header().Get("Content-Encoding") != "" || rr.Header().Get("Cache-Control") == cacheImmutable {
			t.Errorf("%s: %d %v", path, rr.Code, rr.Header())
		}
	}
}
