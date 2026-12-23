package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/store"
)

func BenchmarkLeakcheckPoll(b *testing.B) {
	for _, fixture := range []struct {
		name string
		topo model.Topology
	}{
		{"Mesh", defaults.Example()},
		{"DualHub", defaults.DualHubExample()},
	} {
		for _, traffic := range []struct {
			name  string
			paths []string
		}{
			{"Leakcheck", []string{"/api/leakcheck"}},
			{"StatusAndLeakcheck", []string{"/api/status", "/api/leakcheck"}},
		} {
			b.Run(fixture.name+"/"+traffic.name, func(b *testing.B) {
				dir := b.TempDir()
				st, err := store.Open(filepath.Join(dir, "meridian.db"))
				if err != nil {
					b.Fatal(err)
				}
				defer st.Close()
				if err := st.Save(fixture.topo); err != nil {
					b.Fatal(err)
				}
				s := &Server{Store: st, DataDir: dir, HostRoot: b.TempDir()}
				h := s.Handler()
				poll := func(req *http.Request) {
					rr := httptest.NewRecorder()
					h.ServeHTTP(rr, req)
					if rr.Code != http.StatusOK {
						b.Fatalf("%s: %d %s", req.URL.Path, rr.Code, rr.Body.String())
					}
				}
				var requests []*http.Request
				for _, path := range traffic.paths {
					req := httptest.NewRequest(http.MethodGet, path, nil)
					poll(req)
					requests = append(requests, req)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					for _, req := range requests {
						poll(req)
					}
				}
			})
		}
	}
}
