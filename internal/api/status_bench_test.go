package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/store"
)

// Exercise the complete polling handler, including SQLite reads, WSS state,
// an applied snapshot, an installed gateway manifest and JSON encoding.
func BenchmarkStatusPoll(b *testing.B) {
	for _, tc := range []struct {
		name     string
		topology model.Topology
	}{
		{"Mesh", defaults.Example()}, {"DualHub", defaults.DualHubExample()},
	} {
		b.Run(tc.name, func(b *testing.B) {
			dir := b.TempDir()
			st, err := store.Open(filepath.Join(dir, "meridian.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer st.Close()
			s := &Server{Store: st, DataDir: dir, HostRoot: b.TempDir(), Activate: func() error { return nil }}
			if err := st.Save(tc.topology); err != nil {
				b.Fatal(err)
			}
			if _, err := s.credStore(); err != nil {
				b.Fatal(err)
			}
			topo, err := s.topology()
			if err != nil {
				b.Fatal(err)
			}
			bundle, err := s.compileTopo(topo)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := s.applier(false).Apply(bundle, false); err != nil {
				b.Fatal(err)
			}
			installed := filepath.Join(dir, "host", "installed")
			if err := os.MkdirAll(installed, 0700); err != nil {
				b.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, "applied", "manifest.json"))
			if err != nil {
				b.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(installed, "manifest.json"), data, 0600); err != nil {
				b.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			poll := func() *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				s.getStatus(rr, req)
				if rr.Code != 200 {
					b.Fatal(rr.Body.String())
				}
				return rr
			}
			var v statusView
			if err := json.Unmarshal(poll().Body.Bytes(), &v); err != nil || v.Install.State != "in_sync" || !v.Install.AppliedMatches || len(v.Nodes) < 5 {
				b.Fatalf("poll: %v %+v", err, v.Install)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				poll()
			}
		})
	}
}
