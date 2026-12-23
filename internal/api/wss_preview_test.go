package api

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/radowitz/meridian/internal/credentials"
	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
)

func TestWSSPreviewPreservesStoredCredentials(t *testing.T) {
	for _, endpoint := range []string{"/api/compile", "/api/diff"} {
		for _, tc := range []struct {
			name, previewNode string
			listeners         int
			stored, preview   model.Topology
		}{
			{"remove", "exit-a", 2, defaults.DualHubExample(), defaults.DirectExample()},
			{"add", "hkb", 0, defaults.DirectExample(), defaults.DualHubExample()},
		} {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				s := newTest(t)
				s.SeedExample = false
				if rr := do(s, http.MethodPut, "/api/topology?import=1", mustJSON(tc.stored)); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "migration_error") {
					t.Fatalf("save: HTTP %d %s", rr.Code, rr.Body)
				}
				cs, err := s.credStore()
				if err != nil {
					t.Fatal(err)
				}
				before, ids := cs.WSSState(), cs.WSSSecretIDs()
				if len(before.Listeners) != tc.listeners || len(ids) != 2*tc.listeners {
					t.Fatal("stored material missing")
				}
				draft := tc.preview
				draft.Links = slices.Clone(draft.Links)
				draft.Settings.Draft = true
				draft.Links[0].MTU = 1000
				if rr := do(s, http.MethodPost, endpoint, mustJSON(draft)); rr.Code != http.StatusUnprocessableEntity {
					t.Fatalf("invalid draft: HTTP %d", rr.Code)
				}
				rr := do(s, http.MethodPost, endpoint, mustJSON(tc.preview))
				if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "nodes/"+tc.previewNode+"/") {
					t.Fatalf("preview did not render %s: HTTP %d", tc.previewNode, rr.Code)
				}
				if after := cs.WSSState(); !reflect.DeepEqual(before, after) || !reflect.DeepEqual(ids, cs.WSSSecretIDs()) {
					t.Errorf("preview changed WSS state: %d listeners became %d", len(before.Listeners), len(after.Listeners))
				}
				if rr := do(s, http.MethodPost, "/api/compile", []byte("{}")); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "__MERIDIAN_WSS_") {
					t.Fatalf("stored compile unresolved: HTTP %d", rr.Code)
				}
				if !reflect.DeepEqual(before, cs.WSSState()) || !reflect.DeepEqual(ids, cs.WSSSecretIDs()) {
					t.Errorf("stored compile changed certificates or paths: %d secret IDs became %d", len(ids), len(cs.WSSSecretIDs()))
				}
			})
		}
	}
}

// A compile that read the previous topology can finish after a save.
// Its obsolete WSS links must not displace the new listener or undo a
// pending rotation, even when another save and the WSS view run alongside.
func TestWSSDelayedCompileDuringRotation(t *testing.T) {
	s, _, _ := installTest(t)
	if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":true}`)); rr.Code != http.StatusOK {
		t.Fatalf("install: HTTP %d", rr.Code)
	}
	stale, err := s.topology()
	if err != nil {
		t.Fatal(err)
	}
	cs, err := s.credStore()
	if err != nil {
		t.Fatal(err)
	}
	saved := mustJSON(defaults.DualHubExample())
	if rr := do(s, http.MethodPut, "/api/topology?import=1", saved); rr.Code != http.StatusOK {
		t.Fatalf("save: HTTP %d", rr.Code)
	}
	if rr := do(s, http.MethodPost, "/api/wss/listeners/access/regenerate-cert", nil); rr.Code != http.StatusOK {
		t.Fatalf("rotate: HTTP %d", rr.Code)
	}
	before, ids := cs.WSSState(), cs.WSSSecretIDs()
	if l := before.Listener("access"); l == nil || l.Pending == nil || before.Listener("hkb") == nil {
		t.Fatal("missing pending rotation or new listener")
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, req := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodPut, "/api/topology?import=1", saved},
		{http.MethodGet, "/api/wss", nil},
		{http.MethodPost, "/api/diff", mustJSON(defaults.RelayBackupExample())},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if rr := do(s, req.method, req.path, req.body); rr.Code != http.StatusOK {
				t.Errorf("%s: HTTP %d", req.path, rr.Code)
			}
		}()
	}
	close(start)
	b, err := s.compileTopo(stale)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if len(b.WSS.Missing) == 0 {
		t.Error("obsolete WSS links must remain unresolved")
	}
	reopened, err := credentials.Open(s.secretsDir())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, reopened.WSSState()) || !reflect.DeepEqual(ids, reopened.WSSSecretIDs()) {
		t.Fatal("delayed compile changed persisted WSS credentials or rotation")
	}
}
