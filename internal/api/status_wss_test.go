package api

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
)

func TestSummaryWSSInitialization(t *testing.T) {
	t.Run("lazy migration", func(t *testing.T) {
		s := newTest(t)
		if err := s.Store.Save(defaults.DualHubExample()); err != nil {
			t.Fatal(err)
		}
		if rr := do(s, http.MethodGet, "/api/leakcheck", nil); rr.Code != http.StatusOK {
			t.Fatalf("first poll: %d %s", rr.Code, rr.Body)
		}
		cs, err := s.credStore()
		if err != nil {
			t.Fatal(err)
		}
		before := cs.WSSState()
		if !before.Migrated || len(before.Listeners) == 0 {
			t.Fatal("first access did not migrate the stored topology")
		}
		getStatus(t, s)
		if !reflect.DeepEqual(before, cs.WSSState()) {
			t.Fatal("status changed the initialized WSS state")
		}
	})

	for _, endpoint := range []string{"/api/leakcheck", "/api/compile"} {
		t.Run(endpoint, func(t *testing.T) {
			s := newTest(t)
			cs, err := s.credStore()
			if err != nil {
				t.Fatal(err)
			}
			// The credential store opened before this direct topology write.
			if err := s.Store.Save(defaults.DualHubExample()); err != nil {
				t.Fatal(err)
			}
			if len(cs.WSSState().Listeners) != 0 {
				t.Fatal("expected missing material after direct store save")
			}
			if endpoint == "/api/compile" {
				if rr := do(s, http.MethodPost, endpoint, []byte(`{}`)); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "__MERIDIAN_WSS_") {
					t.Fatalf("ordinary compile did not resolve WSS: HTTP %d", rr.Code)
				}
			} else if rr := do(s, http.MethodGet, endpoint, nil); rr.Code != http.StatusOK {
				t.Fatalf("first poll: %d %s", rr.Code, rr.Body)
			}
			initialized := cs.WSSState()
			if !initialized.Migrated || len(initialized.Listeners) == 0 {
				t.Fatal("first request did not initialize WSS")
			}
			checkStatusCompilation(t, s)
			checkLeakcheckPoll(t, s, http.StatusOK)
			if !reflect.DeepEqual(initialized, cs.WSSState()) {
				t.Fatal("summary changed the initialized WSS state")
			}
		})
	}
}

func TestDelayedStatusCompilationPreservesNewWSS(t *testing.T) {
	for _, scenario := range []struct {
		name string
		topo model.Topology
		warm bool
	}{
		{"cold", defaults.DirectExample(), false},
		{"warm", defaults.DirectExample(), true},
		{"obsolete WSS link", defaults.Example(), true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			s := newTest(t)
			if err := s.Store.Save(scenario.topo); err != nil {
				t.Fatal(err)
			}
			cs, err := s.credStore()
			if err != nil {
				t.Fatal(err)
			}
			if scenario.warm {
				checkLeakcheckPoll(t, s, http.StatusOK)
			}
			// Split GET /api/leakcheck at the handoff from reading topology
			// to compiling its summary so the stale input is deterministic.
			stale, err := s.topology()
			if err != nil {
				t.Fatal(err)
			}
			s.statusCache.mu.Lock()
			started := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				close(started)
				_, err := s.compileStatus(stale)
				done <- err
			}()
			<-started
			save := do(s, http.MethodPut, "/api/topology?import=1", mustJSON(defaults.DualHubExample()))
			before := cs.WSSState()
			s.statusCache.mu.Unlock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if save.Code != http.StatusOK {
				t.Fatalf("save: %d %s", save.Code, save.Body)
			}
			if len(before.Listeners) == 0 || before.Listeners[0].Cert.Fingerprint == "" || len(before.Listeners[0].Links) == 0 {
				t.Fatal("save did not initialize WSS")
			}
			if after := cs.WSSState(); !reflect.DeepEqual(before, after) {
				t.Errorf("delayed compilation changed WSS state: %d listeners became %d", len(before.Listeners), len(after.Listeners))
			}
			checkLeakcheckPoll(t, s, http.StatusOK)
			if after := cs.WSSState(); !reflect.DeepEqual(before, after) {
				t.Error("the next read did not preserve the new certificate fingerprints and paths")
			}
		})
	}
}
