package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/apply"
	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/provision"
)

func swapWSSLinkIDs(topo model.Topology) {
	topo.Links[0].ID, topo.Links[2].ID = topo.Links[2].ID, topo.Links[0].ID
}

func TestWSSSwappedLinkBindings(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "forward"
		if reverse {
			name = "reverse"
		}
		t.Run(name, func(t *testing.T) {
			s, _, activations := installTest(t)
			save := func(topo model.Topology) {
				t.Helper()
				if rr := do(s, http.MethodPut, "/api/topology?import=1", mustJSON(topo)); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "migration_error") {
					t.Fatalf("save: HTTP %d", rr.Code)
				}
			}
			topo := defaults.DualHubExample()
			if reverse {
				swapWSSLinkIDs(topo)
			}
			save(topo)
			withPeerKeys(t, s)
			// Split applyGateway at the final topology read. A save can change
			// which listener each gateway link dials before compilation resumes.
			stale, key, err := s.resolveKey(localNodeID, provision.KeyGenerateIfMissing)
			if err != nil {
				t.Fatal(err)
			}
			cs, err := s.credStore()
			if err != nil {
				t.Fatal(err)
			}
			before, ids := cs.WSSState(), cs.WSSSecretIDs()
			swapWSSLinkIDs(topo)
			for _, endpoint := range []string{"/api/compile", "/api/diff"} {
				rr := do(s, http.MethodPost, endpoint, mustJSON(topo))
				if rr.Code != http.StatusOK {
					t.Fatalf("%s: HTTP %d", endpoint, rr.Code)
				}
				for _, end := range compile.WSSEnds(topo) {
					for _, token := range []string{"PATH_" + end.LinkID, "TRUST_" + end.LinkID, "SNI_" + end.ListenerID} {
						if !strings.Contains(rr.Body.String(), "__MERIDIAN_WSS_"+token+"__") {
							t.Errorf("%s: wrongly resolved %s", endpoint, token)
						}
					}
				}
				if !reflect.DeepEqual(before, cs.WSSState()) || !reflect.DeepEqual(ids, cs.WSSSecretIDs()) {
					t.Fatal("preview changed stored material")
				}
			}
			save(topo)
			before, ids = cs.WSSState(), cs.WSSSecretIDs()
			b, err := s.compileWith(stale, s.unlockDecisions(stale))
			if err != nil {
				t.Fatal(err)
			}
			if len(b.WSS.ForNode(localNodeID)) != 0 {
				t.Errorf("stale client parties planned, missing tokens %v", b.WSS.Missing)
			}
			ap := s.applier(true)
			ap.PrivateKey, ap.Secrets = key, s.wgSecrets()
			if _, err := ap.Apply(b, false); !errors.Is(err, apply.ErrWSSUnresolved) {
				t.Errorf("stale install: %v, activations %d", err, *activations)
			}
			if *activations != 0 {
				t.Error("activated stale gateway")
			}
			if _, ok, err := ap.AppliedCanonical(); err != nil || ok {
				t.Errorf("snapshot after rejected install: present=%t err=%v", ok, err)
			}
			if !reflect.DeepEqual(before, cs.WSSState()) || !reflect.DeepEqual(ids, cs.WSSSecretIDs()) {
				t.Fatal("stale install changed stored material")
			}
			rr := do(s, http.MethodPost, "/api/compile", []byte("{}"))
			var reply struct {
				Files map[string]string `json:"files"`
			}
			if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &reply) != nil {
				t.Fatalf("stored compile: HTTP %d", rr.Code)
			}
			for _, end := range compile.WSSEnds(topo) {
				l := before.Listener(end.ListenerID)
				env := reply.Files["nodes/gw"+compile.WSSClientEnv(end.LinkID)]
				trust := reply.Files["nodes/gw"+compile.WSSClientTrust(end.LinkID)]
				if l == nil || l.Link(end.LinkID) == nil || !strings.Contains(env, l.ServerName) || !strings.Contains(env, l.Link(end.LinkID).Path.SecretID) || !strings.Contains(trust, l.Cert.Fingerprint) {
					t.Errorf("wrong stored binding for %s", end.LinkID)
				}
			}
			withPeerKeys(t, s)
			if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":true}`)); rr.Code != http.StatusOK || *activations != 1 {
				t.Fatalf("retry with current topology: HTTP %d, activations %d", rr.Code, *activations)
			}
		})
	}
}

// An unmanaged dialer has no client env file in the bundle. Its managed
// listener must still get the matching material, but not another dialer's.
func TestWSSUnmanagedDialerBinding(t *testing.T) {
	s := newTest(t)
	topo := defaults.DualHubExample()
	topo.Nodes[0].Managed = false
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	b, err := s.compileTopo(topo)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.WSS.Missing) > 0 || len(b.WSS.ForNode("access")) == 0 {
		t.Fatalf("missing listener material: %v", b.WSS.Missing)
	}
	cs, err := s.credStore()
	if err != nil {
		t.Fatal(err)
	}
	state := cs.WSSState()
	state.Listener("access").Link("gw-access").DialerID = "other"
	raw, err := compile.Compile(topo)
	if err != nil {
		t.Fatal(err)
	}
	partial, _ := compile.ResolveWSSForEnds(raw, state, compile.WSSEnds(topo))
	if !compile.HasWSSTokens(partial.File("nodes/access"+compile.WSSServerYAML)) ||
		compile.HasWSSTokens(partial.File("nodes/hkb"+compile.WSSServerYAML)) {
		t.Fatal("a dialer mismatch must block only the affected listener")
	}
}
