package api

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/radowitz/meridian/internal/credentials"
	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/mesh"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/unlock"
)

// Compare both a miss and a hit with the uncached compilation used for writes.
func checkStatusCompilation(t *testing.T, s *Server) *statusCompilation {
	t.Helper()
	topo, err := s.topology()
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.compileStatus(topo)
	if err != nil {
		t.Fatal(err)
	}
	hit, err := s.compileStatus(topo)
	if err != nil || hit != c {
		t.Fatalf("stable poll missed: %v", err)
	}
	b, err := s.compileTopo(topo)
	if err != nil {
		t.Fatal(err)
	}
	if c.canonical != sha256.Sum256([]byte(b.Canonical())) || !reflect.DeepEqual(c.nodes, plannedNodes(topo, b)) || !reflect.DeepEqual(c.endpoints, b.EndpointAccess) {
		t.Fatal("poll disagrees with fresh compilation")
	}
	return c
}

func TestStatusCompileMeshAndDecisions(t *testing.T) {
	s := probeServer(t, &fakeProber{})
	cs, err := s.credStore()
	if err != nil {
		t.Fatal(err)
	}
	first := checkStatusCompilation(t, s)
	topo, err := s.topology()
	if err != nil {
		t.Fatal(err)
	}
	exit := topo.MeshLegs()[0].Exit
	hm := map[string]model.HostMeshDetection{exit: {NodeID: exit, State: model.HostMeshExisting, Reusable: true, Origin: model.MeshOriginExisting, MeshAddr: "100.96.0.11", Iface: "CloudflareWARP"}}
	if err := mesh.SaveHostMesh(s.meshDir(), hm); err != nil {
		t.Fatal(err)
	}
	overlaid := checkStatusCompilation(t, s)
	if overlaid.canonical == first.canonical {
		t.Fatal("mesh overlay did not change compiled files")
	}
	snap := s.loadUnlock()
	snap.Services["youtube-premium"] = unlock.State{Preferred: "us", Active: "us-2"}
	if err := s.saveUnlock(snap); err != nil {
		t.Fatal(err)
	}
	switched := checkStatusCompilation(t, s)
	if switched.canonical == overlaid.canonical {
		t.Fatal("effective unlock decision did not change files")
	}
	if _, err := cs.RegenerateWSSCert("access", model.WSSReasonCert); err != nil {
		t.Fatal(err)
	}
	rotated := checkStatusCompilation(t, s)
	if rotated.canonical == switched.canonical {
		t.Fatal("WSS certificate rotation did not change files")
	}
	if _, err := cs.RegenerateWSSPath("gw-access"); err != nil {
		t.Fatal(err)
	}
	if checkStatusCompilation(t, s).canonical == rotated.canonical {
		t.Fatal("WSS path rotation did not change files")
	}
}

func TestStatusCompileConcurrentRotations(t *testing.T) {
	s := newTest(t)
	cs, err := s.credStore()
	if err != nil {
		t.Fatal(err)
	}
	id := socksCreate(t, s, "proxy", "proxyUser", "proxyPass")
	dns, err := cs.CreateDNSAccountCredential("upstream", "", credentials.DNSAccountInput{Account: "first"})
	if err != nil {
		t.Fatal(err)
	}
	topo := defaults.ExternalExample()
	for i := range topo.Nodes {
		if ext := topo.Nodes[i].External; ext != nil {
			ext.CredentialID = id
		}
	}
	topo.Settings.ExitDNS = &model.ExitDNSUpstream{Protocol: "dot", Addresses: []string{"192.0.2.53"}, TLSHostName: "{account}.dns.example.net", AccountCredential: dns.ID}
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	initial := checkStatusCompilation(t, s)
	socksRotate(t, s, id, "newUser", "newPass")
	// Apply after a rotation, before another poll. The persisted snapshot
	// must contain the new version, and the read cache must be untouched.
	if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":false}`)); rr.Code != 200 {
		t.Fatalf("snapshot: %d %s", rr.Code, rr.Body.String())
	}
	applied, ok, err := s.applier(false).AppliedCanonical()
	if err != nil || !ok || s.statusCache.last != initial {
		t.Fatalf("snapshot changed the poll cache or failed: %v", err)
	}
	rotated := checkStatusCompilation(t, s)
	if sha256.Sum256([]byte(applied)) != rotated.canonical {
		t.Fatal("applied stale snapshot after rotation")
	}
	if rotated.nodes["dc2"].digest == initial.nodes["dc2"].digest || rotated.nodes["dc2"].socks[id] != 2 {
		t.Fatal("SOCKS rotation missing")
	}
	rows := s.nodeStatesFor(topo, rotated.nodes, statusInstall{})
	for _, row := range rows {
		if row.NodeID == "dc2" {
			row.SOCKSVersions[id] = 99
			row.DNSAccountVersions[dns.ID] = 99
		}
	}
	if rotated.nodes["dc2"].socks[id] != 2 || rotated.nodes["dc2"].dns[dns.ID] != 1 {
		t.Fatal("response aliases cache")
	}
	h := s.Handler()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				path := []string{"/api/status", "/api/provision/state"}[j%2]
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
				var reply struct {
					Nodes  json.RawMessage    `json:"nodes"`
					States []nodeInstallState `json:"states"`
				}
				if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &reply) != nil {
					t.Errorf("poll failed: %s", rr.Body.String())
					return
				}
				if j%2 == 0 {
					if err := json.Unmarshal(reply.Nodes, &reply.States); err != nil {
						t.Error(err)
						return
					}
				}
				if len(reply.States) == 0 {
					t.Error("missing states")
					return
				}
				for _, row := range reply.States {
					if row.NodeID == "dc2" && (row.SOCKSVersions[id] != 2 || row.DNSAccountVersions[dns.ID] < 1) {
						t.Errorf("bad concurrent poll %+v", row)
						return
					}
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		if _, err := cs.RotateDNSAccountCredential(dns.ID, credentials.DNSAccountInput{Account: fmt.Sprintf("next%d", i)}); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	after := checkStatusCompilation(t, s)
	if after.nodes["dc2"].dns[dns.ID] != 5 || after.nodes["dc2"].digest == rotated.nodes["dc2"].digest {
		t.Fatal("DNS rotation missing")
	}
}

func TestStatusCompileInvalidDraftRecovery(t *testing.T) {
	s := newTest(t)
	if err := s.Store.Save(defaults.DirectExample()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.credStore(); err != nil {
		t.Fatal(err)
	}
	before := checkStatusCompilation(t, s)
	topo, err := s.topology()
	if err != nil {
		t.Fatal(err)
	}
	topo.Settings.Draft = true
	topo.Links[0].MTU = 1000
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if v := getStatus(t, s); v.Install.State != "invalid" || len(v.Install.Issues) == 0 {
			t.Fatalf("draft: %+v", v.Install)
		}
		if getStatusFull(t, s).Nodes[1].CurrentBundle != "" {
			t.Fatal("draft leaked previous digest")
		}
	}
	topo.Links[0].MTU = 1330
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	if checkStatusCompilation(t, s).canonical == before.canonical {
		t.Fatal("did not pick up corrected MTU")
	}
}

// Explicit [] and an omitted list are different compile inputs even though
// omitempty gives them the same serialized topology.
func TestStatusCompileExplicitEmptyECH(t *testing.T) {
	s := newTest(t)
	topo := defaults.DualHubExample()
	topo.Settings.Sniff = &model.SniffSettings{Enabled: true}
	first, err := s.compileStatus(topo)
	if err != nil {
		t.Fatal(err)
	}
	topo.Settings.Sniff.ECHPublicNames = []string{}
	b, err := s.compileTopo(topo)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(b.Canonical()))
	if first.canonical == want {
		t.Fatal("fixture did not change the gateway files")
	}
	next, err := s.compileStatus(topo)
	if err != nil || next.canonical != want {
		t.Fatalf("missed explicit empty ECH list: %v", err)
	}
}

func TestStatusCompileFreshOutcomeAndManifestError(t *testing.T) {
	s := newTest(t)
	if err := s.Store.Save(defaults.SharedRelaysExample()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.credStore(); err != nil {
		t.Fatal(err)
	}
	c := checkStatusCompilation(t, s)
	s.updateOutcome("dc2", func(o *provisionOutcome) { o.Outcome = "left_behind"; o.Installed = true })
	if row := nodeState(t, s, "dc2"); row.State != nodeUnknown || row.LastOutcome != "left_behind" {
		t.Fatalf("stale node outcome: %+v", row)
	}
	if s.statusCache.last != c {
		t.Fatal("outcome caused unnecessary recompilation")
	}
	dir := filepath.Join(s.DataDir, "host", "installed")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if rr := do(s, http.MethodGet, "/api/status", nil); rr.Code != 500 {
		t.Fatalf("masked broken manifest: %d", rr.Code)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if v := getStatus(t, s); v.Install.State != "not_installed" {
		t.Fatal(v.Install)
	}
}
