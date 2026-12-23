package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/radowitz/meridian/internal/credentials"
	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/mesh"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/unlock"
	"github.com/radowitz/meridian/internal/verify"
)

// Reproduce the original handler without consulting or warming the read cache.
func uncachedLeakcheck(t *testing.T, s *Server) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	topo, err := s.topology()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return w
	}
	b, err := s.compileTopo(topo)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return w
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": verify.CheckBundle(topo, b.Files)})
	return w
}

func checkLeakcheckPoll(t *testing.T, s *Server, code int) *httptest.ResponseRecorder {
	t.Helper()
	got := do(s, http.MethodGet, "/api/leakcheck", nil)
	want := uncachedLeakcheck(t, s)
	if got.Code != code || got.Code != want.Code || !bytes.Equal(got.Body.Bytes(), want.Body.Bytes()) {
		t.Fatalf("leakcheck differs from fresh compilation\ngot %d %s\nwant %d %s", got.Code, got.Body, want.Code, want.Body)
	}
	return got
}

func TestLeakcheckSharesStatusAndRejectsDraft(t *testing.T) {
	s := newTest(t)
	topo := defaults.DirectExample()
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	getStatus(t, s)
	warmed := s.statusCache.last
	first := checkLeakcheckPoll(t, s, http.StatusOK)
	if warmed == nil || s.statusCache.last != warmed {
		t.Fatal("leakcheck did not reuse the summary from status")
	}

	if err := s.Store.Save(defaults.DualHubExample()); err != nil {
		t.Fatal(err)
	}
	other := checkLeakcheckPoll(t, s, http.StatusOK)
	second := s.statusCache.last
	if second == warmed || bytes.Equal(first.Body.Bytes(), other.Body.Bytes()) {
		t.Fatal("new topology did not replace the previous checklist")
	}
	getStatus(t, s)
	if s.statusCache.last != second {
		t.Fatal("status did not reuse the summary from leakcheck")
	}

	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	checkLeakcheckPoll(t, s, http.StatusOK)
	if s.statusCache.last == warmed {
		t.Fatal("cache kept more than one successful compilation")
	}
	topo.Settings.Draft = true
	topo.Links[0].MTU = 1000
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		checkLeakcheckPoll(t, s, http.StatusUnprocessableEntity)
		if s.statusCache.last != nil || getStatus(t, s).Install.State != "invalid" {
			t.Fatal("invalid draft used a successful compilation")
		}
	}
	topo.Links[0].MTU = 1330
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	checkLeakcheckPoll(t, s, http.StatusOK)
	if err := s.Store.Put("topology", "{"); err != nil {
		t.Fatal(err)
	}
	checkLeakcheckPoll(t, s, http.StatusInternalServerError)
}

func TestLeakcheckInvalidatesRuntimeInputs(t *testing.T) {
	s := probeServer(t, &fakeProber{})
	checkLeakcheckPoll(t, s, http.StatusOK)
	previous := s.statusCache.last
	checkChanged := func(input string) {
		t.Helper()
		checkLeakcheckPoll(t, s, http.StatusOK)
		next := s.statusCache.last
		if next == nil || next == previous || next.canonical == previous.canonical {
			t.Fatalf("%s did not invalidate the compilation", input)
		}
		previous = next
	}

	topo, err := s.topology()
	if err != nil {
		t.Fatal(err)
	}
	exit := topo.MeshLegs()[0].Exit
	hm := map[string]model.HostMeshDetection{
		exit: {NodeID: exit, State: model.HostMeshExisting, Reusable: true, Origin: model.MeshOriginExisting, MeshAddr: "100.96.0.11", Iface: "CloudflareWARP"},
	}
	if err := mesh.SaveHostMesh(s.meshDir(), hm); err != nil {
		t.Fatal(err)
	}
	checkChanged("Mesh reuse")
	snap := s.loadUnlock()
	snap.Services["youtube-premium"] = unlock.State{Preferred: "us", Active: "us-2"}
	if err := s.saveUnlock(snap); err != nil {
		t.Fatal(err)
	}
	checkChanged("unlock decision")
	cs, err := s.credStore()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.RegenerateWSSCert("access", model.WSSReasonCert); err != nil {
		t.Fatal(err)
	}
	checkChanged("WSS certificate")
	if _, err := cs.RegenerateWSSPath("gw-access"); err != nil {
		t.Fatal(err)
	}
	checkChanged("WSS path")
}

func TestLeakcheckInvalidatesCredentialVersions(t *testing.T) {
	s := newTest(t)
	cs, err := s.credStore()
	if err != nil {
		t.Fatal(err)
	}
	socks := socksCreate(t, s, "test proxy", "test-user", "test-password")
	dns, err := cs.CreateDNSAccountCredential("test upstream", "", credentials.DNSAccountInput{Account: "test-first"})
	if err != nil {
		t.Fatal(err)
	}
	topo := defaults.ExternalExample()
	for i := range topo.Nodes {
		if ext := topo.Nodes[i].External; ext != nil {
			ext.CredentialID = socks
		}
	}
	topo.Settings.ExitDNS = &model.ExitDNSUpstream{
		Protocol: "dot", Addresses: []string{"192.0.2.53"}, TLSHostName: "{account}.dns.example.net", AccountCredential: dns.ID,
	}
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	checkLeakcheckPoll(t, s, http.StatusOK)
	initial := s.statusCache.last
	socksRotate(t, s, socks, "rotated-user", "rotated-password")
	checkLeakcheckPoll(t, s, http.StatusOK)
	rotated := s.statusCache.last
	if rotated == initial || rotated.socks[socks].Version != initial.socks[socks].Version+1 {
		t.Fatal("SOCKS rotation did not invalidate the compilation")
	}
	if _, err := cs.RotateDNSAccountCredential(dns.ID, credentials.DNSAccountInput{Account: "test-next"}); err != nil {
		t.Fatal(err)
	}
	checkLeakcheckPoll(t, s, http.StatusOK)
	if next := s.statusCache.last; next == rotated || next.dns[dns.ID] != rotated.dns[dns.ID]+1 {
		t.Fatal("DNS rotation did not invalidate the compilation")
	}
	if err := cs.DeleteDNSAccountCredential(dns.ID, nil); err != nil {
		t.Fatal(err)
	}
	checkLeakcheckPoll(t, s, http.StatusOK)
	if _, ok := s.statusCache.last.dns[dns.ID]; ok {
		t.Fatal("checklist retained a deleted DNS credential version")
	}
}

func TestLeakcheckConcurrentStatusAndTopologyChanges(t *testing.T) {
	s := newTest(t)
	topo := defaults.DualHubExample()
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	first := uncachedLeakcheck(t, s)
	topo.Settings.ClientsIPv6ViaGateway = !topo.Settings.ClientsIPv6ViaGateway
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	second := uncachedLeakcheck(t, s)
	if first.Code != http.StatusOK || second.Code != http.StatusOK || bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("expected two distinct successful checklists")
	}
	h := s.Handler()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				path := "/api/leakcheck"
				if j%2 == 0 {
					path = "/api/status"
				}
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
				if rr.Code != http.StatusOK || (path == "/api/leakcheck" && !bytes.Equal(rr.Body.Bytes(), first.Body.Bytes()) && !bytes.Equal(rr.Body.Bytes(), second.Body.Bytes())) {
					t.Errorf("%s returned a result outside the two input versions: %d", path, rr.Code)
					return
				}
			}
		}()
	}
	for i := 0; i < 6; i++ {
		topo.Settings.ClientsIPv6ViaGateway = !topo.Settings.ClientsIPv6ViaGateway
		if err := s.Store.Save(topo); err != nil {
			t.Error(err)
			break
		}
	}
	wg.Wait()
	checkLeakcheckPoll(t, s, http.StatusOK)
}
