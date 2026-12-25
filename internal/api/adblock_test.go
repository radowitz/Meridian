package api

import (
	"context"
	"encoding/json"
	"github.com/radowitz/meridian/internal/lists"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
	"github.com/radowitz/meridian/internal/ruleset"
)

func adTestServer(t *testing.T) *Server {
	t.Helper()
	s, _, _ := installTest(t)
	dir := t.TempDir()
	s.RuleSetDir = filepath.Join(dir, lists.RuleSetSubdir)
	s.Host = ruleSetInstallTestHost{&lists.Updater{Dir: dir, Manifest: filepath.Join(s.HostRoot, lists.ManifestPath), LoadNFT: func(context.Context, string) error { return nil }}}
	s.HostPreflight = &fakeHostPreflight{}
	tp, err := s.topology()
	if err != nil {
		t.Fatal(err)
	}
	tp.RuleSets = []model.RuleSet{{ID: "ads", Name: "AdBlock", URL: "https://mirror.example/https://raw.githubusercontent.com/dler-io/Rules/refs/heads/main/Clash/Provider/AdBlock.yaml", Exclude: []string{"DOMAIN,old.example"}}}
	tp.Rules = append(tp.Rules, model.Rule{ID: "block-test", Name: "Ads", Enabled: true, MatchType: model.MatchRuleSet, RuleSet: "ads", TargetAction: model.ActionReject, Manual: true})
	if err := s.Store.Save(tp); err != nil {
		t.Fatal(err)
	}
	if err := s.activateContent("ads", []byte("suffix alphawebzzz.com\nexact cm.bilibili.com\nexact data.bilibili.com\nexact dataflow.biliapi.com\nsuffix video.example\nexact sub.video.example\nexact old.example\nexact tracker.example\ncidr 192.0.2.0/24\n"), "text", nil, nil, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	s.rulesAuto.gap = time.Nanosecond
	opInstall(t, s)
	return s
}

func TestAdBlockLifecycle(t *testing.T) {
	s := adTestServer(t)
	post := func(body string, code int) string {
		t.Helper()
		rr := do(s, http.MethodPost, "/api/adblock", []byte(`{"rule_set_id":"ads",`+body+"}"))
		if rr.Code != code {
			t.Fatalf("%s: %d %s", body, rr.Code, rr.Body)
		}
		return rr.Body.String()
	}
	check := func(pcdn bool, n int) {
		t.Helper()
		rr := do(s, http.MethodGet, "/api/adblock", nil)
		// Require both the committed manifest and the resolver receipt.
		tp, _ := s.topology()
		if !s.adBlockSynced(tp) {
			t.Fatal("static installation is stale")
		}
		var v struct {
			Available  bool
			Enabled    bool `json:"pcdn_enabled"`
			Count      int  `json:"pcdn_count"`
			Pending    bool `json:"apply_pending"`
			Exceptions []model.AdBlockException
		}
		if json.Unmarshal(rr.Body.Bytes(), &v) != nil || !v.Available || v.Pending || v.Enabled != pcdn || v.Count != 1 || len(v.Exceptions) != n {
			t.Fatalf("GET %s", rr.Body)
		}
	}
	check(true, 0)
	post(`"action":"pcdn","enabled":false`, 200)
	check(false, 0)
	tp, _ := s.topology()
	es, _ := s.activeEntries("ads")
	active := ordered.ApplyExclusions(es, compile.RuleSetExclusions(tp, "ads")).Entries
	if len(active) != 7 || active[0].Value != "cm.bilibili.com" || active[2].Value != "dataflow.biliapi.com" {
		t.Fatalf("effective: %v", active)
	}
	if !strings.Contains(post(`"action":"preview","domain":"Sub.Video.Example."`, 200), `"domain":"video.example"`) {
		t.Fatal("wrong scope")
	}
	post(`"action":"allow","domain":"sub.video.example","scope":"exact","ttl_seconds":0`, 409)
	post(`"action":"allow","domain":"example","scope":"suffix","ttl_seconds":0`, 409)
	post(`"action":"allow","domain":"video.example","scope":"suffix"`, 400)
	post(`"action":"preview","domain":"192.0.2.23"`, 422)
	post(`"action":"allow","domain":"video.example","scope":"suffix","ttl_seconds":0`, 200)
	check(false, 1)
	post(`"action":"allow","domain":"tracker.example","scope":"exact","ttl_seconds":900`, 200)
	check(false, 2)
	now := time.Now().UTC().Add(time.Minute * 16)
	s.clock = func() time.Time { return now }
	s.expireAdBlock()
	check(false, 1)
	s.expireAdBlock()
	post(`"action":"revoke","domain":"video.example"`, 200)
	post(`"action":"pcdn","enabled":true`, 200)
	check(true, 0)
	tp, _ = s.topology()
	if ex := compile.RuleSetExclusions(tp, "ads"); len(ex) != 1 || ex[0].Value != "old.example" {
		t.Fatalf("manual exclusions: %v", ex)
	}
	if len(ruleset.AdBlockExclusions(&model.AdBlockPolicy{SkipPCDN: true})) != 42 {
		t.Fatal("review Dler section")
	}
}

func TestAdBlockExpiryRetry(t *testing.T) {
	s := adTestServer(t)
	rr := do(s, "POST", "/api/adblock", []byte(`{"rule_set_id":"ads","action":"allow","domain":"tracker.example","scope":"exact","ttl_seconds":900}`))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"applied"`) {
		t.Fatal(rr.Body)
	}
	now := time.Now().UTC().Add(time.Hour)
	s.clock = func() time.Time { return now }
	hp := s.HostPreflight
	s.HostPreflight = nil
	s.expireAdBlock()
	tp, _ := s.topology()
	if s.adBlockSynced(tp) || !tp.RuleSets[0].AdBlock.Exceptions[0].Retiring {
		t.Fatal("failed expiry not pending")
	}
	s.HostPreflight = hp
	s.expireAdBlock()
	s.expireAdBlock()
	tp, _ = s.topology()
	if !s.adBlockSynced(tp) || len(tp.RuleSets[0].AdBlock.Exceptions) != 0 {
		t.Fatal("retry did not settle")
	}
}

func TestAdBlockRevokeFailureVisible(t *testing.T) {
	s := adTestServer(t)
	rr := do(s, "POST", "/api/adblock", []byte(`{"rule_set_id":"ads","action":"allow","domain":"tracker.example","scope":"exact","ttl_seconds":900}`))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"applied"`) {
		t.Fatal(rr.Body)
	}
	hp := s.HostPreflight
	s.HostPreflight = nil
	rr = do(s, "POST", "/api/adblock", []byte(`{"rule_set_id":"ads","action":"revoke","domain":"tracker.example","scope":"exact"}`))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"apply_required":true`) {
		t.Fatal(rr.Body)
	}
	rr = do(s, "GET", "/api/adblock", nil)
	if !strings.Contains(rr.Body.String(), `"retiring":true`) || !strings.Contains(rr.Body.String(), `"tracker.example"`) {
		t.Fatal(rr.Body)
	}
	s.HostPreflight = hp
	s.expireAdBlock()
	s.expireAdBlock()
	tp, _ := s.topology()
	if !s.adBlockSynced(tp) || len(tp.RuleSets[0].AdBlock.Exceptions) != 0 {
		t.Fatal("revocation was not retried")
	}
}

func TestAdBlockMissingReceiptKeepsRevocation(t *testing.T) {
	s := adTestServer(t)
	for _, body := range []string{`{"rule_set_id":"ads","action":"allow","domain":"tracker.example","scope":"exact","ttl_seconds":0}`, `{"rule_set_id":"ads","action":"revoke","domain":"tracker.example"}`} {
		rr := do(s, "POST", "/api/adblock", []byte(body))
		if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"applied"`) {
			t.Fatal(rr.Body)
		}
	}
	s.updateRSStatus("ads", func(st *RuleSetStatus) { st.AppliedManifest = "" })
	s.expireAdBlock()
	rr := do(s, "GET", "/api/adblock", nil)
	if !strings.Contains(rr.Body.String(), `"retiring":true`) || !strings.Contains(rr.Body.String(), `"apply_pending":true`) {
		t.Fatal(rr.Body)
	}
}
