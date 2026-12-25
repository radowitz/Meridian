package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
	"github.com/radowitz/meridian/internal/ruleset"
	"github.com/radowitz/meridian/internal/sniff"
)

type delayedAdBlockJournal struct {
	SniffRuntime
	SniffJournalRuntime
	ready   chan sniff.JournalQuery
	release chan struct{}
}

func (j delayedAdBlockJournal) SniffJournal(ctx context.Context, q sniff.JournalQuery) (hostexec.SniffJournalAnswer, error) {
	answer, err := j.SniffJournalRuntime.SniffJournal(ctx, q)
	j.ready <- q
	select {
	case <-j.release:
		return answer, err
	case <-ctx.Done():
		return hostexec.SniffJournalAnswer{}, ctx.Err()
	}
}

func TestAdBlockStatsJournal(t *testing.T) {
	s, _ := importServer(t)
	const adRule = "reject-ads"
	const source = "https://raw.githubusercontent.com/dler-io/Rules/main/Clash/Provider/AdBlock.yaml"
	if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
		tp.Settings.Sniff = &model.SniffSettings{Enabled: true, RecordNames: true}
		tp.RuleSets = append(tp.RuleSets, model.RuleSet{ID: "ads", Name: "AdBlock", URL: source, Source: ruleset.SourceURL, Exclude: []string{"DOMAIN,top.example"}})
		tp.Rules = append(tp.Rules, model.Rule{ID: adRule, Enabled: true, MatchType: model.MatchRuleSet, RuleSet: "ads", TargetAction: model.ActionReject})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	decode := func(rr *httptest.ResponseRecorder) adBlockStatsView {
		t.Helper()
		var view adBlockStatsView
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &view) != nil || rr.Header().Get("Cache-Control") != "no-store" || view.Domains == nil || view.Until.Sub(view.Since) != 24*time.Hour {
			t.Fatalf("%d %s, headers %v", rr.Code, rr.Body, rr.Header())
		}
		return view
	}
	const statsURL = "/api/adblock/stats?window=24h"
	get := func() adBlockStatsView {
		return decode(do(s, http.MethodGet, statsURL, nil))
	}
	if view := get(); view.Available || view.Reason == "" {
		t.Fatalf("missing agent: %+v", view)
	}
	for _, q := range []string{"window=1h", "window=24h&window=24h", "rule_id=reject-ads", "window=%ZZ"} {
		if rr := do(s, http.MethodGet, "/api/adblock/stats?"+q, nil); rr.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", q, rr.Code, rr.Body)
		}
	}

	// Exercise the panel route, host client and agent, and forwarder status
	// handler over isolated local Unix sockets, with a real on-disk journal.
	dir, err := os.MkdirTemp("", "ads")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	j, err := sniff.OpenJournal(sniff.JournalConfig{Dir: filepath.Join(dir, "j"), MaxAge: 48 * time.Hour, RecordNames: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.Close)
	serve := func(name string, h http.Handler) (string, *http.Server) {
		t.Helper()
		path := filepath.Join(dir, name)
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h}
		go srv.Serve(l)
		t.Cleanup(func() { _ = srv.Close() })
		return path, srv
	}
	fw := sniff.New(sniff.DefaultConfig())
	fw.Journal = j
	fwSocket, fwHTTP := serve("s.sock", fw.StatusHandler())
	token, tokenFile := strings.Repeat("t", 64), filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := &hostexec.Agent{
		Token: func() (string, error) { return token, nil }, SniffSocketPath: fwSocket,
		ListsDir: dir, DrillStatePath: filepath.Join(dir, "drill"),
	}
	agentSocket, _ := serve("a.sock", agent.Handler())
	client := &hostexec.Client{Socket: agentSocket, TokenFile: tokenFile}
	s.Sniff = client
	if view := get(); !view.Available || view.Total != 0 || view.Reason != "" {
		t.Fatalf("empty journal: %+v", view)
	}

	now := time.Now().UTC()
	at := now.Add(-time.Minute)
	entries := []ordered.Entry{{Kind: ordered.Exact, Value: "top.example"}}
	for range sniff.JournalPageMax + 1 {
		j.Add(sniff.ConnRecord{Start: at, Result: "rejected", RuleID: adRule, By: "name", Name: "top.example"})
	}
	for i := 0; i < 25; i++ {
		name := fmt.Sprintf("ad-%02d.example", i)
		entries = append(entries, ordered.Entry{Kind: ordered.Exact, Value: name})
		j.Add(sniff.ConnRecord{Start: at, Result: "rejected", RuleID: adRule, By: "name", Name: name})
	}
	content := ordered.MarshalEntries(entries)
	if err := s.activateContent("ads", content, "classical", nil, nil, nil, ruleset.SourceURL, source); err != nil {
		t.Fatal(err)
	}
	legacyStatus := s.loadRSStatus()
	legacyStatus["ads"].Subscription = ""
	s.saveRSStatus(legacyStatus)
	for _, r := range []sniff.ConnRecord{
		// A connection that started outside the window but finished within it.
		{Start: now.Add(-25 * time.Hour), DurationMS: (2 * time.Hour).Milliseconds(), Result: "rejected", RuleID: adRule, By: "name", Name: "TOP.Example."},
		{Start: at, Result: "rejected", RuleID: adRule, By: "addr", Name: "address-fallback.example"},
		{Start: at, Result: "rejected", RuleID: adRule, By: "name"},
		{Start: at, Result: "rejected", RuleID: adRule, By: "name", Name: "203.0.113.1"},
		{Start: at, Result: "rejected", RuleID: "parental-control", By: "name", Name: "other-reject.example"},
		{Start: at, Result: "rejected", By: "addr", NameRule: &sniff.NameRule{ID: adRule}},
		{Start: at, Result: "dial_failed", RuleID: adRule, By: "name", Name: "dial-failed.example"},
		{Start: now.Add(-25 * time.Hour), Result: "rejected", RuleID: adRule, By: "name", Name: "old.example"},
		{Start: at, DurationMS: (2 * time.Minute).Milliseconds(), Result: "rejected", RuleID: adRule, By: "name", Name: "future-end.example"},
	} {
		j.Add(r)
	}
	j.Flush()
	view := get()
	const total = sniff.JournalPageMax + 30
	if !view.Available || view.Total != total || view.UniqueDomains != 26 || view.Unattributed != 3 || len(view.Domains) != 20 {
		t.Fatalf("rollup: %+v", view)
	}
	if first := view.Domains[0]; first.Domain != "top.example" || first.Count != sniff.JournalPageMax+2 || !first.LastAt.Equal(at) {
		t.Fatalf("first: %+v", first)
	}
	for i, row := range view.Domains[1:] {
		if row.Count != 1 || row.Domain != fmt.Sprintf("ad-%02d.example", i) {
			t.Fatalf("rank %d: %+v", i+2, row)
		}
	}
	statsQuery := url.Values{
		"from": {view.Since.Format(time.RFC3339Nano)}, "to": {view.Until.Format(time.RFC3339Nano)},
		"result": {sniff.ClassRejected}, "reject_rule_id": {adRule},
	}
	if rr := do(s, http.MethodGet, "/api/sniff/journal?"+statsQuery.Encode(), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("stats parameters on the ordinary journal route: %d %s", rr.Code, rr.Body)
	}

	// A private name rejected while the ID was used by an ordinary rule
	// remains in the historical counts, but it cannot appear in the ranking.
	const private = "000-private.example"
	setRule := func(match model.MatchType, matchValue, ruleSet string) {
		t.Helper()
		if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
			for i := range tp.Rules {
				if tp.Rules[i].ID == adRule {
					tp.Rules[i].MatchType, tp.Rules[i].MatchValue, tp.Rules[i].RuleSet = match, matchValue, ruleSet
				}
			}
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	setRule(model.MatchDomain, private, "")
	j.Add(sniff.ConnRecord{Start: at, Result: "rejected", RuleID: adRule, By: "name", Name: private})
	j.Flush()
	setRule(model.MatchRuleSet, "", "ads")
	view = get()
	if !view.Available || view.Total != total+1 || view.UniqueDomains != 27 || view.Unattributed != 3 || len(view.Domains) != 19 || !strings.Contains(view.Reason, "历史规则 ID") {
		t.Fatalf("reused rule id: %+v", view)
	}
	for _, row := range view.Domains {
		if row.Domain == private {
			t.Fatal("ordinary reject name escaped through the ranking")
		}
	}

	// A different subscription's old cache may remain after changing the
	// URL. Even a private domain present in that file must stay hidden.
	setSource := func(sourceURL string) {
		t.Helper()
		if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
			for i := range tp.RuleSets {
				if tp.RuleSets[i].ID == "ads" {
					tp.RuleSets[i].URL = sourceURL
				}
			}
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	const oldSource = "https://rules.example.org/old.list"
	setSource(oldSource)
	oldContent := ordered.MarshalEntries([]ordered.Entry{{Kind: ordered.Exact, Value: private}})
	if err := s.activateContent("ads", oldContent, "classical", nil, nil, nil, ruleset.SourceURL, oldSource); err != nil {
		t.Fatal(err)
	}
	setSource(source)
	if view := get(); !view.Available || view.Total != total+1 || view.UniqueDomains != 27 || len(view.Domains) != 0 || !strings.Contains(view.Reason, "来源") {
		t.Fatalf("old subscription file: %+v", view)
	}
	if err := s.activateContent("ads", content, "classical", nil, nil, nil, ruleset.SourceURL, source); err != nil {
		t.Fatal(err)
	}

	// Turn names off once the forwarder has already supplied the response.
	// The delayed request must discard old names, as must later requests.
	delayed := delayedAdBlockJournal{SniffRuntime: client, SniffJournalRuntime: client, ready: make(chan sniff.JournalQuery, 1), release: make(chan struct{})}
	s.Sniff = delayed
	responses := make(chan *httptest.ResponseRecorder, 1)
	go func() { responses <- do(s, http.MethodGet, statsURL, nil) }()
	select {
	case q := <-delayed.ready:
		if q.OmitNames {
			t.Error("the in-flight query did not request names")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("journal request did not reach the response barrier")
	}
	if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
		tp.Settings.Sniff.RecordNames = false
		return true, nil
	}); err != nil {
		close(delayed.release)
		t.Fatal(err)
	}
	close(delayed.release)
	select {
	case rr := <-responses:
		view := decode(rr)
		if !view.Available || view.Total != total+1 || view.UniqueDomains != 0 || view.Unattributed != total+1 || len(view.Domains) != 0 || strings.Contains(rr.Body.String(), "top.example") {
			t.Fatalf("in-flight private read: %s", rr.Body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the delayed journal request did not complete")
	}
	s.Sniff = client
	if view := get(); !view.Available || view.Total != total+1 || view.UniqueDomains != 0 || view.Unattributed != total+1 || len(view.Domains) != 0 {
		t.Fatalf("record names disabled: %+v", view)
	}
	if err := fwHTTP.Close(); err != nil {
		t.Fatal(err)
	}
	if view := get(); view.Available || view.Reason == "" || view.Total != 0 {
		t.Fatalf("gateway offline: %+v", view)
	}
}
