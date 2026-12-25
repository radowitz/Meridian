package api

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func setSyntheticRuleSetAuth(t *testing.T, s *Server, id string) {
	t.Helper()
	rr := do(s, http.MethodPut, "/api/rule-sets/"+id+"/auth", []byte(`{"kind":"bearer","token":"fake-old-token"}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("set synthetic auth: %d %s", rr.Code, rr.Body)
	}
}

func TestRuleSetImportAuthOrigin(t *testing.T) {
	s, _, _ := authServer(t)
	addRuleSets(t, s, "private", "public")
	setSyntheticRuleSetAuth(t, s, "private")
	doc := fetchDoc(t, s)
	sets := doc["rule_sets"].([]any)
	sets[0].(map[string]any)["url"] = "https://rules.example.org/new-path.list"
	sets[1].(map[string]any)["url"] = "https://new.example/public.list"
	expectSaved(t, s, doc, "?import=1")
	refuse := func(query string) {
		t.Helper()
		before := storedRaw(t, s)
		rr := putDoc(s, doc, query)
		if rr.Code != http.StatusConflict || strings.Contains(rr.Body.String(), "fake-old-token") {
			t.Fatalf("unsafe import: %d", rr.Code)
		}
		if storedRaw(t, s) != before {
			t.Fatal("refused import persisted")
		}
	}
	sets[0].(map[string]any)["url"] = "https://another.example/private.list"
	refuse("?import=1")
	refuse("?import=1&draft=1")
	if a, err := s.ruleSetAuth("private"); err != nil || a == nil || a.Token != "fake-old-token" {
		t.Fatal("refused import changed credential")
	}
	// Importing a document without the ID must not let a subsequent
	// import claim the detached credential under a new origin.
	doc["rule_sets"] = sets[1:]
	expectSaved(t, s, doc, "?import=1")
	doc["rule_sets"] = sets
	refuse("?import=1")
}

func TestRuleSetBulkQueuedAuthOrigin(t *testing.T) {
	s, f, _ := authServer(t)
	ids := []string{"a", "b", "c", "d", "queued"}
	addRuleSets(t, s, ids...)
	setSyntheticRuleSetAuth(t, s, "queued")
	const newURL = "https://replacement.example/new.list"
	for _, id := range ids {
		f.body["https://rules.example.org/"+id+".list"] = "DOMAIN,old.example\n"
	}
	f.body[newURL] = "DOMAIN,new.example\n"
	// Occupy the whole worker pool before changing the last definition.
	started := make(chan struct{}, len(ids)+1)
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	defer release()
	opts := make(chan RuleSetFetchOptions, len(ids)+1)
	s.RuleSetFetch = func(o RuleSetFetchOptions) RuleSetFetcher {
		opts <- o
		started <- struct{}{}
		<-gate
		return f
	}
	rr := do(s, http.MethodPost, "/api/rule-sets/update-all", nil)
	if rr.Code != http.StatusAccepted {
		t.Fatal(rr.Body.String())
	}
	for range rsBulkConcurrency {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("bulk queue did not fill")
		}
	}
	patch := fmt.Sprintf(`{"url":%q,"auth":{"kind":"bearer","token":"fake-replacement-token"}}`, newURL)
	rr = do(s, http.MethodPatch, "/api/rule-sets/queued", []byte(patch))
	release()
	if rr.Code != http.StatusOK {
		t.Fatalf("change subscription: %d %s", rr.Code, rr.Body)
	}
	deadline := time.Now().Add(10 * time.Second)
	for s.bulkSnapshot().State != "done" {
		if time.Now().After(deadline) {
			t.Fatal("bulk job did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for len(opts) > 0 {
		if o := <-opts; o.Auth != nil {
			t.Errorf("queued download received a credential bound to %q", o.AuthOrigin)
		}
	}
	tp, _ := s.topology()
	rs, ok := tp.RuleSetByID("queued")
	if !ok || rs.URL != newURL || !s.startFetch(tp, rs, true, false) {
		t.Fatal("retry of replacement subscription failed")
	}
	select {
	case o := <-opts:
		if o.Auth == nil || o.Auth.Token != "fake-replacement-token" || o.AuthOrigin != "https://replacement.example" {
			t.Fatal("replacement did not receive its own credential")
		}
	default:
		t.Fatal("retry never reached downloader")
	}
}

func TestRuleSetPatchAuthOriginFailure(t *testing.T) {
	s, _, _ := authServer(t)
	addRuleSets(t, s, "private")
	setSyntheticRuleSetAuth(t, s, "private")
	const target = "/api/rule-sets/private"
	const change = `{"url":"https://other.example/next.list"}`
	checkOriginal := func() {
		t.Helper()
		tp, err := s.topology()
		if err != nil || len(tp.RuleSets) != 1 || tp.RuleSets[0].URL != "https://rules.example.org/private.list" {
			t.Fatalf("failed edit changed original: %v", err)
		}
		o, err := s.fetchOptions(tp, "private", tp.RuleSets[0].URL, false)
		if err != nil || o.Auth == nil || o.Auth.Token != "fake-old-token" || o.AuthOrigin != "https://rules.example.org" {
			t.Fatal("old credential lost after failed edit")
		}
	}
	rr := do(s, http.MethodPatch, target, []byte(`{"url":"https://other.example/next.list","interval_sec":1}`))
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("validation: %d %s", rr.Code, rr.Body)
	}
	checkOriginal()

	restore := breakCredIndex(t, s)
	rr = do(s, http.MethodPatch, target, []byte(change))
	restore()
	if rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), "fake-old-token") {
		t.Fatalf("credential removal failure: %d", rr.Code)
	}
	checkOriginal()
	if rr = do(s, http.MethodPatch, target, []byte(change)); rr.Code != http.StatusOK || s.ruleSetAuthView("private") != nil {
		t.Fatalf("retry: %d %s", rr.Code, rr.Body)
	}
}
