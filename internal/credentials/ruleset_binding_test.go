package credentials

import "testing"

func TestRuleSetBindingSurvivesInterruptedPatch(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRuleSetAuth("demo", RuleSetAuthInput{Kind: "bearer", Token: "synthetic"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.BindRuleSetOrigin("demo", "A"); !ok || err != nil {
		t.Fatal(err)
	}
	// Reopen to model a crash on either side of committing the new URL.
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok, err := s.RuleSetAuthForOrigin("demo", "A"); err != nil || !ok || a.Token != "synthetic" {
		t.Fatal("old origin lost access")
	}
	if _, err := s.BindRuleSetOrigin("demo", "B"); err != nil {
		t.Fatal(err)
	}
	if a, ok, err := s.RuleSetAuthForOrigin("demo", "B"); err == nil || ok || a.Token != "" {
		t.Fatal("new origin inherited previous credential")
	}
	if _, err := s.SetRuleSetAuth("demo", RuleSetAuthInput{Kind: "bearer", Token: "replacement"}); err != nil {
		t.Fatal(err)
	}
	if a, ok, err := s.RuleSetAuthForOrigin("demo", "B"); err != nil || !ok || a.Token != "replacement" {
		t.Fatal("replacement unavailable")
	}
}
