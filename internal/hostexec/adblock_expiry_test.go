package hostexec

import (
	"github.com/radowitz/meridian/internal/ordered"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExclusionExpiryRestoredAndRetried(t *testing.T) {
	path := filepath.Join(t.TempDir(), "order.conf")
	now := time.Now().UTC()
	var set ordered.ManifestSet
	set.Name = "r3"
	set.AddRuleSet("ads", []ordered.Entry{ordered.Until(ordered.Entry{Kind: ordered.Exact, Value: "a.example"}, now)})
	old := ordered.Manifest{Sets: []ordered.ManifestSet{set}}
	install := func(m ordered.Manifest) {
		if err := os.WriteFile(path+".new", []byte(m.Render()), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	var w expiryWatch
	calls := 0
	run := func(sec int64) bool {
		calls++
		if sec != now.Unix() {
			t.Fatal(sec)
		}
		return calls > 1
	}
	install(old)
	w.tick(path, now.Add(-time.Second), run)
	if calls != 0 {
		t.Fatal("early")
	}
	for i := 0; i < 4; i++ {
		w.tick(path, now, run)
	}
	if calls != 2 {
		t.Fatalf("got %d refresh attempts", calls)
	}
	install(ordered.Manifest{})
	w.tick(path, now, run)
	install(old)
	w.tick(path, now.Add(time.Hour), run)
	if calls != 3 {
		t.Fatal("rollback did not trigger a refresh")
	}
}
