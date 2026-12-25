package ordered

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestAdBlockExclusionWireFormats(t *testing.T) {
	now := time.Now()
	for _, kind := range []Kind{Exact, Suffix} {
		temporary := Entry{Kind: kind, Value: "tracker.example"}
		before, after := now.Add(-time.Hour), now.Add(time.Hour)
		for _, end := range []time.Time{before, after} {
			// A new ad below a PCDN domain is still an independent entry.
			pc := Entry{Kind: OnlySuffix, Value: "node.example"}
			child := Entry{Kind: Exact, Value: "ads.node.example"}
			childSuffix := Entry{Kind: Suffix, Value: "stats.node.example"}
			src := Source{Kind: SrcRuleSet, Value: "ad-list", Exclude: []Entry{pc, Until(temporary, end)}}
			m := Manifest{Sets: []ManifestSet{{Name: "r1", Srcs: []Source{src}}}}
			parsed, err := ParseManifest([]byte(m.Render()))
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(src)
			if err != nil {
				t.Fatal(err)
			}
			var snapshot Source
			if err := json.Unmarshal(b, &snapshot); err != nil {
				t.Fatal(err)
			}
			if _, err := UnmarshalEntries(MarshalEntries(src.Exclude)); err == nil {
				t.Fatal("download accepted internal kinds")
			}
			for _, wire := range []Source{parsed.Sets[0].Srcs[0], snapshot} {
				input := []Entry{{Kind: Suffix, Value: pc.Value}, child, childSuffix, temporary}
				got := ApplyExclusions(input, wire.Exclude)
				want := []Entry{child, childSuffix}
				if end.Before(now) {
					want = append(want, temporary)
				}
				if !reflect.DeepEqual(got.Entries, want) {
					t.Fatalf("%v => %v want %v", wire, got.Entries, want)
				}
			}
		}
	}
}
