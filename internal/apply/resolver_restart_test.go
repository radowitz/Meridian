package apply

import (
	"testing"

	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
)

// A saved rule change that leaves smartdns.conf byte-identical still changes
// which names each rule's domain-set holds: SmartDNS reads those only at
// start, so the install must restart it. Checked on the real compiled files.
func TestResolverRestartOnRuleManifestChange(t *testing.T) {
	build := func(mt model.MatchType, value string) Manifest {
		t.Helper()
		topo := defaults.Example()
		topo.RulesOrdered = true
		topo.Rules = []model.Rule{{ID: "manual-x", Name: "x", Manual: true, Enabled: true,
			MatchType: mt, MatchValue: value, TargetAction: model.ActionDirect}}
		b, err := compile.Compile(topo)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		for _, p := range resolverFiles {
			if files[p] = b.File("nodes/gw/" + p); files[p] == "" {
				t.Fatalf("%s is not compiled", p)
			}
		}
		m := Manifest{DNS: true}
		for p, body := range files {
			m.Files = append(m.Files, ManagedFile{Path: p, SHA256: body})
		}
		return m
	}
	base := build(model.MatchDomain, "c1.example.com")
	same := func(a, b Manifest, p string) bool {
		x, _ := a.fileHash(p)
		y, _ := b.fileHash(p)
		return x == y
	}
	for name, to := range map[string]Manifest{
		"match type": build(model.MatchKeyword, "c1.example.com"),
		"name":       build(model.MatchDomain, "c2.example.com"),
	} {
		if !same(base, to, compile.RuleDNSFile) {
			t.Errorf("%s: smartdns.conf changes too, so this no longer tests the manifest", name)
		}
		if !resolverRestart(base, to) {
			t.Errorf("%s changed: the resolver would keep the old list", name)
		}
	}
	if resolverRestart(base, build(model.MatchDomain, "c1.example.com")) {
		t.Error("restart without a change")
	}
	if !resolverRestart(Manifest{}, base) {
		t.Error("no restart on the first install")
	}
	off := base
	off.DNS = false
	if resolverRestart(Manifest{}, off) {
		t.Error("restart without a managed resolver")
	}
}
