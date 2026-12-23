package lists

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/ordered"
)

type testDownload func(context.Context, string) ([]byte, error)

func (fn testDownload) Get(ctx context.Context, url string) ([]byte, error) { return fn(ctx, url) }

func TestChnrouteIndependentSources(t *testing.T) {
	const (
		d4 = "https://cdn.jsdelivr.net/gh/misakaio/chnroutes2@master/chnroutes.txt"
		d6 = "https://cdn.jsdelivr.net/gh/mayaxcn/china-ip-list@master/chnroute_v6.txt"
		o4 = "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt"
		o6 = "https://raw.githubusercontent.com/mayaxcn/china-ip-list/master/chnroute_v6.txt"
	)
	env, err := WithEnv(Order(PolicyAutomatic), func(k string) string {
		if k == EnvChnrouteBase {
			return "http://mirror.lan/ip/"
		}
		return ""
	})
	if err != nil || env[0].Chnroute4URL != "http://mirror.lan/ip/china.txt" || env[0].Chnroute6URL != "http://mirror.lan/ip/china6.txt" || env[0].GeositeBase != Domestic.GeositeBase || env[1] != Overseas {
		t.Fatalf("env %v %v", env, err)
	}
	for _, failed := range []string{d4, d6} {
		var got []string
		u := Updater{Dir: t.TempDir(), LoadNFT: func(context.Context, string) error { return nil }, Get: testDownload(func(_ context.Context, url string) ([]byte, error) {
			got = append(got, url)
			if url == failed {
				return []byte("10.0.0.0/8\n"), nil
			}
			switch url {
			case d4, o4:
				return []byte("# IPv4\n1.0.0.0/10\n" + chinaFixture(true, 1000, 0)), nil
			case d6, o6:
				return []byte("# IPv6\n2408::/20\n" + chinaFixture(false, 300, 0)), nil
			}
			return nil, errors.New("unknown source")
		})}
		rep := u.Run(context.Background(), Request{Policy: PolicyAutomatic, Chnroute: true})
		want := []string{d4, d6, o6}
		v4, v6 := d4, o6
		if failed == d4 {
			want = []string{d4, o4, d6}
			v4, v6 = o4, d6
		}
		if !rep.OK || !slices.Equal(got, want) || result(rep, "chnroute4").URL != v4 || result(rep, "chnroute6").URL != v6 {
			t.Fatalf("downloads %v, report %+v", got, rep)
		}
	}
}

func TestShrinkEligibility(t *testing.T) {
	const msg = "only 1302 entries where the published list has 3444: refusing a shrink by more than half"
	a := Attempt{Source: SourceDomestic, URL: Domestic.Chnroute6URL, Error: msg}
	l := ListResult{List: "chnroute6", Kind: KindChnroute, Current: &Published{Count: 3444}, Kept: true, Error: msg, Attempts: []Attempt{a}}
	for name, change := range map[string]func(*ListResult){
		"published":    func(l *ListResult) { l.Updated = true },
		"missing":      func(l *ListResult) { l.Current = nil },
		"not kept":     func(l *ListResult) { l.Kept = false },
		"wrong count":  func(l *ListResult) { l.Current = &Published{Count: 3455} },
		"wrong list":   func(l *ListResult) { l.List = "keyword:example" },
		"wrong source": func(l *ListResult) { l.Attempts[0].Source = "automatic" },
		"row only":     func(l *ListResult) { l.Attempts[0].Error = "timeout" },
		"prefix":       func(l *ListResult) { l.Attempts[0].Error = "failed: " + msg },
		"suffix":       func(l *ListResult) { l.Attempts[0].Error += "!" },
		"successful":   func(l *ListResult) { l.Attempts[0].OK = true },
	} {
		bad := l
		bad.Attempts = []Attempt{a}
		change(&bad)
		bad.Attempts[0].Shrink = &Shrink{3444, 1302}
		r := Report{Lists: []ListResult{l, bad}}.WithShrinks()
		if r.Lists[0].Attempts[0].Shrink == nil || r.Lists[1].Attempts[0].Shrink != nil || l.Attempts[0].Shrink != nil || bad.Attempts[0].Shrink == nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestForceChnroute(t *testing.T) {
	for _, mode := range []string{"ok", "legacy", "different content", "different count", "old URL", "timeout", "reserved", "minimum", "baseline", "under lock", "nft rejected", "wrong source"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			var hits, batches []string
			v6 := chinaFixture(false, 3444, 0)
			u := Updater{Dir: t.TempDir(), Get: testDownload(func(ctx context.Context, url string) ([]byte, error) {
				hits = append(hits, url)
				if url == Domestic.Chnroute4URL {
					return []byte(chinaFixture(true, 1000, 0)), nil
				}
				if url == Domestic.Chnroute6URL {
					return []byte(v6), nil
				}
				return nil, errors.New("unexpected download")
			}), LoadNFT: func(_ context.Context, path string) error { batches = append(batches, read(t, path)); return nil }}
			req := Request{Policy: PolicyDomestic, Chnroute: true}
			if rep := u.Run(ctx, req); !rep.OK {
				t.Fatal(rep)
			}
			v6 = chinaFixture(false, 1302, 0)
			rep := u.Run(ctx, req)
			f, ok := rep.WithShrinks().Confirmation(ForceShrink{List: "chnroute6", Source: SourceDomestic, Shrink: Shrink{3444, 1302}})
			if !ok || !rep.Partial || result(rep, "chnroute6").Updated {
				t.Fatalf("normal update %+v", rep)
			}
			req.Force = &f
			saved := read(t, SavedBatchPath(u.Dir))
			path := filepath.Join(u.stateDir(), "china6.txt")
			old := read(t, path)
			hits, batches = nil, nil
			after := 0
			u.AfterPublish = func(context.Context, *Report) { after++ }
			switch mode {
			case "legacy":
				st, err := ReadStatus(u.Dir)
				if err != nil {
					t.Fatal(err)
				}
				if err := u.writeStatus(storedStatus{Status: st}); err != nil {
					t.Fatal(err)
				}
			case "different content":
				v6 = chinaFixture(false, 1302, 1)
			case "different count":
				v6 = chinaFixture(false, 3000, 0)
			case "old URL":
				u.Sources = func(Policy) ([]Source, error) {
					s := Domestic
					s.Chnroute6URL = "https://mirror.invalid/china6.txt"
					return []Source{s}, nil
				}
			case "timeout":
				u.SourceTimeout = time.Millisecond
				u.Get = testDownload(func(ctx context.Context, _ string) ([]byte, error) { <-ctx.Done(); return []byte(v6), nil })
			case "reserved":
				v6 = "fc00::/32\n" + chinaFixture(false, 1301, 0)
			case "minimum":
				v6 = chinaFixture(false, 299, 0)
			case "baseline", "under lock":
				old = chinaFixture(false, 3444, 1)
				change := func() {
					if err := os.WriteFile(path, []byte(old), 0644); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "baseline" {
					change()
				} else {
					u.Lock = func(context.Context) (func(), error) { change(); return func() {}, nil }
				}
			case "nft rejected":
				u.LoadNFT = func(context.Context, string) error { return errors.New("reject") }
			case "wrong source":
				req.Policy = PolicyOverseas
				f.Source = SourceOverseas
			}
			rep = u.Run(ctx, req)
			if mode != "ok" && mode != "legacy" {
				if rep.Error == "" || rep.OK || after != 0 || len(batches) != 0 || read(t, path) != old || read(t, SavedBatchPath(u.Dir)) != saved || result(rep, "chnroute6").Forced {
					t.Fatalf("published %+v", rep)
				}
				if (mode == "old URL" || mode == "wrong source") && (len(hits) > 0 || !strings.Contains(rep.Error, "正常更新")) {
					t.Fatalf("%v %+v", hits, rep)
				}
				if mode == "minimum" && !strings.Contains(rep.Error, "at least 300") || mode == "reserved" && !strings.Contains(rep.Error, "reserved") || mode == "timeout" && !strings.Contains(rep.Error, "超时") {
					t.Fatal(rep.Error)
				}
				return
			}
			if !rep.OK || !rep.ChnrouteChanged || len(rep.Lists) != 1 || !rep.Lists[0].Forced || after != 1 || !slices.Equal(hits, []string{Domestic.Chnroute6URL}) || len(batches) != 1 || strings.Contains(batches[0], "chnroute\n") || !strings.Contains(batches[0], "chnroute6\n") || read(t, path) != v6 {
				t.Fatalf("force %+v %v", rep, hits)
			}
			if batch := read(t, SavedBatchPath(u.Dir)); !strings.Contains(batch, "chnroute\n") || !strings.Contains(batch, batches[0]) {
				t.Fatal("reload copy")
			}
			if replay := u.Run(ctx, req); replay.OK || len(hits) != 1 || len(batches) != 1 {
				t.Fatal("replayed")
			}
		})
	}
}

func TestForceGeosite(t *testing.T) {
	for _, fail := range []bool{true, false} {
		var body strings.Builder
		for i := 0; i < 250; i++ {
			fmt.Fprintf(&body, "old%d.test\n", i)
		}
		var hits []string
		u := Updater{Dir: t.TempDir(), Get: testDownload(func(_ context.Context, url string) ([]byte, error) {
			hits = append(hits, url)
			return []byte(body.String()), nil
		})}
		ctx := context.Background()
		req := Request{Policy: PolicyOverseas, Geosite: []string{"cn"}}
		if !u.Run(ctx, req).OK {
			t.Fatal("initial")
		}
		body.Reset()
		body.WriteString("fresh.test\n")
		rep := u.Run(ctx, req)
		f, ok := rep.WithShrinks().Confirmation(ForceShrink{List: "geosite:cn", Source: SourceOverseas, Shrink: Shrink{250, 1}})
		if !ok {
			t.Fatal(rep)
		}
		hits = nil
		req.Keywords = []Keyword{{ID: "kw", Value: "fresh"}}
		req.Force = &f
		u.Manifest = filepath.Join(u.Dir, "order.conf")
		if err := os.WriteFile(u.Manifest, []byte(ordered.ManifestHeader+"\nset r0\ngeosite cn\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if fail {
			body.WriteString("bad line\n")
		}
		rep = u.Run(ctx, req)
		if !slices.Equal(hits, []string{Overseas.GeositeBase + "/cn"}) {
			t.Fatal(hits)
		}
		kw, rule := filepath.Join(u.kwDir(), "kw.txt"), filepath.Join(u.Dir, OrderedSubdir, "r0.txt")
		if fail {
			if rep.OK || rep.Error == "" || len(rep.Lists) != 1 || rep.DNSChanged || u.baseline("geosite:cn").count != 250 {
				t.Fatal(rep)
			}
			for _, p := range []string{kw, rule} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatal(p)
				}
			}
		} else if !rep.OK || !rep.DNSChanged || !rep.Lists[0].Forced || result(rep, "rules").Forced || read(t, kw) != "fresh.test\n" || read(t, rule) != "fresh.test\n" {
			t.Fatal(rep)
		}
	}
}
