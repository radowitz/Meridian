package pathquality

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type handshakeRunner struct {
	all   string
	fail  bool
	calls []string
}

func (r *handshakeRunner) Run(_ context.Context, prog string, args ...string) (string, error) {
	if prog != "wg" || len(args) != 3 || args[0] != "show" || args[2] != "latest-handshakes" {
		panic("unexpected read")
	}
	r.calls = append(r.calls, args[1])
	if args[1] == "all" {
		if r.fail {
			return r.all, errors.New("bulk failed")
		}
		return r.all, nil
	}
	return "p1 37\np2 20\n", nil
}

const handshakeRows = "unrelated key 1000\nm02 p1 39\nm02 p2 38\nm02w p3 0\nm03 p4 25\nm04 p5 33\n"

var sampleLegs = []LegSample{{Iface: "m02"}, {Iface: "m02w"}, {Iface: "m03"}, {Iface: "m04"}}

func TestHandshakeBatch(t *testing.T) {
	for _, tc := range []struct {
		name, rows string
		fail       bool
		calls      string
		want       [4]int64
	}{
		{"all", handshakeRows, false, "all", [4]int64{39, 0, 25, 33}},
		{"missing-and-malformed", "m02 p1 42\nm02w p3 0\nm03 p4 bad\n", false, "all m03 m04", [4]int64{42, 0, 37, 37}},
		{"failed-partial", handshakeRows, true, "all m02 m02w m03 m04", [4]int64{37, 37, 37, 37}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &handshakeRunner{all: tc.rows, fail: tc.fail}
			got := (Measurer{Run: r}).handshakes(context.Background(), sampleLegs)
			if strings.Join(r.calls, " ") != tc.calls {
				t.Fatalf("calls %v", r.calls)
			}
			for i, l := range sampleLegs {
				if v, ok := got[l.Iface]; !ok || v != tc.want[i] {
					t.Fatalf("%s got %v", l.Iface, got)
				}
			}
		})
	}
}
func BenchmarkHandshakeBatch(b *testing.B) {
	r := &handshakeRunner{all: handshakeRows}
	ms := Measurer{Run: r}
	for i := 0; i < b.N; i++ {
		r.calls = r.calls[:0]
		ms.handshakes(context.Background(), sampleLegs)
	}
	b.ReportMetric(float64(len(r.calls)), "wg/pass")
}
