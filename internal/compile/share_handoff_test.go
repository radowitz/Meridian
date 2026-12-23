package compile

import (
	"os"
	"path/filepath"
	"testing"
)

// A healthy readback keeps the same snapshot through both handoffs.
// The fallback must count consecutive passes only within its own run.
func TestShareGoHandoffRestartsFailureWindow(t *testing.T) {
	c := txnCases()[0]
	l := c.lab(t)
	l.write("decision", c.decA)
	l.write("up-m04", "")
	out, err := l.bash("LOG=" + l.ctrl + "/read.log\nctrl=" + l.ctrl + "\n" + shareReadback + `
share_step || exit 10
read -r first < "$SH_TXN/current"
mv "$ctrl/decision" "$ctrl/saved"
share_step && share_step || exit 11
[ "${fb_fails[*]}" = "2 2" ] || exit 12
mv "$ctrl/saved" "$ctrl/decision"
for ((step=0;step<12;step++)); do share_step || exit 13; done
read -r current < "$SH_TXN/current"
[ "$first" = "$current" ] || { echo "unexpected reapply"; exit 14; }
mv "$ctrl/decision" "$ctrl/saved"
share_step || exit 15
echo "first fallback path=$fb_up fails=${fb_fails[*]}"
[ "$fb_up" = main ] && [ "${fb_fails[*]}" = "1 1" ] || exit 16
share_step && [ "$fb_up" = main ] || exit 17
share_step && [ "$fb_up" = backup ] || exit 18
`)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// After an unchanged shell pass, compensation must restore the shell
// snapshot without the previous Go controller's measurement history.
func TestShareShellHandoffClearsRollbackState(t *testing.T) {
	c := txnCases()[0]
	l := c.lab(t)
	// Supply the state file that the normal lab controller stub omits.
	l.prog += `
timeout() {
  command timeout "$@" || return $?
  if [ "$3" = path-step ]; then echo saved-go-state > "$SH_CANDIDATE/state"; fi
}
`
	r := txnRun{t: t, l: l, c: c}
	l.write("decision", c.decA)
	if rc := r.step(); rc != 0 {
		t.Fatalf("go rc=%d", rc)
	}
	generation := r.file("pathq/switch/current")
	state := "pathq/switch/" + generation + "/state"
	if r.file(state) != "saved-go-state" || r.file("pathq/state.json") != "saved-go-state" {
		t.Fatal("Go state not staged")
	}
	if err := os.Remove(filepath.Join(l.ctrl, "decision")); err != nil {
		t.Fatal(err)
	}
	l.write("up-m02", "")
	l.write("up-m03", "")
	// If invalidating the rollback copy fails, do not announce a handoff.
	out, err := l.bash(`
read -r gen < "$SH_TXN/current"
rm() {
  [ "${*: -1}" != "$SH_TXN/$gen/state" ] || return 1
  command rm "$@"
}
share_step
[ "$?" = 4 ]
`)
	if err != nil || r.field("controller") != "go" || r.file(state) != "saved-go-state" || r.file("pathq/state.json") != "saved-go-state" {
		t.Fatalf("failed cleanup changed the committed state: %v\n%s\n%s", err, out, r.status())
	}
	if rc := r.step(); rc != 0 || r.field("controller") != "shell" || r.file("pathq/switch/current") != generation {
		t.Fatalf("shell rc=%d\n%s", rc, r.status())
	}
	if r.exists(state) || r.exists("pathq/state.json") {
		t.Errorf("stale state after shell pass: snapshot=%q live=%q", r.file(state), r.file("pathq/state.json"))
	}
	before := r.snapshot()
	l.write("decision", c.decB)
	r.arm(2, false)
	if rc := r.step(); rc != 3 {
		t.Fatalf("switch rc=%d", rc)
	}
	r.heldOnA(before)
	if r.field("controller") != "shell" || r.exists("pathq/state.json") {
		t.Fatalf("compensation restored stale state: %q\n%s", r.file("pathq/state.json"), r.status())
	}
}

// With no reachable backup, the evicted last main relay still gets all
// buckets. The unchanged map cannot tell us whether it is in or out.
func TestShareGoHandoffRestoresGroupMembership(t *testing.T) {
	c := txnCases()[1]
	l := c.lab(t)
	l.write("decision", c.decA)
	out, err := l.bash("ctrl=" + l.ctrl + "\n" + `
share_step || exit 10
read -r first < "$SH_TXN/current"
mv "$ctrl/decision" "$ctrl/saved"
share_step && share_step && share_step || exit 11
[ "${fb_in[*]}" = "0 0 0" ] || exit 12
touch "$ctrl/up-m05" "$ctrl/up-m06"
share_step || exit 13
[ "${fb_goods[*]}" = "1 1 0" ] || exit 14
mv "$ctrl/saved" "$ctrl/decision"
share_step || exit 15
read -r current < "$SH_TXN/current"
echo "members=${fb_in[*]} goods=${fb_goods[*]}"
[ "$first" = "$current" ] && [ "${fb_in[*]}" = "1 0 0" ] && [ "${fb_goods[*]}" = "0 0 0" ]
`)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestShareFailedGoHandoffKeepsFailureWindow(t *testing.T) {
	c := txnCases()[0]
	l := c.lab(t)
	l.write("decision", c.decA)
	l.write("next", c.decB)
	l.write("up-m04", "")
	out, err := l.bash("ctrl=" + l.ctrl + "\n" + faultPrelude(l) + `
share_step || exit 10
mv "$ctrl/decision" "$ctrl/saved"
share_step && share_step || exit 11
mv "$ctrl/next" "$ctrl/decision"
touch "$ctrl/nft-once"
share_step
[ "$?" = 2 ] && [ "$fb_up" = main ] && [ "${fb_fails[*]}" = "2 2" ] || exit 12
mv "$ctrl/decision" "$ctrl/next"
echo 1700000040 > "$ctrl/now"
share_step && [ "$fb_up" = backup ]
`)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
