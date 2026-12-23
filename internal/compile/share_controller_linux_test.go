package compile

import (
	"os"
	"path/filepath"
	"testing"
)

// Run the compiled shell with an isolated staging area, a real long-lived
// path-step and stubbed network tools. No route or nft mutations on the host.
func TestResidentController(t *testing.T) {
	if os.Getenv("MERIDIAN_NETNS_TEST") != "1" {
		t.Skip("opt-in Linux shell integration")
	}
	for _, tc := range txnCases() {
		t.Run(tc.name, func(t *testing.T) {
			l := tc.lab(t)
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			l.write("config", l.b.File("nodes/gw/etc/meridian/path-quality.json"))
			l.write("decision", tc.decA)
			if err := os.WriteFile(filepath.Join(l.bin, "wg"), []byte("#!/bin/bash\nexit 0\n"), 0755); err != nil {
				t.Fatal(err)
			}
			out, err := l.bash("export MERIDIAN_PATHSTEP_HELPER=1\nPQ_CONFIG=" + l.ctrl + "/config\nbackup=$MERIDIAN_BIN\nMERIDIAN_BIN=" + shQuote(self) + "\n" + `
share_start_controller
pid=$COPROC_PID
share_lock || exit 11
for ((n=0;n<2;n++)); do
 share_candidate || exit 12
 share_exchange "${SH_CANDIDATE##*/}" 8 || exit 13
 [ "$pid" = "$COPROC_PID" ] || exit 14
 [ -s "$SH_CANDIDATE/status" ] && [ -s "$SH_CANDIDATE/state" ] || exit 15
 [ ! -f "$PQ_STATE" ] && [ ! -f "$UP_STATE" ] || exit 16
 [ "${SH_REPLY##*$'\n'}" = end ] || exit 17
 rm -rf "$SH_CANDIDATE"
done
flock -u 8; exec 8>&-
kill -KILL "$pid";wait "$pid" 2>/dev/null || true
MERIDIAN_BIN=$backup
share_step || exit 18
[ -s "$UP_STATE" ] || exit 19
# An unresponsive child must release the shell for the independent fallback.
coproc sleep 20
if share_exchange speed 1; then exit 20; fi
share_step || exit 21
# A legacy binary with no --serve must not be launched every pass.
SH_RETRY_PASS=0; SH_PASS=8
MERIDIAN_BIN=/bin/false
share_start_controller
wait "${COPROC_PID:-}" 2>/dev/null || true
SH_PASS=9
share_start_controller
[ "$SH_RETRY_PASS" = 68 ] || exit 22
`)
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}
