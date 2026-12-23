package compile

import (
	"strings"
	"testing"
)

// Synthetic iproute2/nft listings for txnCases()[0]. Reads are independent
// of the writer: a wrong decision must not become its own baseline.
const shareReadback = `
fault=""
# Keep the synthetic kernel in this shell. Count the timeout wrapper, too.
timeout() {
  echo timeout >> "${LOG%/*}/commands"
  if [ "$1" != -k ]; then command timeout "$@"; return $?; fi
  [ "$2 $3" = "1 2" ] || return 1
  shift 3
  "$@" || return $?
  if [ "$fault" = timed-out ]; then return 124; fi
  return 0
}
ip() {
  if [ "$1" != -N ]; then command ip "$@"; return $?; fi
  echo "read $*" >> "$LOG"
  local f="$3" dst="${*: -1}" metric="" bh="" suffix="scope 253" tab dev
  if [ "$f" = -6 ]; then metric="metric 1024"; bh="dev lo"; suffix="pref medium"; fi
  if [ "$dst" = default ]; then
    echo 'default via 192.0.2.1 dev eth0'
    echo 'default dev other table 999'
    echo 'unreachable default dev lo table 0 metric -1 error -101 pref medium'
    for tab in 111 112 109 102; do
      case "$tab" in 111|102) dev=m02 ;; 112) dev=m03 ;; 109) dev=m04 ;; esac
      case "$fault:$f:$tab" in
        relay:-4:112|backup:-6:109|designated:-4:102) dev=eth0 ;;
        gateway:-6:102) echo "default via 198.51.100.1 dev m02 table 102 $metric $suffix"; continue ;;
      esac
      echo "default dev $dev table $tab $metric $suffix"
      if [ "$fault:$f:$tab" = hole:-6:111 ]; then continue; fi
      echo "blackhole default $bh table $tab metric 32767"
    done
  else
    echo "$dst dev m02 $metric $suffix"
    if [ "$fault:$f" != aggregate:-4 ]; then echo "blackhole $dst $bh metric 32767"; fi
    if [ "$fault:$f" = duplicate:-6 ]; then echo "$dst dev eth0 metric 1"; fi
  fi
  [ "$fault:$f" != ip-error:-6 ]
}
nft() {
  if [ "$1" != list ]; then command nft "$@"; return $?; fi
  echo "read $*" >> "$LOG"
  if [ "$2" = tables ]; then
    echo "table inet meridian"
    if [ "$fault" = guard ]; then echo "table inet meridian_switch"; fi
    return 0
  fi
  echo "table inet meridian {"
  echo "  chain $5 {"
  if [ "$5" = relay_assign ]; then
    echo '    meta nfproto ipv4 ct mark set jhash ip saddr . ip daddr . th sport . th dport mod 1000 seed 0x00004d52 map { 0-499 : 0x10000,'
    echo '       500-999 : 0x20000 }'
    local mark=0x00020000
    if [ "$fault" = weight ]; then mark=0x00010000; fi
    echo "    meta nfproto ipv6 ct mark set jhash ip6 saddr . ip6 daddr . th sport . th dport mod 1000 seed 0x4d52 map { 0-499 : 0x00010000, 500-999 : $mark }"
  fi
  if [ "$fault" = "$5" ]; then echo "    return"; fi
  echo "  }"
  echo "}"
  [ "$fault" != nft-error ]
}
`

func TestSharePeriodicReadback(t *testing.T) {
	c := txnCases()[0]
	l := c.lab(t)
	l.write("decision", c.decA)
	script := "LOG=" + l.ctrl + "/read.log\n" + shareReadback + `
share_step || exit 11
for ((step=2;step<=24;step++)); do
  echo "$((1700000000 + step))" > "` + l.ctrl + `/now"
  share_step || exit 12
done
`
	if out, err := l.bash(script); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if n := strings.Count(l.read("read.log"), "read "); n != 16 {
		t.Fatalf("reads=%d\n%s", n, l.read("read.log"))
	}
	if n := strings.Count(l.read("ip.log"), "route replace"); n != 20 {
		t.Fatalf("route writes=%d", n)
	}
	if n := strings.Count(l.read("nft.log"), "table inet meridian_switch {"); n != 1 {
		t.Fatalf("fences=%d", n)
	}
	r := txnRun{t: t, l: l, c: c}
	if r.field("beat") != "1700000024" || r.assignBatches() != 1 || r.fenced() {
		t.Fatalf("status %s, batches %d", r.status(), r.assignBatches())
	}
}

func TestShareReadbackFaultsReplay(t *testing.T) {
	c := txnCases()[0]
	l := c.lab(t)
	l.write("decision", c.decA)
	faults := "relay backup designated aggregate hole duplicate gateway weight relay_redirect relay_drain guard nft-error ip-error timed-out"
	script := "LOG=" + l.ctrl + "/read.log\n" + shareReadback + `
share_step || exit 11
for fault in ` + faults + `; do
  read -r prev < "$SH_TXN/current"
  SH_ONCE=11
  share_step || exit 12
  read -r next < "$SH_TXN/current"
  [ "$prev" != "$next" ] || { echo "missed drift $fault"; exit 13; }
done
`
	if out, err := l.bash(script); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	r := txnRun{t: t, l: l, c: c}
	want := 1 + len(strings.Fields(faults))
	if r.assignBatches() != want || strings.Count(l.read("nft.log"), "table inet meridian_switch {") != want || r.fenced() || r.applied() != c.argsA {
		t.Fatalf("replays %d, want %d", r.assignBatches(), want)
	}
}

func TestShareReadbackReplayFailure(t *testing.T) {
	r := newTxnRun(t, txnCases()[0])
	before := r.snapshot()
	r.arm(4, true)
	// A failed read (empty successful listing) requires a real replay.
	out, err := r.l.bash(faultPrelude(r.l) + `
timeout() { if [ "$1" = -k ]; then shift 3; "$@"; else command timeout "$@"; fi; }
SH_ONCE=11
share_step
[ $? = 3 ]
`)
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	r.blockedDown(before)
}

// A backup group has no dedicated backup table. One main relay drains,
// while the backup relays split the map 1:999 (a singleton in nft output).
func TestShareCheckBackupGroup(t *testing.T) {
	l := txnCases()[1].lab(t)
	routes, _, _ := strings.Cut(shareReadback, "nft()")
	routes = strings.NewReplacer("109", "113", "111|102) dev=m02 ;; 112) dev=m03 ;; 109) dev=m04", "111) dev=m05 ;; 112|102) dev=m06 ;; 113) dev=m07w", "dev m02", "dev m06").Replace(routes)
	script := "LOG=" + l.ctrl + "/read.log\n" + routes + `
nft() {
  if [ "$2" = tables ]; then echo 'table inet meridian'; return; fi
  echo "table inet meridian {"
  echo "  chain $5 {"
  local map='map { 0 : 0x00020000, 1-999 : 0x00030000 }' prefix=""
  if [ "$5" = relay_drain ]; then
    if [ "$fault" != drain ]; then echo 'iifname "eth0" ct direction original ct mark 0x00010000 meta l4proto tcp reject with tcp reset'; fi
  else
    if [ "$5" = relay_redirect ]; then
      prefix='ct mark 0x00010000 meta l4proto != tcp '
      if [ "$fault" = redirect ]; then prefix='ct mark 0x00010001 meta l4proto != tcp '; fi
    fi
    echo "${prefix}meta nfproto ipv4 ct mark set $SH_HASH4 $map"
    echo "${prefix}meta nfproto ipv6 ct mark set $SH_HASH6 $map"
  fi
  echo "  }"
  echo "}"
}
check() { share_plan check backup bk1 m05 0 1 m06 1 0 m07w 999 0 0; }
check || { echo "healthy group refused: $SH_IN"; exit 10; }
fault=redirect; if check; then exit 11; fi
fault=drain; if check; then exit 12; fi
`
	if out, err := l.bash(script); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}

// Count external commands at the shell boundary over a warm 12-pass cycle.
// The stub controller does not include the Go measurement subprocesses.
func TestShareStableWork(t *testing.T) {
	c := txnCases()[0]
	l := c.lab(t)
	l.write("decision", c.decA)
	script := "LOG=" + l.ctrl + "/read.log\n" + shareReadback + `
share_step || exit 11
: > "` + l.ctrl + `/nft.log"
: > "` + l.ctrl + `/ip.log"
: > "` + l.ctrl + `/commands"
`
	for _, cmd := range strings.Fields("mkdir chmod flock mktemp cat rm cp mv awk") {
		script += cmd + "() { echo " + cmd + " >> " + l.ctrl + "/commands; command " + cmd + " \"$@\"; }\n"
	}
	script += `for ((pass=0;pass<12;pass++)); do share_step || exit 12; done`
	if out, err := l.bash(script); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	nft := l.read("nft.log")
	writes := strings.Count(nft, "--- batch") + strings.Count(nft, "nft delete table") + strings.Count(l.read("ip.log"), "route replace")
	reads := strings.Count(l.read("read.log"), "read ")
	other := len(strings.Fields(l.read("commands")))
	t.Logf("12 warm passes: kernel writes=%d reads=%d file/lock/awk/controller commands=%d total=%d", writes, reads, other, writes+reads+other)
	if writes != 0 || reads != 8 || other > 150 {
		t.Fail()
	}
}

func TestShareStableOuterReadOnce(t *testing.T) {
	l := newShellLabFor(t, mustCompile(t, dialV6Topo(true)))
	l.write("decision", strings.Replace(txnCases()[0].decA, "m02 500 0 -", "m02 500 0 v4", 1))
	script := `
wg() {
  echo "$*" >> "` + l.ctrl + `/wg.log"
  echo 'PEER 203.0.113.10:51822'
}
share_step
`
	if out, err := l.bash(script); err != nil || l.read("wg.log") != "show m02 endpoints\n" {
		t.Fatalf("%v %s wg=%q", err, out, l.read("wg.log"))
	}
}
