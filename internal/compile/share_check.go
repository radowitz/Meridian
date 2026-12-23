package compile

// Compare only the objects owned by share_apply_raw. The expected rules and
// interfaces come from the validated decision, never from an earlier dump.
// An unfamiliar listing is a miss: replay under the existing switch fence.
const shareCheckShell = `
# Bound each local read under the switch lock. Never trust partial stdout
# from a failed or timed-out command.
share_read() { timeout -k 1 2 "$@"; }
share_check_chain() {
  local name="$1" expected="$2" actual
  actual=$(share_read nft list chain inet meridian "$name") || return 1
  # Preserve rule boundaries. nft may wrap maps at commas, print singleton
  # ranges as one bucket, and omit leading zeroes in hexadecimal literals.
  WANT="$expected" LC_ALL=C awk -v chain="$name" '
    function norm(s,    a,n,i,p,tmp) {
      # nft elides nfproto only when the matching IP header implies it.
      sub(/meta nfproto ipv4 ct mark set jhash ip saddr /,"ct mark set jhash ip saddr ",s)
      sub(/meta nfproto ipv6 ct mark set jhash ip6 saddr /,"ct mark set jhash ip6 saddr ",s)
      n=split(s,a," "); s=""
      # Remote access adds exactly two input names. nft is free to
      # print this anonymous set in either order. Never reorder rules.
      if (a[1]=="iifname" && a[2]=="{" && a[3] ~ /^"[^"]+",$/ && a[4] ~ /^"[^"]+"$/ && a[5]=="}") {
        sub(/,$/,"",a[3])
        if (a[3]>a[4]) { tmp=a[3]; a[3]=a[4]; a[4]=tmp }
        a[3]=a[3] ","
      }
      for (i=1; i<=n; i++) {
        if (a[i] ~ /^0x[0-9a-f]+,?$/) sub(/^0x0+/, "0x", a[i])
        if (a[i] ~ /^[0-9]+-[0-9]+$/) {
          split(a[i],p,"-"); if (p[1]==p[2]) a[i]=p[1]
        }
        s=s (i==1 ? "" : " ") a[i]
      }
      return s
    }
    BEGIN {
      n=split(ENVIRON["WANT"],lines,"\n")
      for (i=1; i<=n; i++) {
        sub("^add rule inet meridian " chain " ","",lines[i])
        if (lines[i]!="") rules[++count]=norm(lines[i])
      }
    }
    NF==0 {next}
    { $1=$1 }
    !table && $0=="table inet meridian {" {table=1; next}
    table==1 && $0=="chain " chain " {" {table=2; next}
    $0=="}" && (table==2 || table==3) {table++; next}
    table!=2 {bad=1; exit}
    { line=line " " $0 }
    /,$/ {next}
    { if (norm(line)!=rules[++seen]) {bad=1; exit}; line="" }
    END {exit (bad || table!=4 || line!="" || seen!=count)}
  ' <<< "$actual"
}
share_check_routes() {
  local family="$1" prefix="$2" tables="$3" ifaces="$4" designated="$5" defaults aggregate
  defaults=$(share_read ip -N -o "-$family" route show table all exact default) || return 1
  aggregate=$(share_read ip -N -o "-$family" route show table main exact "$prefix") || return 1
  # Numeric table IDs, no aliases. Require exactly one device route and its
  # blackhole for every owned destination, rejecting gateways and extra hops.
  LC_ALL=C awk -v tables="$tables" -v ifaces="$ifaces" -v des="$designated" -v dst="$prefix" -v fam="$family" '
    BEGIN {
      n=split(tables,t," "); split(ifaces,d," ")
      for (i=1;i<=n;i++) want[t[i]]=d[i]
      want["main"]=des
    }
    /^--$/ {main=1; next}
    NF {
      black=($1=="blackhole" || $1=="6"); i=1+black
      tab="main"; dev=""; metric=0
      for (j=i+1;j<NF;j++) if ($j=="table") tab=$(j+1)
      if (!main && (tab=="main" || !(tab in want))) next
      if ($i!=(main ? dst : "default")) {bad=1; exit}
      if (main && tab!="main" && tab!="254") {bad=1; exit}
      if (main) tab="main"
      for (j=i+1;j<=NF;j+=2) {
        v=$(j+1)
        if ($j=="table" && !main && v==tab) continue
        if ($j=="table" && main && v=="254") continue
        if ($j=="scope" && (v=="link" || v=="253")) continue
        if ($j=="proto" && (v=="boot" || v=="3")) continue
        if ($j=="pref" && fam==6 && v=="medium") continue
        if ($j=="dev" && dev=="") {dev=v; continue}
        if ($j=="metric" && v~/^[0-9]+$/ && !metric) {metric=v; continue}
        bad=1; exit
      }
      if (black) {
        if ((dev!="" && dev!="lo") || metric!=32767 || ++holes[tab]!=1) bad=1
      } else if (dev!=want[tab] || metric!=(fam==6 ? 1024 : 0) || ++routes[tab]!=1) bad=1
    }
    END {
      for (k in want) if (holes[k]!=1 || routes[k]!=1) bad=1
      exit bad
    }
  ' <<< "$defaults
--
$aggregate"
}
share_check() {
  local assign="$1" redirect="$2" drain="$3" des="$4" tables="${SH_TABLE[*]}" ifaces listing
  shift 4
  ifaces="$*"
  if [ -n "$SH_BK_IFACE" ]; then tables+=" $SH_BK_TABLE"; ifaces+=" $SH_BK_IFACE"; fi
  listing=$(share_read nft list tables) || return 1
  case $'\n'"$listing"$'\n' in *$'\ntable inet meridian_switch\n'*) return 1 ;; *$'\ntable inet meridian\n'*) ;; *) return 1 ;; esac
  share_check_chain relay_assign "$assign" &&
    share_check_chain relay_redirect "$redirect" &&
    share_check_chain relay_drain "$drain" &&
    share_check_routes 4 10.66.0.0/16 "$tables 102" "$ifaces $des" "$des" &&
    share_check_routes 6 fd66::/48 "$tables 102" "$ifaces $des" "$des"
}
`
