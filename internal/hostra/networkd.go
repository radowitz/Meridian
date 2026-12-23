// Package hostra shares the host-side RA check between preview and activation.
package hostra

// NetworkdCheck accepts an explicit networkd configuration for RA and DHCPv6.
// networkctl cat resolves the active file and its drop-ins in load order.
// Refuse assignments without a section after a possible drop-in boundary.
const NetworkdCheck = `meridian_networkd_ra() (
  export LC_ALL=C SYSTEMD_COLORS=0 SYSTEMD_URLIFY=0
  systemctl is-active --quiet systemd-networkd.service || exit 1
  for attempt in 1 2 3; do
    status=$(timeout 5 networkctl --no-pager status "$1" 2>/dev/null) || exit 1
    if printf '%s\n' "$status" | grep -Eq '^[[:space:]]*State: .* \(configured\)$'; then break; fi
    [ "$attempt" != 3 ] && printf '%s\n' "$status" | grep -Eq '^[[:space:]]*State: .* \(configuring\)$' || exit 1
    sleep 1
  done
  file=$(printf '%s\n' "$status" | awk '$1=="Network" && $2=="File:" && NF==3 {print $3}')
  case "$file" in /*.network) ;; *) exit 1 ;; esac
  config=$(timeout 5 networkctl --no-pager cat "${file##*/}" 2>/dev/null) || exit 1
  printf '%s\n' "$config" | awk -v file="$file" '
    NR==1 {if ($0 != "# " file) bad=1; next}
    /^# \/(etc|run|usr\/lib|usr\/local\/lib|lib)\/systemd\/network\/([^\/]+\.)?network\.d\/[^\/]+\.conf$/ {
      section=""; next
    }
    /^[[:space:]]*[#;]/ || /^[[:space:]]*$/ {next}
    /\\[[:space:]]*$/ {bad=1}
    { gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
    /^\[/ {section=$0; next}
    { separator=index($0, "="); if (!separator) next; if (section=="") {bad=1; next}
      key=substr($0, 1, separator-1); value=substr($0, separator+1);
      sub(/[[:space:]]+$/, "", key); gsub(/^[[:space:]]+|[[:space:]]+$/, "", value) }
    section=="[Network]" && key=="IPv6AcceptRA" {ra=value}
    section=="[Network]" && key=="DHCP" {dhcp=value}
    section=="[Network]" && key=="IPv6SendRA" {sendRA=value}
    section=="[Network]" && key=="LinkLocalAddressing" {linkLocal=value}
    section=="[IPv6AcceptRA]" && key=="UseGateway" {gateway=value}
    section=="[IPv6AcceptRA]" && key=="DHCPv6Client" {client=value}
    section=="[DHCPv6]" && key=="UseAddress" {address=value}
    function no(s) {return s ~ /^(no|false|off|0)$/}
    function yes(s) {return s ~ /^(yes|true|on|1)$/}
    END {exit !(NR && !bad && yes(ra) && (yes(dhcp) || dhcp=="ipv6") &&
                (sendRA=="" || no(sendRA)) &&
                (linkLocal=="" || yes(linkLocal) || linkLocal=="ipv6") &&
                (gateway=="" || yes(gateway)) && (client=="" || yes(client) || client=="always") &&
                (address=="" || yes(address)))}
  '
)
`
