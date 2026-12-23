package hostra

import (
	"os"
	"os/exec"
	"testing"
)

func TestNetworkdCheck(t *testing.T) {
	const header = "# /run/systemd/network/10-wan.network\n[Network]\nDHCP=yes\n"
	for _, tc := range []struct {
		name, config string
		want         bool
	}{
		{"explicit RA", header + "IPv6AcceptRA=yes\n", true},
		{"default RA", header, false},
		{"path comment with RA disabled below", header + "IPv6AcceptRA=yes\n# /etc/local.conf\nIPv6AcceptRA=no\n", false},
		{"path comment with RA enabled below", header + "# /etc/local.conf\nIPv6AcceptRA=yes\n", true},
		{"ambiguous drop-in boundary", header + "IPv6AcceptRA=yes\n# /etc/systemd/network/10-wan.network.d/99.conf\nIPv6AcceptRA=no\n", false},
		{"ambiguous prefix drop-in boundary", header + "IPv6AcceptRA=yes\n# /etc/systemd/network/10-.network.d/99.conf\nIPv6AcceptRA=no\n", false},
		{"drop-in enables RA", header + "IPv6AcceptRA=no\n# /etc/systemd/network/10-wan.network.d/99.conf\n[Network]\nIPv6AcceptRA=yes\n", true},
		{"invalid RA boolean", header + "IPv6AcceptRA=yes=no\n", false},
		{"RA sending enabled", header + "IPv6AcceptRA=yes\nIPv6SendRA=yes\n", false},
		{"no IPv6 link-local", header + "IPv6AcceptRA=yes\nLinkLocalAddressing=ipv4\n", false},
		{"overridden RA", header + "IPv6AcceptRA=yes\n# /etc/systemd/network/10-wan.network.d/99.conf\n[Network]\nIPv6AcceptRA=no\n", false},
		{"DHCPv4 only", header + "IPv6AcceptRA=yes\nDHCP=ipv4\n", false},
		{"DHCPv6 address disabled", header + "IPv6AcceptRA=yes\n[DHCPv6]\nUseAddress=no\n", false},
		{"wrong file", "# /etc/systemd/network/10-wan.network\n[Network]\nDHCP=yes\nIPv6AcceptRA=yes\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `
systemctl() { return 0; }
sleep() { :; }
timeout() {
  case "$4" in
    status)
      if [ ! -e "$STATUS_MARKER" ]; then
        touch "$STATUS_MARKER"
        printf '%s\n' 'State: routable (configuring)'
        return
      fi
      printf '%s\n' 'Network File: /run/systemd/network/10-wan.network' 'State: routable (configured)' ;;
    cat) printf '%s' "$NETWORK_CONFIG" ;;
    *) return 1 ;;
  esac
}
`+NetworkdCheck+`meridian_networkd_ra ens5`)
			cmd.Env = append(os.Environ(), "NETWORK_CONFIG="+tc.config, "STATUS_MARKER="+t.TempDir()+"/status")
			if out, err := cmd.CombinedOutput(); (err == nil) != tc.want {
				t.Fatalf("check error %v, output %s", err, out)
			}
		})
	}
}
