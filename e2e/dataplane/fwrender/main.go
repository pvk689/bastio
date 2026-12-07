// Command fwrender is a test-only helper: it renders the nftables ruleset the
// production firewall (internal/peer.NftablesFirewall) would install for the
// client policies given as JSON on stdin, so the KVM guest test enforces the
// REAL renderer's output in a real kernel instead of a hand-copied imitation.
//
//	echo '{"iface":"wg0","clients":[{"ip":"10.42.0.2","grants":[{"destinations":["10.10.0.0/24"],"ports":[44443],"protocols":["tcp"]}]}]}' | fwrender
//
// With no clients it renders the default-drop table for the interface only,
// which is the state of a restarted control plane before it has resynced.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
)

type input struct {
	Iface   string `json:"iface"`
	Clients []struct {
		IP     string         `json:"ip"`
		Owner  string         `json:"owner"`
		Grants []policy.Grant `json:"grants"`
		Denies []policy.Grant `json:"denies"`
	} `json:"clients"`
}

func main() {
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fmt.Fprintln(os.Stderr, "fwrender: decode stdin:", err)
		os.Exit(2)
	}
	if in.Iface == "" {
		in.Iface = "wg0"
	}
	fw := peer.NewNftablesFirewall(in.Iface, false).(*peer.NftablesFirewall)
	var policies []peer.ClientPolicy
	for _, c := range in.Clients {
		ip := net.ParseIP(c.IP)
		if ip == nil {
			fmt.Fprintf(os.Stderr, "fwrender: invalid client IP %q\n", c.IP)
			os.Exit(2)
		}
		policies = append(policies, peer.ClientPolicy{IP: ip, Owner: c.Owner, Grants: c.Grants, Denies: c.Denies})
	}
	fmt.Print(fw.RenderClients(policies))
}
