package server

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/fhazal/beeircd/internal/config"
)

// [[webirc]] clone_mask: a Discord bridge gives each of its users a
// made-up IPv6 address in one /64; clone_mask = 128 counts them one by one
// instead of all under the /64.

func bridgeGW(mask int) func(*config.Config) {
	return func(c *config.Config) {
		c.WebIRC = []config.WebIRC{{Name: "beeroom", Password: webircPW, Hosts: []string{"127.0.0.1"}, CloneMask: mask}}
		c.Limits.SessionLimit = 3
	}
}

func bridgeIP(i int) string { return fmt.Sprintf("fd75:f5f5:226f:1::%x", 0x10+i) }

// Without clone_mask the bridge's users share the /64's session limit.
func TestWebircNoCloneMaskSharesThe64(t *testing.T) {
	s := testServer(t, bridgeGW(0))
	for i := range 3 {
		n := "D" + string(rune('A'+i))
		viaGateway(t, s, n, bridgeIP(i)).expect(" 001 " + n + " ")
	}
	viaGateway(t, s, "DD", bridgeIP(3)).expect("Too many connections from your IP")
	if n := perIPOf(t, s, "fd75:f5f5:226f:1::/64"); n != 3 {
		t.Errorf("count for the /64 = %d, want 3", n)
	}
}

// With clone_mask = 128 every bridged user counts on their own address:
// ten in one /64 all get in, one address still has its limit, and someone
// connecting straight in from that /64 is still counted per /64.
func TestWebircCloneMask128(t *testing.T) {
	s, _, _ := fileServerWith(t, "\n[[listen]]\naddress = \"127.0.0.1:0\"\nproxy = true\nproxy_from = [\"127.0.0.0/8\"]\n", func(s *Server) { bridgeGW(128)(s.cfg) })
	for i := range 10 {
		n := "D" + string(rune('A'+i))
		viaGateway(t, s, n, bridgeIP(i)).expect(" 001 " + n + " ")
	}
	if n := perIPOf(t, s, bridgeIP(0)); n != 1 {
		t.Errorf("count for %s = %d, want 1", bridgeIP(0), n)
	}
	if n := perIPOf(t, s, "fd75:f5f5:226f:1::/64"); n != 0 {
		t.Errorf("count for the /64 = %d, want 0", n)
	}
	viaGateway(t, s, "Same1", bridgeIP(0)).expect(" 001 Same1 ")
	viaGateway(t, s, "Same2", bridgeIP(0)).expect(" 001 Same2 ")
	viaGateway(t, s, "Same3", bridgeIP(0)).expect("Too many connections from your IP")
	// Straight in (no WEBIRC): per /64, as ipv6_clone_mask says.
	v6Login(t, s, "fd75:f5f5:226f:1::100", "p1")
	v6Login(t, s, "fd75:f5f5:226f:1::101", "p2")
	v6Login(t, s, "fd75:f5f5:226f:1::102", "p3")
	if l := v6Closed(t, s, "fd75:f5f5:226f:1::103"); !strings.Contains(l, "Too many connections from your IP") {
		t.Fatalf("fourth plain client in the /64: %q", l)
	}
	if n := perIPOf(t, s, "fd75:f5f5:226f:1::/64"); n != 3 {
		t.Errorf("plain clients in the /64 = %d, want 3", n)
	}
	// OperServ SESSION sees the same keys the limit counts.
	b := boss(t, s)
	b.send("OS SESSION VIEW " + bridgeIP(0))
	b.expect(bridgeIP(0) + " has 3 of 3 connections.")
	b.send("OS SESSION VIEW fd75:f5f5:226f:1::100")
	b.expect("fd75:f5f5:226f:1::/64 has 3 of 3 connections.")
	b.send("OS SESSION LIST 3")
	b.expect("  " + bridgeIP(0) + " ")
}

const bridgeBlock = `
[[webirc]]
name = "beeroom"
password = "` + webircPW + `"
hosts = ["127.0.0.1"]
`

// A rehash that sets or changes a block's clone_mask counts everyone again,
// so the counts reach 0 when they leave.
func TestWebircCloneMaskRehash(t *testing.T) {
	s, path, _ := fileServer(t, bridgeBlock)
	a := viaGateway(t, s, "A1", bridgeIP(0))
	a.expect(" 001 A1 ")
	b := viaGateway(t, s, "A2", bridgeIP(1))
	b.expect(" 001 A2 ")
	if n := perIPOf(t, s, "fd75:f5f5:226f:1::/64"); n != 2 {
		t.Fatalf("before the rehash: %d for the /64, want 2", n)
	}
	rehashTo := func(conf string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		s.onLoop(func() {
			r, err := s.rehash("test")
			if err != nil || !strings.Contains(strings.Join(r.Applied, " "), "web chat gateways") {
				t.Errorf("rehash: %+v %v", r, err)
			}
		})
	}
	rehashTo(fileConf + bridgeBlock + "clone_mask = 128\n")
	if n := perIPOf(t, s, bridgeIP(0)); n != 1 {
		t.Errorf("after clone_mask 128: %d for %s, want 1", n, bridgeIP(0))
	}
	if n := perIPOf(t, s, "fd75:f5f5:226f:1::/64"); n != 0 {
		t.Errorf("after clone_mask 128: %d for the /64, want 0", n)
	}
	rehashTo(fileConf + bridgeBlock + "clone_mask = 112\n")
	if n := perIPOf(t, s, "fd75:f5f5:226f:1::/112"); n != 2 {
		t.Errorf("after clone_mask 112: %d for the /112, want 2", n)
	}
	a.send("QUIT")
	a.expect("ERROR ")
	b.send("QUIT")
	b.expect("ERROR ")
	waitFor(t, s, "the counts back to 0", func() bool { return len(s.perIP) == 0 && len(s.throttle.unreg) == 0 })
}

// A hand-over keeps a bridged user's key: the next server works it out
// again from the block they came through.
func TestHandoverKeepsWebircCloneKey(t *testing.T) {
	s, path, result := fileServer(t, bridgeBlock+"clone_mask = 128\n")
	a := viaGateway(t, s, "A1", bridgeIP(0))
	a.expect(" 001 A1 ")
	b := viaGateway(t, s, "A2", bridgeIP(1))
	b.expect(" 001 A2 ")
	h := handOver(t, s, result, nil)
	next := serveNext(t, path, h.resume(nil))
	if n := perIPOf(t, next, bridgeIP(0)); n != 1 {
		t.Errorf("after the hand-over: %d for %s, want 1", n, bridgeIP(0))
	}
	if n := perIPOf(t, next, "fd75:f5f5:226f:1::/64"); n != 0 {
		t.Errorf("after the hand-over: %d for the /64, want 0", n)
	}
	a.send("QUIT")
	a.expect("ERROR ")
	b.send("QUIT")
	b.expect("ERROR ")
	waitFor(t, next, "the counts back to 0", func() bool { return len(next.perIP) == 0 })
}
