package server

import (
	"bufio"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/store"
)

// IPv6 is counted per /64 ([server] ipv6_clone_mask): the session limit,
// the connect throttle and its ZLINE, and max_session_kill.

// v6Server has a PROXY port (its third address), so tests can connect
// "from" any IPv6 address.
func v6Server(t *testing.T, tweak func(*config.Config)) *Server {
	t.Helper()
	return testServer(t, func(c *config.Config) {
		c.Listen = append(c.Listen, config.Listen{Address: "127.0.0.1:0", Proxy: true, ProxyFrom: []string{"127.0.0.0/8"}})
		if tweak != nil {
			tweak(c)
		}
	})
}

// v6Dial connects to the PROXY port as ip.
func v6Dial(t *testing.T, s *Server, ip, nick string) *tc {
	t.Helper()
	conn, err := net.Dial("tcp", s.Addrs()[2].String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.Write([]byte("PROXY TCP6 " + ip + " ::1 5555 6667\r\n"))
	return &tc{t: t, conn: conn, r: bufio.NewReader(conn), nick: nick}
}

// v6Login connects as ip and registers as nick.
func v6Login(t *testing.T, s *Server, ip, nick string) *tc {
	t.Helper()
	c := v6Dial(t, s, ip, nick)
	c.send("NICK " + nick)
	c.send("USER " + nick + " 0 * :" + nick)
	c.expect(" 001 " + nick + " ")
	return c
}

// v6Closed connects as ip and returns the ERROR line it is closed with,
// or "let in". It says nothing until the server had time to refuse it at
// once: sending to a closed connection could lose the ERROR to a reset.
func v6Closed(t *testing.T, s *Server, ip string) string {
	t.Helper()
	c := v6Dial(t, s, ip, "x")
	c.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	sent := false
	for {
		l, err := c.r.ReadString('\n')
		if strings.HasPrefix(l, "ERROR ") {
			return strings.TrimSpace(l)
		}
		if strings.Contains(l, " 001 ") {
			return "let in"
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() && !sent {
			sent = true // not refused at once: log in
			c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			c.send("NICK x")
			c.send("USER x 0 * :x")
			continue
		}
		if err != nil {
			return ""
		}
	}
}

func perIPOf(t *testing.T, s *Server, key string) int {
	t.Helper()
	n := -1
	s.onLoop(func() { n = s.perIP[key] })
	return n
}

// Two addresses in one /64 share the session limit; another /64 has its
// own; IPv4 is unchanged.
func TestIPv6SessionLimitPer64(t *testing.T) {
	s := v6Server(t, func(c *config.Config) { c.Limits.SessionLimit = 2 })
	v6Login(t, s, "2001:db8:1:2::1", "a1")
	v6Login(t, s, "2001:db8:1:2:aaaa::2", "a2")
	if n := perIPOf(t, s, "2001:db8:1:2::/64"); n != 2 {
		t.Fatalf("count for 2001:db8:1:2::/64 = %d, want 2", n)
	}
	if l := v6Closed(t, s, "2001:db8:1:2::3"); !strings.Contains(l, "Too many connections from your IP") {
		t.Fatalf("third in the /64: %q", l)
	}
	v6Login(t, s, "2001:db8:1:3::1", "b1") // the next /64 is someone else
	// IPv4 is counted per address, as before.
	login(t, s, "v4a")
	login(t, s, "v4b")
	if n := perIPOf(t, s, "127.0.0.1"); n != 2 {
		t.Errorf("count for 127.0.0.1 = %d, want 2", n)
	}

	// An exception on a CIDR range covers the people in it.
	s.onLoop(func() {
		if err := s.store.SaveSessionExcept(store.SessionExcept{Mask: "2001:db8:1:2::/64", Max: 5, Reason: "lab", SetBy: "test", SetAt: time.Now()}); err != nil {
			t.Error(err)
		}
		s.svc.ReloadBans()
	})
	v6Login(t, s, "2001:db8:1:2::3", "a3")
	if n := perIPOf(t, s, "2001:db8:1:2::/64"); n != 3 {
		t.Errorf("count after the exception = %d, want 3", n)
	}
}

// An exception on one IPv6 address matches that address (the person's real
// IP), and its limit is held against the count of the whole /64.
func TestIPv6SessionExceptOneAddress(t *testing.T) {
	s := v6Server(t, func(c *config.Config) { c.Limits.SessionLimit = 1 })
	s.onLoop(func() {
		if err := s.store.SaveSessionExcept(store.SessionExcept{Mask: "2001:db8:1:2::9", Max: 3, Reason: "bouncer", SetBy: "test", SetAt: time.Now()}); err != nil {
			t.Error(err)
		}
		s.svc.ReloadBans()
	})
	v6Login(t, s, "2001:db8:1:2::1", "a1")
	if l := v6Closed(t, s, "2001:db8:1:2::2"); !strings.Contains(l, "Too many connections from your IP") {
		t.Fatalf("second in the /64 without an exception: %q", l)
	}
	v6Login(t, s, "2001:db8:1:2::9", "bnc1") // its exception allows 3 in the /64
	v6Login(t, s, "2001:db8:1:2::9", "bnc2")
	if l := v6Closed(t, s, "2001:db8:1:2::9"); !strings.Contains(l, "Too many connections from your IP") {
		t.Fatalf("fourth in the /64: %q", l)
	}
}

// ipv6_clone_mask = 128 is the old rule: every address on its own.
func TestIPv6CloneMask128(t *testing.T) {
	s := v6Server(t, func(c *config.Config) {
		c.Limits.SessionLimit = 1
		c.Server.IPv6CloneMask = 128
	})
	v6Login(t, s, "2001:db8:1:2::1", "a1")
	v6Login(t, s, "2001:db8:1:2::2", "a2")
	if l := v6Closed(t, s, "2001:db8:1:2::1"); !strings.Contains(l, "Too many connections from your IP") {
		t.Fatalf("second from one address: %q", l)
	}
	if n := perIPOf(t, s, "2001:db8:1:2::1"); n != 1 {
		t.Errorf("count for 2001:db8:1:2::1 = %d, want 1", n)
	}
}

// The connect throttle counts a /64 as one place, and the ZLINE it adds
// after three refusals covers the /64.
func TestIPv6ThrottlePer64(t *testing.T) {
	s := v6Server(t, func(c *config.Config) { c.Limits.ConnectRate = "2:60" })
	for i, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2"} {
		c := v6Login(t, s, ip, "ok"+string(rune('a'+i)))
		c.send("QUIT")
		c.expect("ERROR ")
	}
	if l := v6Closed(t, s, "2001:db8:1:2::3"); !strings.Contains(l, "Throttled: reconnecting too fast") {
		t.Fatalf("third in the /64: %q", l)
	}
	if l := v6Closed(t, s, "2001:db8:1:3::1"); l != "let in" {
		t.Fatalf("another /64: %q", l)
	}
	v6Closed(t, s, "2001:db8:1:2::4")
	v6Closed(t, s, "2001:db8:1:2::5") // third refusal: ZLINE
	if l := v6Closed(t, s, "2001:db8:1:2::abcd"); !strings.Contains(l, "Z-lined: Reconnecting too fast") {
		t.Fatalf("after 3 refusals: %q", l)
	}
	var masks []string
	s.onLoop(func() {
		for _, b := range s.svc.LinkedBans() {
			if b.Kind == store.BanZline {
				masks = append(masks, b.Mask)
			}
		}
	})
	if len(masks) != 1 || masks[0] != "2001:db8:1:2::/64" {
		t.Fatalf("throttle ZLINEs: %q", masks)
	}
}

// A throttle exemption still matches the person's own address.
func TestIPv6ThrottleExemptRealIP(t *testing.T) {
	s := v6Server(t, func(c *config.Config) { c.Limits.ConnectRate = "1:60" })
	s.onLoop(func() {
		s.throttleSkip = func(ip string) bool { return ip == "2001:db8:1:2::9" || dnsblSkipped(ip) }
	})
	for range 3 {
		c := v6Login(t, s, "2001:db8:1:2::9", "lan")
		c.send("QUIT")
		c.expect("ERROR ")
	}
	c := v6Login(t, s, "2001:db8:1:2::1", "first")
	c.send("QUIT")
	c.expect("ERROR ")
	if l := v6Closed(t, s, "2001:db8:1:2::2"); !strings.Contains(l, "Throttled") {
		t.Fatalf("second in the /64: %q", l)
	}
}

// max_session_kill AKILLs the whole /64.
func TestIPv6SessionAutokill(t *testing.T) {
	s := v6Server(t, func(c *config.Config) {
		c.Limits.SessionLimit = 1
		c.Services.MaxSessionKill = 2
	})
	first := v6Login(t, s, "2001:db8:1:2::1", "first")
	v6Closed(t, s, "2001:db8:1:2::2")
	v6Closed(t, s, "2001:db8:1:2::3")
	first.expect(" 465 first :You are banned from this network: Session limit exceeded")
	var masks []string
	s.onLoop(func() {
		for _, b := range s.svc.LinkedBans() {
			if b.Kind == store.BanAkill {
				masks = append(masks, b.Mask)
			}
		}
	})
	if len(masks) != 1 || masks[0] != "*@2001:db8:1:2::/64" {
		t.Fatalf("session AKILLs: %q", masks)
	}
}

// A rehash that changes ipv6_clone_mask counts everyone again under the
// new keys, so the counts still reach 0 when they leave.
func TestIPv6CloneMaskRehash(t *testing.T) {
	s, path, _ := fileServer(t, "\n[[listen]]\naddress = \"127.0.0.1:0\"\nproxy = true\nproxy_from = [\"127.0.0.0/8\"]\n")
	a := v6Login(t, s, "2001:db8:1:2::1", "a1")
	b := v6Login(t, s, "2001:db8:1:2::2", "a2")
	if n := perIPOf(t, s, "2001:db8:1:2::/64"); n != 2 {
		t.Fatalf("before the rehash: %d for the /64, want 2", n)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	conf := strings.Replace(string(raw), "resolve_hosts = false", "resolve_hosts = false\nipv6_clone_mask = 128", 1)
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	s.onLoop(func() {
		r, err := s.rehash("test")
		if err != nil || !strings.Contains(strings.Join(r.Applied, " "), "ipv6_clone_mask") {
			t.Errorf("rehash: %+v %v", r, err)
		}
	})
	if n := perIPOf(t, s, "2001:db8:1:2::1"); n != 1 {
		t.Errorf("after the change to 128: %d for ::1, want 1", n)
	}
	a.send("QUIT")
	a.expect("ERROR ")
	b.send("QUIT")
	b.expect("ERROR ")
	waitFor(t, s, "the counts back to 0", func() bool { return len(s.perIP) == 0 })
}
