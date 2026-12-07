package irc

import "testing"

func TestMatchHost(t *testing.T) {
	for _, c := range []struct {
		mask, host string
		want       bool
	}{
		{"10.0.0.0/8", "10.20.30.40", true},
		{"10.0.0.0/8", "11.0.0.1", false},
		{"203.0.113.0/24", "::ffff:203.0.113.9", true}, // IPv4-mapped
		{"2001:db8::/32", "2001:db8:1::5", true},
		{"2001:db8::/32", "2001:db9::5", false},
		{"10.0.0.0/8", "host.example.org", false}, // CIDR only matches IPs
		{"bad/cidr", "10.0.0.1", false},
		{"*.example.org", "a.example.org", true},
		{"203.0.113.*", "203.0.113.5", true},
	} {
		if got := MatchHost(c.mask, c.host); got != c.want {
			t.Errorf("MatchHost(%q, %q) = %v", c.mask, c.host, got)
		}
	}
	if !MatchUserHost("~bot@10.0.0.0/8", "~bot", "box.example", "10.1.2.3") || MatchUserHost("~bot@10.0.0.0/8", "~bee", "", "10.1.2.3") {
		t.Error("MatchUserHost")
	}
	if MatchUserHost("nomask", "x", "h") {
		t.Error("a mask without @ matched")
	}
}

func TestNormalizeBan(t *testing.T) {
	for in, want := range map[string]string{
		"bee":                 "bee!*@*",
		"~a:Bee":              "~a:Bee",
		"~a:0":                "~a:0",
		"~r:*bot*":            "~r:*bot*",
		"~m:spam":             "~m:spam!*@*",
		"~q:*!*@bad.example":  "~q:*!*@bad.example",
		"~m:~a:bee":           "~m:~a:bee",
		"~t:30:*.example":     "~t:30:*!*@*.example",
		"~t:5:~m:x":           "~t:5:~m:x!*@*",
		"~f:#jail:bee":        "~f:#jail:bee!*@*",
		"~t:5:~f:#jail:x":     "~t:5:~f:#jail:x!*@*",
		"~account:Bee":        "~a:Bee", // UnrealIRCd's names
		"~quiet:*!*@x":        "~q:*!*@x",
		"~forward:#jail:x":    "~f:#jail:x!*@*",
		"~time:5:~realname:b": "~t:5:~r:b",
	} {
		if got, ok := NormalizeBan(in); !ok || got != want {
			t.Errorf("NormalizeBan(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"~", "~a", "~a:", "~z:x", "~t:0:x", "~t:x:y", "~t:999999:x", "~t:5:~t:5:x", "~m:~m:x", "~ab:c", "~f:jail:x", "~f:#jail", "~A:bee", "~country:Holland"} {
		if got, ok := NormalizeBan(bad); ok {
			t.Errorf("NormalizeBan(%q) = %q, want refused", bad, got)
		}
	}
	if n, ok := TimedBan("~t:30:x!*@*"); !ok || n != 30 {
		t.Errorf("TimedBan = %d, %v", n, ok)
	}
	if _, ok := TimedBan("x!*@*"); ok {
		t.Error("TimedBan on a plain mask")
	}
}

func TestCloneKey(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		bits int
		want string
	}{
		{"2001:db8:1:2::5", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:2:aaaa:bbbb:cccc:dddd", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:3::5", 64, "2001:db8:1:3::/64"},
		{"2001:db8:1:2::5", 48, "2001:db8:1::/48"},
		{"2001:db8:1:2::5", 128, "2001:db8:1:2::5"},
		{"2001:db8:1:2::5", 0, "2001:db8:1:2::5"},
		{"fe80::1%eth0", 64, "fe80::/64"},
		{"203.0.113.5", 64, "203.0.113.5"},
		{"::ffff:203.0.113.5", 64, "::ffff:203.0.113.5"},
		{"", 64, ""},
		{"not-an-ip", 64, "not-an-ip"},
	} {
		if got := CloneKey(tc.ip, tc.bits); got != tc.want {
			t.Errorf("CloneKey(%q, %d) = %q, want %q", tc.ip, tc.bits, got, tc.want)
		}
	}
	// Two addresses in one /64 share a key; the next /64 doesn't.
	if CloneKey("2001:db8::1", 64) != CloneKey("2001:db8::ffff:1", 64) || CloneKey("2001:db8::1", 64) == CloneKey("2001:db8:0:1::1", 64) {
		t.Error("addresses in one /64 must share a key, other /64s must not")
	}
}
