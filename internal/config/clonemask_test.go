package config

import (
	"strconv"
	"strings"
	"testing"
)

// [server] ipv6_clone_mask: 64 when not set, 16 to 128 allowed.
func TestIPv6CloneMask(t *testing.T) {
	c, err := Load(write(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.CloneMask() != 64 {
		t.Errorf("default clone mask %d, want 64", c.Server.CloneMask())
	}
	for _, n := range []string{"16", "48", "64", "128"} {
		body := strings.Replace(good, `sid = "0BE"`, "sid = \"0BE\"\nipv6_clone_mask = "+n, 1)
		c, err := Load(write(t, body))
		if err != nil {
			t.Errorf("ipv6_clone_mask = %s: %v", n, err)
			continue
		}
		if got := c.Server.CloneMask(); strconv.Itoa(got) != n {
			t.Errorf("ipv6_clone_mask = %s read as %d", n, got)
		}
	}
	for _, n := range []string{"8", "15", "129", "-1"} {
		body := strings.Replace(good, `sid = "0BE"`, "sid = \"0BE\"\nipv6_clone_mask = "+n, 1)
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "ipv6_clone_mask") {
			t.Errorf("ipv6_clone_mask = %s: want an error, got %v", n, err)
		}
	}
}

// A rehash shows an unset ipv6_clone_mask as the 64 it means, and writing
// the default out is no change at all.
func TestCloneMaskDiffShowsDefault(t *testing.T) {
	a, b := &Config{}, &Config{}
	b.Server.IPv6CloneMask = 128
	if got := changes(Diff(a, b)); !strings.Contains(got, "ipv6_clone_mask 64 → 128") {
		t.Errorf("unset -> 128 shows %q", got)
	}
	if got := changes(Diff(b, a)); !strings.Contains(got, "ipv6_clone_mask 128 → 64") {
		t.Errorf("128 -> unset shows %q", got)
	}
	b.Server.IPv6CloneMask = 64
	if got := changes(Diff(a, b)); strings.Contains(got, "ipv6_clone_mask") {
		t.Errorf("unset -> 64 should be no change, shows %q", got)
	}
}
