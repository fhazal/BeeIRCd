package config

import (
	"strings"
	"testing"
)

func TestWebIRCChecks(t *testing.T) {
	good := WebIRC{Name: "beeroom", Password: "gateway-secret-0123456789", Hosts: []string{"127.0.0.1", "10.0.0.0/24"}}
	cases := []struct {
		w    WebIRC
		want string
	}{
		{WebIRC{Password: good.Password, Hosts: good.Hosts}, "needs a name"},
		{WebIRC{Name: "bee room", Password: good.Password, Hosts: good.Hosts}, "may not have spaces"},
		{WebIRC{Name: "beeroom", Hosts: good.Hosts}, "needs a password"},
		{WebIRC{Name: "beeroom", Password: "short", Hosts: good.Hosts}, "at least 16 characters"},
		{WebIRC{Name: "beeroom", Password: good.Password}, "needs hosts"},
		{WebIRC{Name: "beeroom", Password: good.Password, Hosts: []string{"gw.example.net"}}, "must be an IP or CIDR"},
		{WebIRC{Name: "beeroom", Password: good.Password, Hosts: []string{"0.0.0.0/0"}}, "covers too much"},
		{WebIRC{Name: "beeroom", Password: good.Password, Hosts: []string{"::/0"}}, "covers too much"},
	}
	for _, tc := range cases {
		c := &Config{WebIRC: []WebIRC{tc.w}}
		err := c.checkWebIRC()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: got %v, want %q", tc.w, err, tc.want)
		}
	}
	c := &Config{WebIRC: []WebIRC{good, good}}
	if err := c.checkWebIRC(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate: %v", err)
	}
	c = &Config{WebIRC: []WebIRC{good, {Name: "kiwi", Password: "$argon2id$v=19$m=19456,t=2,p=1$x$y", Hosts: []string{"::1"}}}}
	if err := c.checkWebIRC(); err != nil {
		t.Fatalf("good blocks refused: %v", err)
	}
	for ip, want := range map[string]bool{"127.0.0.1": true, "10.0.0.77": true, "::ffff:10.0.0.5": true, "10.0.1.1": false, "::1": false, "nonsense": false} {
		if got := good.Allows(ip); got != want {
			t.Errorf("Allows(%s) = %v, want %v", ip, got, want)
		}
	}
	if got := len(c.WebIRCFor("::1")); got != 1 {
		t.Errorf("WebIRCFor(::1) = %d blocks", got)
	}
}

// clone_mask: 16 to 128, or unset for [server] ipv6_clone_mask; a rehash
// that changes it is shown as a gateway change, never as 0.
func TestWebIRCCloneMask(t *testing.T) {
	good := WebIRC{Name: "discord", Password: "gateway-secret-0123456789", Hosts: []string{"127.0.0.1"}}
	for _, n := range []int{8, 15, 129, -1} {
		w := good
		w.CloneMask = n
		c := &Config{WebIRC: []WebIRC{w}}
		if err := c.checkWebIRC(); err == nil || !strings.Contains(err.Error(), "clone_mask") || !strings.Contains(err.Error(), `"discord"`) {
			t.Errorf("clone_mask %d: %v", n, err)
		}
	}
	for _, n := range []int{0, 16, 64, 128} {
		w := good
		w.CloneMask = n
		c := &Config{WebIRC: []WebIRC{w}}
		if err := c.checkWebIRC(); err != nil {
			t.Errorf("clone_mask %d refused: %v", n, err)
		}
	}
	c := &Config{WebIRC: []WebIRC{good}}
	if got := c.CloneMaskFor("discord"); got != DefaultIPv6CloneMask {
		t.Errorf("unset clone_mask: %d, want the server's %d", got, DefaultIPv6CloneMask)
	}
	c.Server.IPv6CloneMask = 48
	if got := c.CloneMaskFor("discord"); got != 48 {
		t.Errorf("unset clone_mask with ipv6_clone_mask 48: %d", got)
	}
	b := &Config{WebIRC: []WebIRC{good}}
	b.Server.IPv6CloneMask = 48
	b.WebIRC[0].CloneMask = 128
	if got := b.CloneMaskFor("DISCORD"); got != 128 {
		t.Errorf("clone_mask 128: %d", got)
	}
	if got := b.CloneMaskFor(""); got != 48 {
		t.Errorf("no gateway: %d, want 48", got)
	}
	if got := b.CloneMaskFor("gone"); got != 48 {
		t.Errorf("a block not in the file: %d, want 48", got)
	}
	got := changes(Diff(c, b))
	if !strings.Contains(got, "web chat gateways") || strings.Contains(got, " 0 ") {
		t.Errorf("rehash shows %q", got)
	}
}

// clone_mask is read from the file.
func TestWebIRCCloneMaskLoads(t *testing.T) {
	body := good + "\n[[webirc]]\nname = \"discord\"\npassword = \"gateway-secret-0123456789\"\nhosts = [\"127.0.0.1\"]\nclone_mask = 128\n"
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.CloneMaskFor("discord"); got != 128 {
		t.Errorf("clone_mask read as %d", got)
	}
	if _, err := Load(write(t, strings.Replace(body, "clone_mask = 128", "clone_mask = 129", 1))); err == nil || !strings.Contains(err.Error(), "clone_mask 129") {
		t.Errorf("clone_mask 129: %v", err)
	}
}
