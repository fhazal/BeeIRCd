package server

import (
	"strings"
	"testing"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/store"
)

// operNow makes nick's connection an oper (netadmin) without a password.
func operNow(t *testing.T, s *Server, c *tc) {
	t.Helper()
	s.onLoop(func() { s.operUp(s.clients[s.net.UserByNick(c.nick).UID], &store.Oper{Class: "netadmin"}) })
	c.expect(" 381 " + c.nick + " ")
}

// STATS o, p, i and z are for opers: others get only the end line.
func TestStatsOperOnlyLetters(t *testing.T) {
	s := testServer(t, nil)
	c := login(t, s, "plain")
	c.sync()
	for _, l := range []string{"o", "p", "i", "z"} {
		c.send("STATS " + l)
		if got := c.next(); !strings.Contains(got, " 219 plain "+l+" :End of /STATS report") {
			t.Errorf("STATS %s for a non-oper: %q", l, got)
		}
	}
}

// STATS m counts the commands used since the server started.
func TestStatsCommands(t *testing.T) {
	s := testServer(t, nil)
	c := login(t, s, "plain")
	for range 3 {
		c.send("PING :x")
		c.expect("PONG")
	}
	c.send("STATS m")
	c.expect(" 212 plain NICK 1")
	c.expect(" 212 plain PING 3")
	c.expect(" 212 plain STATS 1")
	c.expect(" 219 plain m :End of /STATS report")
}

// STATS o lists the oper entries without passwords; p the ports; i the
// connect classes; z memory and counts.
func TestStatsOperLetters(t *testing.T) {
	s := testServer(t, func(c *config.Config) {
		c.Listen = append(c.Listen, config.Listen{Address: "127.0.0.1:0", WebSocket: true})
		c.ConnClasses = []config.ConnClass{{Name: "guests", SecurityGroup: []string{"unknown-users"}, SessionLimit: 3}}
	})
	ann := registered(t, s, "Ann")
	s.onLoop(func() {
		a, err := s.store.AccountByNick("Ann")
		if err != nil || a == nil {
			t.Fatalf("account: %v", err)
		}
		if err := s.store.SaveOper(&store.Oper{AccountID: a.ID, Account: a.Name, Class: "globop", Flags: "k", Hosts: []string{"*@127.0.0.1", "*@203.0.113.*"}, PassHash: "argon-secret-hash", CertFPs: []string{"abcdef0123"}}); err != nil {
			t.Fatal(err)
		}
	})
	op := login(t, s, "op")
	operNow(t, s, op)

	op.send("STATS o")
	l := op.expect(" 243 op ")
	if l != ":irc.test.local 243 op O *@127.0.0.1,*@203.0.113.* * Ann globop k" {
		t.Errorf("STATS o: %q", l)
	}
	op.expect(" 219 op o ")
	ann.sync()

	op.send("STATS p")
	op.expect(" 249 op :127.0.0.1:0 (clients, plain)")
	op.expect(" 249 op :127.0.0.1:0 (clients, TLS)")
	op.expect(" 249 op :127.0.0.1:0 (clients, plain, websocket)")
	op.expect(" 219 op p ")

	op.send("STATS i")
	op.expect(" 215 op I unknown-users * * 3 guests")
	op.expect(" 215 op I * * * 1000 default")
	op.expect(" 219 op i ")

	op.send("STATS z")
	op.expect(" 249 op :Connections: 2 here (0 still logging in), ")
	op.expect(" 249 op :Channels: ")
	op.expect(" 249 op :Goroutines: ")
	op.expect(" 249 op :Memory: ")
	op.expect(" 219 op z ")
}

// No password hash or certificate ever shows in STATS o.
func TestStatsOperNoSecrets(t *testing.T) {
	s := testServer(t, nil)
	registered(t, s, "Ann")
	s.onLoop(func() {
		a, _ := s.store.AccountByNick("Ann")
		s.store.SaveOper(&store.Oper{AccountID: a.ID, Account: a.Name, Flags: "k", PassHash: "argon-secret-hash", CertFPs: []string{"abcdef0123"}})
	})
	op := login(t, s, "op")
	operNow(t, s, op)
	op.send("STATS o")
	for {
		l := op.expect(" op ")
		if strings.Contains(l, "argon-secret-hash") || strings.Contains(l, "abcdef0123") {
			t.Fatalf("secret shown: %q", l)
		}
		if strings.Contains(l, " 219 ") {
			break
		}
		if strings.Contains(l, " 243 ") && l != ":irc.test.local 243 op O *@* * Ann - k" {
			t.Errorf("STATS o: %q", l)
		}
	}
}
