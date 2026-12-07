package server

import (
	"strings"
	"testing"
)

// INVITE alone lists the channels you are invited to (336, 337).
func TestInviteList(t *testing.T) {
	s := testServer(t, nil)
	op := login(t, s, "op")
	bee := login(t, s, "bee")
	bee.send("INVITE")
	if l := bee.next(); l != ":irc.test.local 337 bee :End of /INVITE list" {
		t.Fatalf("no invites: %q", l)
	}
	op.send("JOIN #b,#a")
	op.expect(" 366 op #a ")
	op.send("INVITE bee #b")
	op.expect(" 341 op bee #b")
	op.send("INVITE bee #a")
	op.expect(" 341 op bee #a")
	bee.sync() // both invites are in
	bee.send("INVITE")
	bee.expect(":irc.test.local 336 bee #a")
	if l := bee.next(); l != ":irc.test.local 336 bee #b" {
		t.Fatalf("second invite: %q", l)
	}
	bee.expect(" 337 bee :End of /INVITE list")
	bee.send("JOIN #a") // joining uses the invite up
	bee.expect(" 366 bee #a ")
	bee.send("INVITE")
	if l := bee.next(); l != ":irc.test.local 336 bee #b" {
		t.Fatalf("after joining #a: %q", l)
	}
	bee.expect(" 337 bee ")
	bee.send("INVITE op")
	bee.expect(" 461 bee INVITE :Not enough parameters")
}

// SERVLIST lists the services bots; SQUERY only talks to one of them.
func TestServlistAndSquery(t *testing.T) {
	s := testServer(t, nil)
	c := login(t, s, "bee")
	other := login(t, s, "other")
	c.send("SERVLIST")
	seen := map[string]bool{}
	for {
		l := c.next()
		if strings.Contains(l, " 235 bee ") {
			if l != ":irc.test.local 235 bee * * :End of service listing" {
				t.Errorf("end: %q", l)
			}
			break
		}
		f := strings.Fields(l)
		if len(f) < 9 || f[1] != "234" {
			t.Fatalf("SERVLIST line: %q", l)
		}
		seen[f[3]] = true
		if f[3] == "NickServ" && strings.Join(f[4:8], " ") != "irc.test.local * 0 0" {
			t.Errorf("NickServ line: %q", l)
		}
	}
	for _, bot := range []string{"NickServ", "ChanServ", "OperServ"} {
		if !seen[bot] {
			t.Errorf("SERVLIST misses %s: %v", bot, seen)
		}
	}
	if seen["bee"] || seen["other"] {
		t.Errorf("SERVLIST lists people: %v", seen)
	}
	c.send("SERVLIST Chan*")
	c.expect(" 234 bee ChanServ ")
	if l := c.next(); !strings.Contains(l, " 235 bee Chan* * :End of service listing") {
		t.Errorf("SERVLIST Chan*: %q", l)
	}

	c.send("SQUERY NickServ :HELP REGISTER")
	c.expect(":NickServ!services@irc.test.local NOTICE bee :")
	c.sync()
	c.send("SQUERY other :my password")
	c.expect(" 408 bee other :No such service")
	other.quiet("my password")
	c.send("SQUERY nobody :hi")
	c.expect(" 408 bee nobody :No such service")
	c.send("SQUERY")
	c.expect(" 411 bee :No recipient given (SQUERY)")
	c.send("SQUERY NickServ")
	c.expect(" 412 bee :No text to send")
}

// SUMMON and USERS are known but switched off (445, 446), not 421.
func TestSummonUsersDisabled(t *testing.T) {
	s := testServer(t, nil)
	c := login(t, s, "bee")
	c.send("SUMMON bob")
	c.expect(" 445 bee :SUMMON has been disabled")
	c.send("USERS")
	c.expect(" 446 bee :USERS has been disabled")
}

// SQUERY from a leaf reaches the hub's services like a /msg does.
func TestLinkSquery(t *testing.T) {
	hub, leaf := linkedPair(t)
	dan := login(t, leaf.s, "dan")
	hub.seen(t, "dan")
	dan.send("SQUERY NickServ :REGISTER " + pw)
	dan.expect("is now registered to you.")
	dan.send("SERVLIST NickServ")
	if l := dan.expect(" 234 dan NickServ "); !strings.Contains(l, " services.test.local * 0 2 ") {
		t.Errorf("SERVLIST on the leaf: %q", l)
	}
	dan.expect(" 235 dan ")
}
