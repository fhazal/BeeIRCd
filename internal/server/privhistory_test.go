package server

import (
	"strings"
	"testing"

	"github.com/fhazal/beeircd/internal/config"
)

func privateOn(c *config.Config) { c.History.Private = true }

// regCapLogin connects nick with caps and registers the nick.
func regCapLogin(t *testing.T, s *Server, nick string, caps ...string) *tc {
	t.Helper()
	c := capLogin(t, s, nick, caps...)
	c.send("NS REGISTER " + pw)
	c.expect(nick + " is now registered to you.")
	c.expect(" 900 " + nick + " ")
	return c
}

// historyLines sends a CHATHISTORY request and returns the lines of its
// batch (without the BATCH lines).
func historyLines(c *tc, req string) []string {
	c.t.Helper()
	c.send(req)
	start := c.expect("BATCH +")
	if !strings.Contains(start, " chathistory ") {
		c.t.Fatalf("%s: batch start %s", req, start)
	}
	var out []string
	for {
		l := c.next()
		if strings.Contains(l, " BATCH -") {
			return out
		}
		out = append(out, l)
	}
}

func TestPrivateHistoryOffByDefault(t *testing.T) {
	s := testServer(t, nil)
	alice := regCapLogin(t, s, "alice", histCaps...)
	bob := registered(t, s, "bob")
	bob.send("PRIVMSG alice :hello")
	alice.expect("PRIVMSG alice :hello")
	alice.send("CHATHISTORY LATEST bob * 10")
	alice.expect("FAIL CHATHISTORY INVALID_TARGET LATEST bob :")
	alice.send("PRIVATEHISTORY")
	alice.expect("This server keeps no private chat history.")
}

func TestPrivateHistory(t *testing.T) {
	s := testServer(t, privateOn)
	alice := regCapLogin(t, s, "alice", append(histCaps, "echo-message")...)
	bob := registered(t, s, "bob")
	carol := login(t, s, "carol") // not logged in

	bob.send("PRIVMSG alice :hi alice")
	alice.expect("PRIVMSG alice :hi alice")
	alice.send("PRIVMSG bob :hi bob")
	echo := alice.expect("PRIVMSG bob :hi bob")
	bob.expect("PRIVMSG bob :hi bob")
	alice.send("PRIVMSG bob :\x01VERSION\x01") // CTCP: not kept
	bob.expect("VERSION")
	bob.send("PRIVMSG alice :\x01ACTION waves\x01") // ACTION is kept
	alice.expect("ACTION waves")
	bob.send("NOTICE alice :a notice")
	alice.expect("NOTICE alice :a notice")
	carol.send("PRIVMSG alice :from carol") // carol isn't logged in: not kept
	alice.expect("from carol")
	alice.send("PRIVMSG NickServ :help") // services: never kept
	alice.expect("NickServ")
	alice.sync()

	got := historyLines(alice, "CHATHISTORY LATEST bob * 10")
	if len(got) != 4 {
		t.Fatalf("conversation: %q", got)
	}
	for i, want := range []string{":bob!~bob@127.0.0.1 PRIVMSG alice :hi alice", ":alice!~alice@127.0.0.1 PRIVMSG bob :hi bob", "PRIVMSG alice :\x01ACTION waves\x01", "NOTICE alice :a notice"} {
		if !strings.HasSuffix(got[i], want) || !strings.Contains(got[i], "time=") || !strings.Contains(got[i], "msgid=") {
			t.Errorf("line %d: %q, want ...%q", i, got[i], want)
		}
	}
	// The same msgid as the echo the sender got.
	if id := tagOf(echo, "msgid"); id == "" || tagOf(got[1], "msgid") != id {
		t.Errorf("msgid: echo %q, history %q", echo, got[1])
	}

	// It follows the account, not the nick.
	bob.send("NICK bobby")
	bob.expect("NICK bobby")
	if got := historyLines(alice, "CHATHISTORY LATEST bobby * 10"); len(got) != 4 {
		t.Errorf("after bob's nick change: %q", got)
	}
	alice.send("CHATHISTORY TARGETS timestamp=2020-01-01T00:00:00.000Z timestamp=2262-01-01T00:00:00.000Z 10")
	alice.expect("CHATHISTORY TARGETS bob 20")

	// No account, no private history.
	carol.send("CHATHISTORY LATEST alice * 10")
	carol.expect("FAIL CHATHISTORY INVALID_TARGET LATEST alice :")

	// bob says no: what was kept goes, and nothing new is kept.
	bob.send("PRIVATEHISTORY")
	bob.expect("Private chat history is ON for bob")
	bob.send("PRIVATEHISTORY OFF")
	bob.expect("Private chat history is now OFF for bob")
	if got := historyLines(alice, "CHATHISTORY LATEST bobby * 10"); len(got) != 0 {
		t.Errorf("kept after OFF: %q", got)
	}
	bob.send("PRIVMSG alice :not kept")
	alice.expect("not kept")
	if got := historyLines(alice, "CHATHISTORY LATEST bobby * 10"); len(got) != 0 {
		t.Errorf("stored after OFF: %q", got)
	}
	var off bool
	s.do(func() { off = s.pmOff["bob"] })
	if !off {
		t.Errorf("OFF not remembered")
	}
	bob.send("PRIVATEHISTORY ON")
	bob.expect("Private chat history is now ON for bob")
	bob.send("PRIVMSG alice :kept again")
	alice.expect("kept again")
	if got := historyLines(alice, "CHATHISTORY LATEST bobby * 10"); len(got) != 1 {
		t.Errorf("after ON: %q", got)
	}

	// A dropped account takes its conversations with it.
	bob.send("NS DROP bob")
	bob.expect("bob has been dropped.")
	var n int
	s.do(func() { n = len(s.hist.store.Conversations()) })
	if n != 0 {
		t.Errorf("%d conversation(s) left after the drop", n)
	}
}

// tagOf is the value of tag key in an IRC line, "" when it has none.
func tagOf(line, key string) string {
	if !strings.HasPrefix(line, "@") {
		return ""
	}
	for _, kv := range strings.Split(strings.SplitN(line[1:], " ", 2)[0], ";") {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

// REDACT takes a private message out of the conversation's history too,
// and the other person still hears of it.
func TestPrivateHistoryRedact(t *testing.T) {
	s := testServer(t, privateOn)
	alice := regCapLogin(t, s, "alice", append(histCaps, "echo-message", redactCap)...)
	bob := regCapLogin(t, s, "bob", "message-tags", redactCap)

	alice.send("PRIVMSG bob :oops")
	id := msgidOf(t, bob.expect("PRIVMSG bob :oops"))
	alice.send("PRIVMSG bob :keep this")
	bob.expect("PRIVMSG bob :keep this")
	bob.send("PRIVMSG alice :mine")
	bobID := msgidOf(t, alice.expect("PRIVMSG alice :mine"))

	// Only your own message (bob's went to alice, so not "to bob" either).
	alice.send("REDACT bob " + bobID)
	alice.expect("FAIL REDACT UNKNOWN_MSGID bob " + bobID + " ")
	alice.send("REDACT alice " + bobID)
	alice.expect("FAIL REDACT REDACT_FORBIDDEN alice " + bobID + " ")

	alice.send("REDACT bob " + id + " :typo")
	bob.expect(":alice!~alice@127.0.0.1 REDACT bob " + id + " :typo")
	alice.expect("REDACT bob " + id)
	got := historyLines(alice, "CHATHISTORY LATEST bob * 10")
	if len(got) != 2 || !strings.HasSuffix(got[0], ":keep this") || !strings.HasSuffix(got[1], ":mine") {
		t.Errorf("history after REDACT: %q", got)
	}

	// Forgotten by the server (too old, or a restart): history still has
	// it, but it is too late to take back, and it stays.
	alice.send("PRIVMSG bob :old one")
	old := msgidOf(t, bob.expect("PRIVMSG bob :old one"))
	s.do(func() { delete(s.recent.by, old); delete(s.recent.by, bobID) })
	alice.send("REDACT bob " + old)
	alice.expect("FAIL REDACT REDACT_WINDOW_EXPIRED bob " + old + " ")
	alice.send("REDACT bob " + bobID)
	alice.expect("FAIL REDACT REDACT_FORBIDDEN bob " + bobID + " ")
	if got := historyLines(alice, "CHATHISTORY LATEST bob * 10"); len(got) != 3 {
		t.Errorf("history after refused REDACTs: %q", got)
	}
}

// An account rename (NS SET DISPLAY) takes the account's conversations
// and its PRIVATEHISTORY OFF along to the new name.
func TestPrivateHistoryAccountRename(t *testing.T) {
	s := testServer(t, privateOn)
	alice := regCapLogin(t, s, "alice", histCaps...)
	bob := registered(t, s, "bob")
	bob.send("PRIVMSG alice :one")
	alice.expect("PRIVMSG alice :one")
	alice.send("PRIVMSG bob :two")
	bob.expect("PRIVMSG bob :two")

	g := login(t, s, "bobby")
	g.send("NS GROUP bob " + pw)
	g.expect("now")
	bob.send("NS SET DISPLAY bobby")
	bob.expect("The new display is now bobby.")
	bob.sync()

	var convs []string
	s.do(func() { convs = s.hist.store.Conversations() })
	if len(convs) != 1 || convs[0] != "*pm:alice,bobby" {
		t.Fatalf("conversations after the rename: %q", convs)
	}
	if got := historyLines(alice, "CHATHISTORY LATEST bob * 10"); len(got) != 2 {
		t.Errorf("history after the rename: %q", got)
	}

	// New lines land in the same conversation.
	bob.send("PRIVMSG alice :three")
	alice.expect("PRIVMSG alice :three")
	if got := historyLines(alice, "CHATHISTORY LATEST bob * 10"); len(got) != 3 || !strings.HasSuffix(got[2], ":three") {
		t.Errorf("history after a new line: %q", got)
	}

	// OFF moves with the name.
	bob.send("PRIVATEHISTORY OFF")
	bob.expect("Private chat history is now OFF for bobby")
	bob.send("NS SET DISPLAY bob")
	bob.expect("The new display is now bob.")
	bob.sync()
	var offOld, offNew bool
	s.do(func() { offOld, offNew = s.pmOff["bobby"], s.pmOff["bob"] })
	if offOld || !offNew {
		t.Errorf("OFF after the rename: bobby %v, bob %v", offOld, offNew)
	}
}
