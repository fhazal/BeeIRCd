package server

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/history"
	"github.com/fhazal/beeircd/internal/link"
)

// pmPair is a hub (services) and a leaf, linked, with [history] private
// on both, once the leaf has the hub's PRIVATEHISTORY OFF list.
func pmPair(t *testing.T) (hub, leaf *linkNode) {
	t.Helper()
	hub, leaf = linkedPair(t)
	for _, n := range []*linkNode{hub, leaf} {
		n.s.onLoop(func() { n.s.cfg.History.Private = true })
	}
	waitLink(t, "the leaf has the list", func() bool { known, _ := pmState(leaf); return known })
	return hub, leaf
}

// pmState is whether n has a list and who is OFF on it.
func pmState(n *linkNode) (known bool, off map[string]bool) {
	n.s.onLoop(func() { known, off = n.s.pmKnown || !n.s.svc.Off(), maps.Clone(n.s.pmOff) })
	return known, off
}

// pmConvs are the private conversations n keeps.
func pmConvs(n *linkNode) []string {
	var out []string
	n.s.onLoop(func() { out = n.s.hist.store.Conversations() })
	return out
}

// pmUser connects nick to at with the history caps (and caps) and
// registers it with the hub's NickServ, then waits until every node in
// all has the login.
func pmUser(t *testing.T, at *linkNode, all []*linkNode, nick string, caps ...string) *tc {
	t.Helper()
	c := capLogin(t, at.s, nick, append(slices.Clone(histCaps), caps...)...)
	for _, n := range all {
		n.seen(t, nick)
	}
	c.send("NS REGISTER " + pw)
	c.expect("is now registered to you.")
	waitLink(t, nick+" logged in everywhere", func() bool {
		for _, n := range all {
			if u := n.user(nick); u == nil || u.Account != nick {
				return false
			}
		}
		return true
	})
	return c
}

// A leaf keeps private history for its own people: between two of them,
// and its side of a talk with someone on the hub (the hub keeps the
// other side). PRIVATEHISTORY OFF on the hub reaches the leaf; OFF on the
// leaf goes to the hub and counts on the leaf at once; a dropped account
// takes its conversations on the leaf with it.
func TestPrivateHistoryLeaf(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	ann := pmUser(t, leaf, both, "ann")
	bob := pmUser(t, leaf, both, "bob")
	cat := pmUser(t, hub, both, "cat")

	bob.send("PRIVMSG ann :hi ann")
	ann.expect("PRIVMSG ann :hi ann")
	ann.send("PRIVMSG bob :hi bob")
	bob.expect("PRIVMSG bob :hi bob")
	ann.send("PRIVMSG bob :\x01VERSION\x01") // CTCP: not kept
	bob.expect("VERSION")
	ann.send("PRIVMSG NickServ :help") // services: never kept
	ann.expect("NickServ")
	if got := historyLines(ann, "CHATHISTORY LATEST bob * 10"); len(got) != 2 || !strings.HasSuffix(got[1], ":hi bob") {
		t.Fatalf("leaf conversation: %q", got)
	}
	if c := pmConvs(hub); len(c) != 0 {
		t.Errorf("the hub kept a talk between two people on the leaf: %q", c)
	}

	cat.send("PRIVMSG ann :from the hub")
	ann.expect("PRIVMSG ann :from the hub")
	ann.send("PRIVMSG cat :from the leaf")
	cat.expect("PRIVMSG cat :from the leaf")
	if got := historyLines(ann, "CHATHISTORY LATEST cat * 10"); len(got) != 2 {
		t.Errorf("the leaf's side: %q", got)
	}
	if got := historyLines(cat, "CHATHISTORY LATEST ann * 10"); len(got) != 2 {
		t.Errorf("the hub's side: %q", got)
	}

	// OFF on the hub reaches the leaf, which forgets and keeps no more.
	cat.send("PRIVATEHISTORY OFF")
	cat.expect("Private chat history is now OFF for cat")
	waitLink(t, "the leaf has cat's OFF", func() bool { _, off := pmState(leaf); return off["cat"] })
	if got := historyLines(ann, "CHATHISTORY LATEST cat * 10"); len(got) != 0 {
		t.Errorf("kept on the leaf after OFF: %q", got)
	}
	cat.send("PRIVMSG ann :not kept")
	ann.expect("not kept")
	if got := historyLines(ann, "CHATHISTORY LATEST cat * 10"); len(got) != 0 {
		t.Errorf("stored on the leaf after OFF: %q", got)
	}
	var saved map[string]bool
	leaf.s.onLoop(func() { saved, _, _ = leaf.s.store.LinkPrivateHistoryOff() })
	if !saved["cat"] {
		t.Errorf("the leaf's saved copy: %v", saved)
	}

	// OFF on the leaf: at once there, and on to the hub.
	bob.send("PRIVATEHISTORY OFF")
	bob.expect("Private chat history is now OFF for bob")
	if got := historyLines(ann, "CHATHISTORY LATEST bob * 10"); len(got) != 0 {
		t.Errorf("kept after bob's OFF: %q", got)
	}
	waitLink(t, "the hub has bob's OFF", func() bool { _, off := pmState(hub); return off["bob"] })
	bob.send("PRIVATEHISTORY")
	bob.expect("Private chat history is OFF for bob")
	bob.send("PRIVATEHISTORY ON")
	bob.expect("Private chat history is now ON for bob")
	waitLink(t, "bob's ON everywhere", func() bool {
		_, h := pmState(hub)
		_, l := pmState(leaf)
		return !h["bob"] && !l["bob"]
	})
	bob.send("PRIVMSG ann :kept again")
	ann.expect("kept again")
	if got := historyLines(ann, "CHATHISTORY LATEST bob * 10"); len(got) != 1 {
		t.Errorf("after ON: %q", got)
	}

	// A dropped account takes its conversations on the leaf with it.
	bob.send("NS DROP bob")
	bob.expect("bob has been dropped.")
	waitLink(t, "bob's conversations gone from the leaf", func() bool {
		return !slices.Contains(pmConvs(leaf), history.PrivateKey("ann", "bob"))
	})
}

// REDACT of a PM between the hub and the leaf takes the line out of both
// servers' copies.
func TestPrivateHistoryLeafRedact(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	ann := pmUser(t, leaf, both, "ann", redactCap)
	cat := pmUser(t, hub, both, "cat", redactCap)
	cat.send("PRIVMSG ann :oops")
	id := msgidOf(t, ann.expect("PRIVMSG ann :oops"))
	cat.send("PRIVMSG ann :keep this")
	ann.expect("PRIVMSG ann :keep this")
	cat.send("REDACT ann " + id)
	ann.expect("REDACT ann " + id)
	if got := historyLines(ann, "CHATHISTORY LATEST cat * 10"); len(got) != 1 || !strings.HasSuffix(got[0], ":keep this") {
		t.Errorf("the leaf's copy: %q", got)
	}
	if got := historyLines(cat, "CHATHISTORY LATEST ann * 10"); len(got) != 1 || !strings.HasSuffix(got[0], ":keep this") {
		t.Errorf("the hub's copy: %q", got)
	}
}

// An account rename on the hub moves the leaf's conversations, and the
// OFF moves with the name there too.
func TestPrivateHistoryLeafRename(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	ann := pmUser(t, leaf, both, "ann")
	cat := pmUser(t, hub, both, "cat")
	cat.send("PRIVMSG ann :one")
	ann.expect("PRIVMSG ann :one")

	g := login(t, hub.s, "kitty")
	g.send("NS GROUP cat " + pw)
	g.expect("now")
	cat.send("NS SET DISPLAY kitty")
	cat.expect("The new display is now kitty.")
	waitLink(t, "moved on the leaf", func() bool {
		c := pmConvs(leaf)
		return len(c) == 1 && c[0] == history.PrivateKey("ann", "kitty")
	})
	if got := historyLines(ann, "CHATHISTORY LATEST kitty * 10"); len(got) != 1 {
		t.Errorf("history after the rename: %q", got)
	}

	cat.send("PRIVATEHISTORY OFF")
	cat.expect("Private chat history is now OFF for kitty")
	cat.send("NS SET DISPLAY cat")
	cat.expect("The new display is now cat.")
	waitLink(t, "OFF moved on the leaf", func() bool { _, off := pmState(leaf); return off["cat"] && !off["kitty"] })
}

// Until a leaf got a whole list from the services server it keeps
// nothing; half a list, or one from another server, doesn't count.
func TestPrivateHistoryLeafNeedsList(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	ann := pmUser(t, leaf, both, "ann")
	bob := pmUser(t, leaf, both, "bob")
	leaf.s.onLoop(func() { leaf.s.pmKnown, leaf.s.pmOff = false, map[string]bool{} }) // as before the first list

	bob.send("PRIVMSG ann :before the list")
	ann.expect("before the list")
	ann.send("CHATHISTORY LATEST bob * 10")
	ann.expect("FAIL CHATHISTORY INVALID_TARGET LATEST bob :")
	ann.send("PRIVATEHISTORY")
	ann.expect("This server keeps no private chat history.")
	if c := pmConvs(leaf); len(c) != 0 {
		t.Errorf("kept without a list: %q", c)
	}

	leaf.fromLink(t, ":"+hub.sid+" BEE PMHISTORY BEGIN")
	leaf.fromLink(t, ":"+hub.sid+" BEE PMHISTORY LIST :zed")
	leaf.fromLink(t, ":0XX BEE PMHISTORY END") // not the services server
	if known, _ := pmState(leaf); known {
		t.Fatalf("half a list counted")
	}
	leaf.fromLink(t, ":"+hub.sid+" BEE PMHISTORY END")
	if known, off := pmState(leaf); !known || len(off) != 1 || !off["zed"] {
		t.Fatalf("the list: %v %v", known, off)
	}
	bob.send("PRIVMSG ann :after the list")
	ann.expect("after the list")
	if got := historyLines(ann, "CHATHISTORY LATEST bob * 10"); len(got) != 1 {
		t.Errorf("after the list: %q", got)
	}
}

// While the hub is away the leaf keeps working with the list it has, and
// a change waits for the hub. The burst after the relink brings a fresh
// list, and the leaf asks about the accounts it keeps conversations of:
// one that is gone, and one registered after its oldest line, go.
func TestPrivateHistoryLeafSplit(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	op := login(t, hub.s, "op")
	netadminOn(t, hub, op, "op")
	ann := pmUser(t, leaf, both, "ann")
	bob := pmUser(t, leaf, both, "bob")
	cat := pmUser(t, hub, both, "cat")

	op.send("SQUIT leaf.test.local testing")
	waitLink(t, "leaf split", func() bool { return hub.user("ann") == nil })
	bob.send("PRIVMSG ann :while apart")
	ann.expect("while apart")
	if got := historyLines(ann, "CHATHISTORY LATEST bob * 10"); len(got) != 1 {
		t.Errorf("kept while apart: %q", got)
	}
	bob.send("PRIVATEHISTORY OFF")
	bob.expect("can't be changed right now")
	if _, off := pmState(leaf); off["bob"] {
		t.Errorf("OFF taken without the hub")
	}

	cat.send("PRIVATEHISTORY OFF") // meanwhile on the hub
	cat.expect("Private chat history is now OFF for cat")
	pmUser(t, hub, []*linkNode{hub}, "eve") // registered now
	leaf.s.onLoop(func() {
		old := history.Line{At: time.Now().Add(-time.Hour), Verb: "PRIVMSG", Text: "old"}
		leaf.s.hist.store.Add(history.PrivateKey("ann", "ghost"), leaf.s.privateLimit(), old) // no such account
		leaf.s.hist.store.Add(history.PrivateKey("ann", "eve"), leaf.s.privateLimit(), old)   // an older eve's
	})

	waitBack(t, leaf, "leaf back", func() bool { return hub.user("ann") != nil })
	waitLink(t, "the fresh list on the leaf", func() bool { _, off := pmState(leaf); return off["cat"] })
	waitLink(t, "gone accounts' conversations dropped", func() bool {
		c := pmConvs(leaf)
		return len(c) == 1 && c[0] == history.PrivateKey("ann", "bob")
	})
}

// UnrealIRCd and InspIRCd links get none of it: no list in the burst, no
// change; and a PM from someone behind such a link isn't kept (they
// couldn't say PRIVATEHISTORY OFF there).
func TestPrivateHistoryNotToUnreal(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	ann := pmUser(t, leaf, both, "ann")
	cat := pmUser(t, hub, both, "cat")
	var burst []string
	hub.s.onLoop(func() {
		for l := range hub.s.links.conns {
			l.codec = link.NewUnrealCodec()
			l.peer.Bee = false
			burst = hub.s.pmHistoryBurst(l)
		}
		hub.s.links.debug = true
	})
	if len(burst) != 0 {
		t.Errorf("burst to UnrealIRCd: %q", burst)
	}
	cat.send("PRIVATEHISTORY OFF")
	cat.expect("Private chat history is now OFF for cat")
	cat.send("PRIVATEHISTORY ON")
	cat.expect("Private chat history is now ON for cat")
	cat.send("AWAY :gone")
	cat.expect(" 306 cat ")
	waitLink(t, "the AWAY on the link", func() bool { return hub.logHas("link leaf.test.local -> ") })
	if hub.logHas("PMHISTORY") {
		t.Errorf("a PMHISTORY line went to UnrealIRCd")
	}

	ann.send("PRIVMSG cat :from Unreal")
	cat.expect("PRIVMSG cat :from Unreal")
	if got := historyLines(cat, "CHATHISTORY LATEST ann * 10"); len(got) != 0 {
		t.Errorf("kept a PM from behind an UnrealIRCd link: %q", got)
	}
}

// pmSaidHello sets whether n takes server sid as one that said BEE
// PMHISTORY HELLO, and reports what it was.
func pmSaidHello(n *linkNode, sid string, set *bool) (was bool) {
	n.s.onLoop(func() {
		if r := n.s.links.servers[sid]; r != nil {
			was = r.pmHistory
			if set != nil {
				r.pmHistory = *set
			}
		}
	})
	return was
}

// Every new server says HELLO in its burst. A BeeIRCd without it (an
// older one: its people can't say PRIVATEHISTORY OFF there) doesn't
// count: nothing of a PM with someone on it is kept, either way; and a
// leaf can't hand PRIVATEHISTORY to such a services server.
func TestPrivateHistoryOlderBeeIRCd(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	ann := pmUser(t, leaf, both, "ann")
	cat := pmUser(t, hub, both, "cat")
	if !pmSaidHello(hub, leaf.sid, nil) || !pmSaidHello(leaf, hub.sid, nil) {
		t.Fatalf("HELLO not seen")
	}

	no := false
	pmSaidHello(hub, leaf.sid, &no) // the leaf is an older BeeIRCd, as the hub sees it
	ann.send("PRIVMSG cat :to the hub")
	cat.expect("PRIVMSG cat :to the hub")
	cat.send("PRIVMSG ann :to the leaf")
	ann.expect("PRIVMSG ann :to the leaf")
	if got := historyLines(cat, "CHATHISTORY LATEST ann * 10"); len(got) != 0 {
		t.Errorf("the hub kept a PM with someone on an older BeeIRCd: %q", got)
	}
	if got := historyLines(ann, "CHATHISTORY LATEST cat * 10"); len(got) != 2 {
		t.Errorf("the leaf's side (the hub said HELLO): %q", got)
	}

	pmSaidHello(leaf, hub.sid, &no) // and the hub an older one, as the leaf sees it
	ann.send("PRIVATEHISTORY OFF")
	ann.expect("can't be changed right now")
	cat.send("PRIVMSG ann :not kept now")
	ann.expect("not kept now")
	if got := historyLines(ann, "CHATHISTORY LATEST cat * 10"); len(got) != 2 {
		t.Errorf("the leaf kept a PM with someone on an older BeeIRCd: %q", got)
	}
}

// On a server with [history] private off, PRIVATEHISTORY doesn't speak of
// days kept there; the choice still goes to the list for the servers that
// keep it.
func TestPrivateHistoryStatusWhereOff(t *testing.T) {
	hub, leaf := pmPair(t)
	both := []*linkNode{hub, leaf}
	cat := pmUser(t, hub, both, "cat")
	ann := pmUser(t, leaf, both, "ann")
	for _, n := range both {
		n.s.onLoop(func() { n.s.cfg.History.Private = false })
	}
	const elsewhere = "This server keeps no private chat history. Your choice still applies on the servers of this network that do: "

	cat.send("PRIVATEHISTORY")
	cat.expect(elsewhere + "it is ON for cat, so they may keep")
	cat.send("PRIVATEHISTORY OFF")
	cat.expect("Private chat history is now OFF for cat: nothing is kept")
	waitLink(t, "the leaf has cat's OFF", func() bool { _, off := pmState(leaf); return off["cat"] })
	cat.send("PRIVATEHISTORY")
	cat.expect(elsewhere + "it is OFF for cat, so they keep none")
	cat.send("PRIVATEHISTORY ON")
	cat.expect("Private chat history is now ON for cat on the servers of this network that keep it (this one keeps none).")

	ann.send("PRIVATEHISTORY OFF")
	ann.expect("Private chat history is now OFF for ann")
	waitLink(t, "the hub has ann's OFF", func() bool { _, off := pmState(hub); return off["ann"] })
	ann.send("PRIVATEHISTORY")
	ann.expect(elsewhere + "it is OFF for ann")
}
