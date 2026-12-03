package server

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/state"
)

// listNames sends LIST p and returns the channel names it shows.
func listNames(c *tc, p string) []string {
	c.t.Helper()
	c.send(strings.TrimSpace("LIST " + p))
	c.expect(" 321 " + c.nick + " ")
	var out []string
	for {
		l := c.expect(" " + c.nick + " ")
		if strings.Contains(l, " 323 ") {
			return out
		}
		if f := strings.Fields(l); len(f) > 3 && f[1] == "322" {
			out = append(out, f[3])
		}
	}
}

func TestListConditions(t *testing.T) {
	s := testServer(t, nil)
	bee, ember, nova := login(t, s, "Bee"), login(t, s, "ember"), login(t, s, "nova")
	joinAll("#big", bee, ember, nova)
	joinAll("#bigger", bee, ember)
	joinAll("#small", bee)
	joinAll("#bots", bee)
	joinAll("#hidden", ember)
	ember.send("MODE #hidden +s")
	bee.send("TOPIC #big :hello")
	ember.sync()
	bee.sync()

	check := func(p string, want ...string) {
		t.Helper()
		if got := listNames(bee, p); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("LIST %s: got %v, want %v", p, got, want)
		}
	}
	check("", "#big", "#bigger", "#bots", "#small")
	check(">1", "#big", "#bigger")
	check("<2", "#bots", "#small")
	check(">1,<3", "#bigger")
	check("#b*", "#big", "#bigger", "#bots")
	check("#B?G", "#big")
	check("#b*,!#bot*", "#big", "#bigger")
	check("!#b*", "#small")
	check("#small,#big", "#small", "#big") // plain names: in the order given
	check("C>60")
	check("C<60", "#big", "#bigger", "#bots", "#small")
	check("T<60", "#big") // only channels with a topic
	check("T>60")
	check(">x,#big", "#big") // a word it doesn't know is skipped

	// +s stays hidden from people outside it, masks or not; its member sees it.
	check("#hid*")
	check("#hidden")
	if got := listNames(ember, "#h*"); strings.Join(got, " ") != "#hidden" {
		t.Errorf("member LIST #h*: %v", got)
	}

	bee.send("VERSION")
	bee.expect(" ELIST=CMNTU ")
	bee.send("VERSION")
	bee.expect(" SAFELIST ")
}

// The time conditions, on channels made and topics set a while ago.
func TestListFilterTimes(t *testing.T) {
	now := time.Now()
	old := &state.Channel{Name: "#old", TS: now.Add(-2 * time.Hour).Unix(), Topic: "hi", TopicAt: now.Add(-90 * time.Minute)}
	young := &state.Channel{Name: "#young", TS: now.Add(-5 * time.Minute).Unix()}
	for _, c := range []struct {
		p          string
		old, young bool
	}{
		{"C>60", true, false},
		{"C<60", false, true},
		{"c<10", false, true},
		{"T>60", true, false},
		{"T<60", false, false},
		{"T<120", true, false},
		{"C>1,T>60,#o*", true, false},
		{"!#old", false, true},
		{"", true, true},
	} {
		f := parseListFilter(c.p)
		if f.shows(old, now) != c.old || f.shows(young, now) != c.young {
			t.Errorf("%q: old %v young %v, want %v %v", c.p, f.shows(old, now), f.shows(young, now), c.old, c.young)
		}
	}
}

// A LIST bigger than the send queue still arrives in full: it goes out a
// part at a time, and the asker isn't dropped.
func TestListPaced(t *testing.T) {
	const n = 600 // about 40 bytes a line: three times the send queue
	s := testServer(t, func(c *config.Config) { c.Limits.MaxChannels = n })
	bee := login(t, s, "Bee")
	for i := 0; i < n; i += 50 {
		var names []string
		for j := i; j < i+50; j++ {
			names = append(names, fmt.Sprintf("#room%04d", j))
		}
		bee.send("JOIN " + strings.Join(names, ","))
		bee.expect(" 366 Bee " + names[len(names)-1] + " ")
	}
	s.do(func() { s.cfg.Limits.SendQ = 8192 })
	got := listNames(bee, "")
	if len(got) != n || got[0] != "#room0000" || got[n-1] != fmt.Sprintf("#room%04d", n-1) {
		t.Fatalf("LIST gave %d channels (%v ... )", len(got), got[:min(3, len(got))])
	}
	bee.sync() // still connected

	// A new LIST stops the one still going: only one 323 comes.
	bee.send("LIST")
	bee.send("LIST #room0001")
	bee.expect(" 322 Bee #room0001 ")
	bee.expect(" 323 Bee ")
	bee.quiet(" 323 Bee ")
}

// A labeled LIST bigger than the send queue is paced too, and still comes
// as one labeled-response batch with every line, and nothing after it.
func TestListLabeledPaced(t *testing.T) {
	const n = 600
	s := testServer(t, func(c *config.Config) { c.Limits.MaxChannels = n })
	bee := capLogin(t, s, "Bee", "labeled-response", "batch")
	for i := 0; i < n; i += 50 {
		var names []string
		for j := i; j < i+50; j++ {
			names = append(names, fmt.Sprintf("#room%04d", j))
		}
		bee.send("JOIN " + strings.Join(names, ","))
		bee.expect(" 366 Bee " + names[len(names)-1] + " ")
	}
	s.do(func() { s.cfg.Limits.SendQ = 8192 })
	bee.send("@label=big LIST")
	start := bee.expect("BATCH +")
	m := regexp.MustCompile(`^@label=big :irc\.test\.local BATCH \+(\S+) labeled-response$`).FindStringSubmatch(start)
	if m == nil {
		t.Fatalf("bad batch start: %s", start)
	}
	tag := "@batch=" + m[1] + " "
	if l := bee.next(); !strings.HasPrefix(l, tag) || !strings.Contains(l, " 321 Bee ") {
		t.Fatalf("first line: %s", l)
	}
	got := 0
	for {
		l := bee.next()
		if !strings.HasPrefix(l, tag) {
			t.Fatalf("line outside the batch: %s", l)
		}
		if strings.Contains(l, " 323 Bee ") {
			break
		}
		if !strings.Contains(l, " 322 Bee #room") {
			t.Fatalf("unexpected line: %s", l)
		}
		got++
	}
	if got != n {
		t.Errorf("%d channels in the batch, want %d", got, n)
	}
	bee.expect(":irc.test.local BATCH -" + m[1])
	bee.send("PING :after")
	if l := bee.next(); !strings.Contains(l, "PONG") {
		t.Errorf("after the batch: %s (an ACK or second batch?)", l)
	}

	// A labeled LIST replaced by a new one: its batch is closed, the new
	// one runs to its end.
	bee.send("@label=one LIST")
	bee.send("@label=two LIST #room0001")
	first := regexp.MustCompile(`^@label=one :irc\.test\.local BATCH \+(\S+) `).FindStringSubmatch(bee.expect("BATCH +"))
	if first == nil {
		t.Fatal("no batch for the first LIST")
	}
	bee.expect(":irc.test.local BATCH -" + first[1])
	second := regexp.MustCompile(`^@label=two :irc\.test\.local BATCH \+(\S+) `).FindStringSubmatch(bee.expect("BATCH +"))
	if second == nil {
		t.Fatal("no batch for the second LIST")
	}
	bee.expect("@batch=" + second[1] + " :irc.test.local 322 Bee #room0001 ")
	bee.expect("@batch=" + second[1] + " :irc.test.local 323 Bee ")
	bee.expect(":irc.test.local BATCH -" + second[1])
	bee.quiet(" 323 Bee ")
}

// Without labeled-response nothing changes: no batch.
func TestListUnlabeledNoBatch(t *testing.T) {
	s := testServer(t, nil)
	bee := capLogin(t, s, "Bee", "batch")
	bee.send("JOIN #a")
	bee.expect(" 366 Bee #a ")
	bee.send("LIST")
	if l := bee.next(); !strings.HasPrefix(l, ":irc.test.local 321 Bee ") {
		t.Errorf("start: %s", l)
	}
	if l := bee.next(); !strings.HasPrefix(l, ":irc.test.local 322 Bee #a ") {
		t.Errorf("channel: %s", l)
	}
	if l := bee.next(); !strings.HasPrefix(l, ":irc.test.local 323 Bee ") {
		t.Errorf("end: %s", l)
	}
	bee.quiet("BATCH")
}
