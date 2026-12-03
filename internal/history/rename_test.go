package history

import (
	"strings"
	"testing"
	"time"
)

// Rename moves a channel's history to the new name, lines and all.
func TestRename(t *testing.T) {
	s := New(0, strings.ToLower)
	lim := Limit{Lines: 100, Age: 24 * time.Hour}
	fill(s, "#old", 3, lim)
	fill(s, "#new", 5, lim) // a stale history under the new name gives way
	before := s.bytes
	s.Rename("#OLD", "#New")
	if got := texts(s.Latest("#old", Ref{Star: true}, 10)); got != "" {
		t.Errorf("old name still answers: %q", got)
	}
	got := s.Latest("#new", Ref{Star: true}, 10)
	if texts(got) != "0,1,2" {
		t.Fatalf("new name: %q", texts(got))
	}
	for _, l := range got {
		if l.Target != "#New" {
			t.Errorf("line target %q", l.Target)
		}
	}
	if s.bytes >= before {
		t.Errorf("bytes %d not below %d after the stale history went", s.bytes, before)
	}
	s.Rename("#new", "#NEW") // case only
	if got := s.Latest("#new", Ref{Star: true}, 10); len(got) != 3 || got[0].Target != "#NEW" {
		t.Errorf("case change: %+v", got)
	}
	s.Rename("#nothing", "#else") // no history: nothing happens
}

// RenameAccount moves an account's conversations, merging with one kept
// under the new name already in time order, within the limit.
func TestRenameAccount(t *testing.T) {
	s := New(0, strings.ToLower)
	lim := Limit{Lines: 3}
	add := func(key string, sec int, text string) {
		s.Add(key, lim, Line{At: t0.Add(time.Duration(sec) * time.Second), Verb: "PRIVMSG", Target: "x", Text: text})
	}
	add(PrivateKey("old", "carol"), 1, "a")
	add(PrivateKey("old", "carol"), 3, "c")
	add(PrivateKey("new", "carol"), 2, "b")
	add(PrivateKey("new", "carol"), 4, "d")
	add(PrivateKey("old", "dave"), 1, "x")
	add(PrivateKey("old", "new"), 1, "self")
	before := s.Bytes()

	s.RenameAccount("old", "new", lim)
	if got := s.Conversations(); strings.Join(got, " ") != "*pm:carol,new *pm:dave,new" {
		t.Fatalf("conversations: %q", got)
	}
	if got := texts(s.Latest(PrivateKey("new", "carol"), Ref{Star: true}, 10)); got != "b,c,d" {
		t.Errorf("merged: %s", got)
	}
	if got := texts(s.Latest(PrivateKey("new", "dave"), Ref{Star: true}, 10)); got != "x" {
		t.Errorf("moved: %s", got)
	}
	if s.Bytes() >= before || s.Bytes() <= 0 {
		t.Errorf("bytes %d (before %d)", s.Bytes(), before)
	}
}

// Oldest is the time of the first line kept under a name.
func TestOldest(t *testing.T) {
	s := New(0, strings.ToLower)
	lim := Limit{Lines: 2}
	if !s.Oldest(PrivateKey("a", "b")).IsZero() {
		t.Errorf("nothing kept, yet a time")
	}
	for sec := 1; sec <= 3; sec++ {
		s.Add(PrivateKey("a", "b"), lim, Line{At: t0.Add(time.Duration(sec) * time.Second), Verb: "PRIVMSG", Text: "x"})
	}
	if got := s.Oldest(PrivateKey("b", "a")); !got.Equal(t0.Add(2 * time.Second)) {
		t.Errorf("oldest %v, want the second line's (the first was cut)", got)
	}
}
