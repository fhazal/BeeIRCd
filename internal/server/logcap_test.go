package server

import (
	"log"
	"strings"
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/config"
)

// A client retrying 20 times a second for 3 minutes: 5 lines, the first
// window's summary, then one summary a minute; a quiet minute resets it.
func TestLogCapStorm(t *testing.T) {
	var l logCap
	t0 := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	shown := 0
	var sums []logCapLine
	hit := func(at time.Time) {
		show, s := l.hit("maxperip fd75::/64", 'a', "fd75::/64", "maxperip limit exceeded", at)
		if show {
			shown++
		}
		sums = append(sums, s...)
	}
	var now time.Time
	for i := range 20 * 180 {
		now = t0.Add(time.Duration(i) * 50 * time.Millisecond)
		hit(now)
		if i%20 == 0 { // the server's tick
			sums = append(sums, l.flush(now)...)
		}
	}
	if shown != 5 {
		t.Fatalf("shown = %d, want 5", shown)
	}
	if len(sums) != 3 {
		t.Fatalf("summaries = %d, want 3: %+v", len(sums), sums)
	}
	if want := "Rejected 195 more connections from fd75::/64 (maxperip limit exceeded)"; sums[0].text != want || sums[0].letter != 'a' {
		t.Fatalf("first summary = %c %q", sums[0].letter, sums[0].text)
	}
	if want := "Rejected 1200 more connections from fd75::/64 (maxperip limit exceeded) in the last minute"; sums[1].text != want || sums[2].text != want {
		t.Fatalf("minute summaries = %q / %q", sums[1].text, sums[2].text)
	}
	// The storm stops: the last summary still comes from the tick.
	last := l.flush(t0.Add(190 * time.Second))
	if len(last) != 1 || !strings.HasSuffix(last[0].text, " in the last minute") {
		t.Fatalf("last summary = %+v", last)
	}
	// A quiet minute: nothing to say, and the next line shows again.
	if s := l.flush(t0.Add(251 * time.Second)); len(s) != 0 {
		t.Fatalf("quiet minute summary: %+v", s)
	}
	if len(l.m) != 0 {
		t.Fatalf("key kept after a quiet minute: %+v", l.m)
	}
	if show, s := l.hit("maxperip fd75::/64", 'a', "fd75::/64", "maxperip limit exceeded", t0.Add(252*time.Second)); !show || len(s) != 0 {
		t.Fatalf("after reset: show=%v sums=%+v", show, s)
	}
}

// A few lines in a window: all shown, no summary.
func TestLogCapUnderLimit(t *testing.T) {
	var l logCap
	t0 := time.Now()
	for i := range logCapMax {
		if show, s := l.hit("k", 'a', "k", "r", t0.Add(time.Duration(i)*time.Second)); !show || len(s) != 0 {
			t.Fatalf("hit %d: show=%v sums=%+v", i, show, s)
		}
	}
	if s := l.flush(t0.Add(time.Minute)); len(s) != 0 || len(l.m) != 0 {
		t.Fatalf("flush: %+v, left %d", s, len(l.m))
	}
}

// A person WEBIRC refuses (over the session limit) gets no
// "webirc ...: ... is ..." log line; one let in still does.
func TestWebircLogOnlyAdmitted(t *testing.T) {
	buf := &syncBuf{}
	s := testServerWith(t, func(c *config.Config) { webircGW()(c); c.Limits.SessionLimit = 1 },
		func(s *Server) { s.log = log.New(buf, "", 0) })
	viaGateway(t, s, "A1", "203.0.113.7").expect(" 001 A1 ")
	viaGateway(t, s, "A2", "203.0.113.7").expect("Too many connections from your IP")
	out := buf.String()
	line := "webirc beeroom: 127.0.0.1 is 203.0.113.7 (user.example.net)"
	if n := strings.Count(out, line); n != 1 {
		t.Fatalf("%q logged %d times, want 1:\n%s", line, n, out)
	}
	if !strings.Contains(out, "Client [Unknown user] with IP 203.0.113.7 rejected: maxperip limit exceeded (2 local, max 1) (WEBIRC beeroom)") {
		t.Fatalf("no maxperip line:\n%s", out)
	}
}
