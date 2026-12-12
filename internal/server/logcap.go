package server

import (
	"sort"
	"strconv"
	"time"
)

// Flood cap for log + oper notice lines that a retrying client can repeat
// thousands of times a minute (a bridge retrying people over the session
// limit): at most logCapMax lines per key in logCapWindow, then one
// "Rejected N more ..." line. A key that keeps hitting after that goes
// quiet: one summary per logCapQuiet until a quiet window has no hits.
// The same windows as services' #services cap (internal/services/logevents.go).
// Used on the event loop only, so no locking.
const (
	logCapWindow = 10 * time.Second
	logCapMax    = 5
	logCapQuiet  = time.Minute
)

// logCap counts the lines of each key in its current window.
type logCap struct {
	m map[string]*logCapWin
}

// logCapWin is one key's current window.
type logCapWin struct {
	start   time.Time
	n       int
	dropped int
	letter  byte   // the oper notice letter of the lines
	label   string // what the summary names (the clone key)
	reason  string // why they were rejected, for the summary
	quiet   bool   // still hitting after a capped window: summaries only
}

// logCapLine is a summary line to write.
type logCapLine struct {
	letter byte
	text   string
}

func (w *logCapWin) window() time.Duration {
	if w.quiet {
		return logCapQuiet
	}
	return logCapWindow
}

// hit counts a line for key and says whether to write it; sums are the
// summaries of a window that just ended, to write first.
func (l *logCap) hit(key string, letter byte, label, reason string, now time.Time) (show bool, sums []logCapLine) {
	if l.m == nil {
		l.m = make(map[string]*logCapWin)
	}
	w := l.m[key]
	if w != nil && now.Sub(w.start) >= w.window() {
		w, sums = l.close(key, w, now, sums)
	}
	if w == nil {
		w = &logCapWin{start: now, letter: letter, label: label, reason: reason}
		l.m[key] = w
	}
	w.n++
	if w.quiet || w.n > logCapMax {
		w.dropped++
		return false, sums
	}
	return true, sums
}

// close ends w's window with its summary. A window that held lines back is
// followed by a quiet one (returned); otherwise key is cleared and its next
// line shows again.
func (l *logCap) close(key string, w *logCapWin, now time.Time, sums []logCapLine) (*logCapWin, []logCapLine) {
	if w.dropped == 0 {
		delete(l.m, key)
		return nil, sums
	}
	text := "Rejected " + strconv.Itoa(w.dropped) + " more connections from " + w.label + " (" + w.reason + ")"
	if w.quiet {
		text += " in the last minute"
	}
	sums = append(sums, logCapLine{letter: w.letter, text: text})
	next := &logCapWin{start: now, letter: w.letter, label: w.label, reason: w.reason, quiet: true}
	l.m[key] = next
	return next, sums
}

// flush closes the windows that are over (from the tick), so a storm that
// stopped still gets its last summary.
func (l *logCap) flush(now time.Time) []logCapLine {
	if len(l.m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(l.m))
	for k := range l.m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sums []logCapLine
	for _, k := range keys {
		if w := l.m[k]; now.Sub(w.start) >= w.window() {
			_, sums = l.close(k, w, now, sums)
		}
	}
	return sums
}

// snoMaxPerIP writes a "rejected: maxperip limit exceeded" line (log +
// oper notice a) under the cap of the clone key key.
func (s *Server) snoMaxPerIP(key, format string, args ...any) {
	show, sums := s.logCaps.hit("maxperip "+key, 'a', key, "maxperip limit exceeded", time.Now())
	for _, x := range sums {
		s.sno(x.letter, "%s", x.text)
	}
	if show {
		s.sno('a', format, args...)
	}
}

// logCapTick writes the summaries of windows that are over. On the loop.
func (s *Server) logCapTick(now time.Time) {
	for _, x := range s.logCaps.flush(now) {
		s.sno(x.letter, "%s", x.text)
	}
}
