package history

import (
	"sort"
	"strings"
	"time"
)

// Private conversations ([history] private): PRIVMSG and NOTICE between
// two logged-in accounts live in the same store as channels, under a key
// no channel name can have, made from the two (case-folded) account
// names. So they follow people across nick changes and devices, and they
// share the memory cap, the expiry and the encrypted file.

const privPrefix = "*pm:"

// PrivateKey is the store key of the conversation between accounts a and
// b (already case-folded); the order doesn't matter.
func PrivateKey(a, b string) string {
	if b < a {
		a, b = b, a
	}
	return privPrefix + a + "," + b
}

// IsPrivate reports whether a store key is a private conversation.
func IsPrivate(name string) bool { return strings.HasPrefix(name, privPrefix) }

// PrivatePair returns the two accounts of a private conversation key.
func PrivatePair(name string) (a, b string, ok bool) {
	rest, ok := strings.CutPrefix(name, privPrefix)
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ",")
}

// Conversations lists the keys of every private conversation, sorted.
func (s *Store) Conversations() []string {
	var out []string
	for _, l := range s.logs {
		if IsPrivate(l.name) {
			out = append(out, l.name)
		}
	}
	sort.Strings(out)
	return out
}

// ConversationsOf lists the keys of account's (case-folded) private
// conversations.
func (s *Store) ConversationsOf(account string) []string {
	var out []string
	for _, k := range s.Conversations() {
		if a, b, _ := PrivatePair(k); a == account || b == account {
			out = append(out, k)
		}
	}
	return out
}

// Oldest is when the oldest line kept under name was sent; zero when
// there is none.
func (s *Store) Oldest(name string) time.Time {
	if l := s.lines(name); len(l) > 0 {
		return l[0].At
	}
	return time.Time{}
}

// RenameAccount moves every private conversation of account old to the
// name new (both case-folded), after an account rename. A conversation
// already kept under the new key is merged in, in time order, then cut to
// limit. One between old and new themselves would be a talk with oneself,
// so it is dropped.
func (s *Store) RenameAccount(old, new string, limit Limit) {
	if old == new {
		return
	}
	now := time.Now()
	for _, k := range s.ConversationsOf(old) {
		a, b, _ := PrivatePair(k)
		peer := a
		if a == old {
			peer = b
		}
		if peer == new || peer == old {
			s.Drop(k)
			continue
		}
		from := s.logs[s.fold(k)]
		delete(s.logs, s.fold(k))
		to := PrivateKey(new, peer)
		into := s.logs[s.fold(to)]
		if into == nil {
			from.name, from.limit = to, limit
			s.logs[s.fold(to)] = from
			s.trim(from, now)
			continue
		}
		// A fresh slice: replays may hold the old one.
		lines := make([]Line, 0, len(into.lines)+len(from.lines))
		lines = append(append(lines, into.lines...), from.lines...)
		sort.SliceStable(lines, func(i, j int) bool { return lines[i].At.Before(lines[j].At) })
		into.lines, into.bytes, into.limit = lines, into.bytes+from.bytes, limit
		s.trim(into, now)
	}
	for _, k := range s.ConversationsOf(new) {
		if s.Lines(k) == 0 {
			s.Drop(k)
		}
	}
	s.enforceCap()
}
