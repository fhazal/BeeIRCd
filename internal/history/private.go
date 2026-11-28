package history

import (
	"sort"
	"strings"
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
