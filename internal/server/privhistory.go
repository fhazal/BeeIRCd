package server

// Private chat history ([history] private, off by default): PRIVMSG and
// NOTICE between two people logged in to accounts, kept for
// [history] private_days for CHATHISTORY with a nick. A conversation is
// kept under the two account names, so it follows people across nick
// changes and devices; when an account is renamed, its conversations and
// its PRIVATEHISTORY OFF move to the new name. Only the server that runs services keeps it, and
// only for people connected to it: its database holds every account and
// every PRIVATEHISTORY OFF, so nothing is kept for someone who said no.
// Never kept: messages to or from services and BotServ bots, CTCP other
// than ACTION, TAGMSG.

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/history"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// privateHistoryOn reports whether private history is kept here.
func (s *Server) privateHistoryOn() bool {
	return s.cfg.History.Private && !s.svc.Off()
}

// privateLimit is what one conversation keeps.
func (s *Server) privateLimit() history.Limit {
	days := s.cfg.History.PrivateDays
	if days <= 0 {
		days = 7
	}
	return history.Limit{Lines: s.cfg.History.MaxLinesRegistered, Age: time.Duration(days) * 24 * time.Hour}
}

// loadPrivateHistoryOff reads who said PRIVATEHISTORY OFF. The first
// history sweep then runs at once, so the saved history follows the
// current settings straight away.
func (s *Server) loadPrivateHistoryOff() {
	off, err := s.store.PrivateHistoryOff()
	if err != nil {
		s.log.Printf("services database: private history list: %v", err)
		off = map[string]bool{}
	}
	s.pmOff = off
	s.hist.lastSweep = time.Time{}
}

// isCTCPNotAction reports whether text is a CTCP other than ACTION.
func isCTCPNotAction(text string) bool {
	rest, ok := strings.CutPrefix(text, "\x01")
	if !ok {
		return false
	}
	word, _, _ := strings.Cut(strings.TrimSuffix(rest, "\x01"), " ")
	return !strings.EqualFold(word, "ACTION")
}

// recordPrivate keeps o, sent by c to t (on this server), when private
// history is on and both of them may have it kept.
func (s *Server) recordPrivate(c *Client, t *state.User, o *outMsg) {
	if !s.privateHistoryOn() {
		return
	}
	if v := o.msg.Command; v != "PRIVMSG" && v != "NOTICE" {
		return
	}
	u := c.user
	if u == nil || u.Account == "" || t.Account == "" || u.Service || t.Service || s.svc.IsBot(t) || s.svc.IsBot(u) || !s.ours(t.UID) {
		return
	}
	a, b := irc.Fold(u.Account), irc.Fold(t.Account)
	if a == b || s.pmOff[a] || s.pmOff[b] {
		return
	}
	key, lim := history.PrivateKey(a, b), s.privateLimit()
	s.eachHistoryLine(o, func(l *outMsg) {
		if isCTCPNotAction(l.msg.Param(1)) {
			return
		}
		s.hist.store.Add(key, lim, historyLine(l, t.Nick))
		s.hist.dirty = true
	})
}

// accountExists reports whether the (case-folded) account name is still
// an account here.
func (s *Server) accountExists(name string) bool {
	a, _ := s.store.AccountByNick(name)
	return a != nil && irc.Fold(a.Name) == name
}

// peerAccount is the account a CHATHISTORY nick stands for: the account
// of whoever uses that nick now, else the account owning it.
func (s *Server) peerAccount(nick string) string {
	if u := s.net.UserByNick(nick); u != nil && u.Account != "" {
		return irc.Fold(u.Account)
	}
	if a, _ := s.store.AccountByNick(nick); a != nil {
		return irc.Fold(a.Name)
	}
	return ""
}

// privateKeyFor is the conversation of c with nick; false when private
// history isn't kept here, c isn't logged in or nick is nobody's.
func (s *Server) privateKeyFor(c *Client, nick string) (string, bool) {
	if !s.privateHistoryOn() || c.user.Account == "" || !irc.ValidNick(nick, s.cfg.Limits.NickLen) {
		return "", false
	}
	peer := s.peerAccount(nick)
	if peer == "" {
		return "", false
	}
	return history.PrivateKey(irc.Fold(c.user.Account), peer), true
}

// privateConversations lists c's conversations for CHATHISTORY TARGETS.
func (s *Server) privateConversations(c *Client) []string {
	if !s.privateHistoryOn() || c.user.Account == "" {
		return nil
	}
	return s.hist.store.ConversationsOf(irc.Fold(c.user.Account))
}

// privateTargetName is how CHATHISTORY TARGETS names a conversation key
// to c: the other person's account. Channel names come back as they are.
func (s *Server) privateTargetName(c *Client, key string) string {
	a, b, ok := history.PrivatePair(key)
	if !ok {
		return key
	}
	peer := a
	if a == irc.Fold(c.user.Account) {
		peer = b
	}
	if acc, _ := s.store.AccountByNick(peer); acc != nil {
		return acc.Name
	}
	return peer
}

// privateSweep drops conversations nobody may keep any more: private
// history turned off, someone said PRIVATEHISTORY OFF, or an account is
// gone (dropped or expired). The rest get today's private_days.
func (s *Server) privateSweep() {
	convs := s.hist.store.Conversations()
	if len(convs) == 0 {
		return
	}
	on, lim := s.privateHistoryOn(), s.privateLimit()
	before := s.hist.store.Bytes()
	for _, k := range convs {
		a, b, _ := history.PrivatePair(k)
		if !on || s.pmOff[a] || s.pmOff[b] || !s.accountExists(a) || !s.accountExists(b) {
			s.hist.store.Drop(k)
			continue
		}
		s.hist.store.SetLimit(k, lim)
	}
	if s.hist.store.Bytes() != before {
		s.hist.dirty = true
	}
}

// privateAccountRenamed follows an account rename (services): the
// account's conversations move to the new name, merged with any kept
// there already, and a PRIVATEHISTORY OFF moves with it. The OFF stays on
// the old name too while that is still an account (NS UNGROUP of the
// account's name makes it one of its own).
func (s *Server) privateAccountRenamed(oldName, newName string) {
	old, now := irc.Fold(oldName), irc.Fold(newName)
	if old == now {
		return
	}
	if s.hist.store != nil && len(s.hist.store.ConversationsOf(old)) > 0 {
		s.hist.store.RenameAccount(old, now, s.privateLimit())
		s.hist.dirty = true
	}
	if s.pmOff[old] {
		s.setPrivateHistoryOff(now, true)
		if !s.accountExists(old) {
			s.setPrivateHistoryOff(old, false)
		}
	}
}

// setPrivateHistoryOff saves account's choice; off also forgets every
// conversation of theirs at once.
func (s *Server) setPrivateHistoryOff(account string, off bool) {
	if s.pmOff[account] == off {
		return
	}
	if off {
		s.pmOff[account] = true
	} else {
		delete(s.pmOff, account)
	}
	if err := s.store.SetPrivateHistoryOff(s.pmOff); err != nil {
		s.log.Printf("services database: private history list: %v", err)
	}
	if off {
		for _, k := range s.hist.store.ConversationsOf(account) {
			s.hist.store.Drop(k)
			s.hist.dirty = true
		}
	}
}

// cmdPrivatehistory is PRIVATEHISTORY [ON|OFF]: whether the server may
// keep your private messages for CHATHISTORY.
func (s *Server) cmdPrivatehistory(c *Client, m irc.Message) {
	if !s.privateHistoryOn() {
		s.notice(c, "This server keeps no private chat history.")
		return
	}
	acc := c.user.Account
	if acc == "" {
		s.notice(c, "Log in to your account first: private chat history is kept per account.")
		return
	}
	key := irc.Fold(acc)
	days := s.privateLimit().Age / (24 * time.Hour)
	switch strings.ToUpper(m.Param(0)) {
	case "":
		if s.pmOff[key] {
			s.notice(c, "Private chat history is OFF for "+acc+": your private messages are not kept. PRIVATEHISTORY ON turns it on.")
		} else {
			s.notice(c, "Private chat history is ON for "+acc+": private messages with other logged-in people are kept for "+strconv.Itoa(int(days))+" days so your devices can fetch them. PRIVATEHISTORY OFF stops it and deletes what is kept.")
		}
	case "ON":
		s.setPrivateHistoryOff(key, false)
		s.notice(c, "Private chat history is now ON for "+acc+" (kept "+strconv.Itoa(int(days))+" days).")
	case "OFF":
		s.setPrivateHistoryOff(key, true)
		s.notice(c, "Private chat history is now OFF for "+acc+": nothing is kept and what was kept is deleted.")
	default:
		s.notice(c, "Use PRIVATEHISTORY ON or PRIVATEHISTORY OFF.")
	}
}
