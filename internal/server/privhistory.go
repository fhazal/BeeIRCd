package server

// Private chat history ([history] private, off by default): PRIVMSG and
// NOTICE between two people logged in to accounts, kept for
// [history] private_days for CHATHISTORY with a nick. A conversation is
// kept under the two account names, so it follows people across nick
// changes and devices; when an account is renamed, its conversations and
// its PRIVATEHISTORY OFF move to the new name.
//
// Each BeeIRCd server with it on keeps it for its own people: a talk
// between people on two servers is kept on both, each for its own side.
// Someone on another server counts only when that server is a BeeIRCd that
// said it has all this (HELLO), where they can say PRIVATEHISTORY OFF; on
// a server with [history] private off, PRIVATEHISTORY still takes the
// choice, for the servers that keep it. The server that runs services holds the
// one list of who said PRIVATEHISTORY OFF (its database); the other BeeIRCd
// servers get a copy over the link, pass PRIVATEHISTORY ON/OFF on to it,
// and keep nothing until they got the list once (privhistory_link.go).
// So nothing is kept for someone who said no.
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

// privateHistoryOn reports whether private history is kept here: it is
// on, and this server runs services or has the list from the server that
// does.
func (s *Server) privateHistoryOn() bool {
	return s.cfg.History.Private && (!s.svc.Off() || s.pmKnown)
}

// privateLimit is what one conversation keeps.
func (s *Server) privateLimit() history.Limit {
	days := s.cfg.History.PrivateDays
	if days <= 0 {
		days = 7
	}
	return history.Limit{Lines: s.cfg.History.MaxLinesRegistered, Age: time.Duration(days) * 24 * time.Hour}
}

// loadPrivateHistoryOff reads who said PRIVATEHISTORY OFF: the services
// database's list, or on a server without services the copy it last got
// from the services server. The first history sweep then runs at once, so
// the saved history follows the current settings straight away.
func (s *Server) loadPrivateHistoryOff() {
	var off map[string]bool
	var err error
	if s.cfg.Services.On() {
		off, err = s.store.PrivateHistoryOff()
	} else {
		off, s.pmKnown, err = s.store.LinkPrivateHistoryOff()
	}
	if err != nil {
		s.log.Printf("services database: private history list: %v", err)
		off, s.pmKnown = map[string]bool{}, false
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

// recordPrivate keeps o, sent by u to t, when private history is on, one
// of them is on this server and both of them may have it kept. It runs
// once per message on each server: on the sender's, and on the
// receiver's when that is another one.
func (s *Server) recordPrivate(u, t *state.User, o *outMsg) {
	if !s.privateHistoryOn() {
		return
	}
	if v := o.msg.Command; v != "PRIVMSG" && v != "NOTICE" {
		return
	}
	if u == nil || t == nil || u.Account == "" || t.Account == "" || u.Service || t.Service || s.svc.IsBot(t) || s.svc.IsBot(u) {
		return
	}
	if !s.ours(u.UID) && !s.ours(t.UID) || !s.pmCounts(u) || !s.pmCounts(t) {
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

// pmCounts reports whether u's private messages may be kept here: u is on
// this server, or on a BeeIRCd server that said BEE PMHISTORY HELLO, where
// they can say PRIVATEHISTORY OFF. On UnrealIRCd, InspIRCd or an older
// BeeIRCd they couldn't, so nothing of theirs is kept.
func (s *Server) pmCounts(u *state.User) bool {
	if s.ours(u.UID) {
		return true
	}
	r := s.links.servers[uidServer(u.UID)]
	return r != nil && r.pmHistory && r.via != nil && r.via.peer.Bee
}

// accountExists reports whether the (case-folded) account name is still
// an account here.
func (s *Server) accountExists(name string) bool {
	a, _ := s.store.AccountByNick(name)
	return a != nil && irc.Fold(a.Name) == name
}

// peerAccount is the account a CHATHISTORY nick stands for: the account
// of whoever uses that nick now, else the account owning it. A server
// without services has no accounts of its own: there it is the account
// named like the nick.
func (s *Server) peerAccount(nick string) string {
	if u := s.net.UserByNick(nick); u != nil && u.Account != "" {
		return irc.Fold(u.Account)
	}
	if s.svc.Off() {
		return irc.Fold(nick)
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
	if s.svc.Off() {
		// No accounts here: as written by whoever uses that name now.
		if u := s.net.UserByNick(peer); u != nil && irc.Fold(u.Account) == peer {
			return u.Account
		}
		return peer
	}
	if acc, _ := s.store.AccountByNick(peer); acc != nil {
		return acc.Name
	}
	return peer
}

// privateSweep drops conversations nobody may keep any more: private
// history turned off, someone said PRIVATEHISTORY OFF, or an account is
// gone (dropped or expired; a server without services hears that from
// the one with them, see privateGone). The rest get today's private_days.
func (s *Server) privateSweep() {
	convs := s.hist.store.Conversations()
	if len(convs) == 0 {
		return
	}
	on, lim, here := s.privateHistoryOn(), s.privateLimit(), !s.svc.Off()
	before := s.hist.store.Bytes()
	for _, k := range convs {
		a, b, _ := history.PrivatePair(k)
		if !on || s.pmOff[a] || s.pmOff[b] || here && (!s.accountExists(a) || !s.accountExists(b)) {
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
// account's name makes it one of its own). The other BeeIRCd servers do
// the same (RENAME, then the OFF changes).
func (s *Server) privateAccountRenamed(oldName, newName string) {
	old, now := irc.Fold(oldName), irc.Fold(newName)
	if old == now {
		return
	}
	s.linkPMHistory(nil, s.cfg.Server.SID, "RENAME", old, now)
	s.privateRename(old, now)
	if s.pmOff[old] {
		s.setPrivateHistoryOff(now, true)
		if !s.accountExists(old) {
			s.setPrivateHistoryOff(old, false)
		}
	}
}

// privateRename moves the conversations of account old to new (both
// case-folded).
func (s *Server) privateRename(old, now string) {
	if s.hist.store != nil && len(s.hist.store.ConversationsOf(old)) > 0 {
		s.hist.store.RenameAccount(old, now, s.privateLimit())
		s.hist.dirty = true
	}
}

// privateAccountDropped follows an account that is gone (services): our
// own conversations of it go at the next sweep; the other BeeIRCd servers
// are told (GONE).
func (s *Server) privateAccountDropped(name string) {
	s.linkPMHistory(nil, s.cfg.Server.SID, "GONE", irc.Fold(name))
}

// setPrivateHistoryOff saves account's choice on the server that runs
// services and tells the other BeeIRCd servers; off also forgets every
// conversation of theirs at once.
func (s *Server) setPrivateHistoryOff(account string, off bool) {
	if s.pmSet(account, off) {
		s.linkPMHistory(nil, s.cfg.Server.SID, pmVerb(off), account)
	}
}

// pmSet keeps account's choice in the list here and saves the list; off
// also forgets every conversation of theirs at once. It reports whether
// anything changed.
func (s *Server) pmSet(account string, off bool) bool {
	if s.pmOff[account] == off {
		return false
	}
	if off {
		s.pmOff[account] = true
	} else {
		delete(s.pmOff, account)
	}
	s.pmSave()
	if off {
		for _, k := range s.hist.store.ConversationsOf(account) {
			s.hist.store.Drop(k)
			s.hist.dirty = true
		}
	}
	return true
}

// pmSave writes the list: to the services database, or as the copy from
// the services server (only once a whole list came: a change alone is
// not a list).
func (s *Server) pmSave() {
	var err error
	switch {
	case !s.svc.Off():
		err = s.store.SetPrivateHistoryOff(s.pmOff)
	case s.pmKnown:
		err = s.store.SetLinkPrivateHistoryOff(s.pmOff)
	}
	if err != nil {
		s.log.Printf("services database: private history list: %v", err)
	}
}

func pmVerb(off bool) string {
	if off {
		return "OFF"
	}
	return "ON"
}

// pmAnswers reports whether PRIVATEHISTORY works here: private history is
// kept here, or another BeeIRCd server may keep it for its people while
// this one has the list (the server that runs services, linked to one; a
// server with the list from it). So whoever talks to someone elsewhere
// can say no from their own server.
func (s *Server) pmAnswers() bool {
	if s.privateHistoryOn() {
		return true
	}
	if s.svc.Off() {
		return s.pmKnown
	}
	for l := range s.links.conns {
		if l.up && !l.closed && l.peer.Bee {
			return true
		}
	}
	return false
}

// cmdPrivatehistory is PRIVATEHISTORY [ON|OFF]: whether the server may
// keep your private messages for CHATHISTORY. On a server without
// services the change goes to the server that runs them, which keeps the
// list; OFF counts here at once.
func (s *Server) cmdPrivatehistory(c *Client, m irc.Message) {
	if !s.pmAnswers() {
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
	keeps := s.privateHistoryOn() // else only the choice is kept here, for the others
	sub := strings.ToUpper(m.Param(0))
	switch sub {
	case "":
		const elsewhere = "This server keeps no private chat history. Your choice still applies on the servers of this network that do: "
		switch {
		case !keeps && s.pmOff[key]:
			s.notice(c, elsewhere+"it is OFF for "+acc+", so they keep none of your private messages. PRIVATEHISTORY ON turns it on.")
		case !keeps:
			s.notice(c, elsewhere+"it is ON for "+acc+", so they may keep your private messages with other logged-in people. PRIVATEHISTORY OFF stops it and deletes what they kept.")
		case s.pmOff[key]:
			s.notice(c, "Private chat history is OFF for "+acc+": your private messages are not kept. PRIVATEHISTORY ON turns it on.")
		default:
			s.notice(c, "Private chat history is ON for "+acc+": private messages with other logged-in people are kept for "+strconv.Itoa(int(days))+" days so your devices can fetch them. PRIVATEHISTORY OFF stops it and deletes what is kept.")
		}
		return
	case "ON", "OFF":
	default:
		s.notice(c, "Use PRIVATEHISTORY ON or PRIVATEHISTORY OFF.")
		return
	}
	off := sub == "OFF"
	if s.svc.Off() {
		if !s.pmAsk(c.uid, off) {
			s.notice(c, "Private chat history can't be changed right now: the services server isn't linked. Try again later.")
			return
		}
		if off {
			s.pmSet(key, true) // privacy first: no waiting for the answer
		}
	} else {
		s.setPrivateHistoryOff(key, off)
	}
	switch {
	case off:
		s.notice(c, "Private chat history is now OFF for "+acc+": nothing is kept and what was kept is deleted.")
	case !keeps:
		s.notice(c, "Private chat history is now ON for "+acc+" on the servers of this network that keep it (this one keeps none).")
	default:
		s.notice(c, "Private chat history is now ON for "+acc+" (kept "+strconv.Itoa(int(days))+" days).")
	}
}
