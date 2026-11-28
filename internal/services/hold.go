package services

import (
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
)

// Nick holds (Anope's releasetimeout): after NickServ renames someone off
// a registered nick, nobody but its owner may take the nick for
// [services] release_timeout. Anope holds it with SVSHOLD or an enforcer
// client; we refuse the nick here and send it to links as a Q-line.

// holdReason is what people trying the nick (and links) see.
const holdReason = "Being held for a registered user"

type nickHold struct {
	nick    string // as it was
	account int64
	name    string // the account's name, for the server's check
	since   time.Time
	until   time.Time
}

// holdNick holds nick for account a, unless release_timeout is 0.
func (s *Services) holdNick(nick string, a *store.Account) {
	d := s.cfg.Services.ReleaseTimeoutOr()
	if d <= 0 || a == nil {
		return
	}
	now := time.Now()
	s.holds[irc.Fold(nick)] = nickHold{nick: nick, account: a.ID, name: a.Name, since: now, until: now.Add(d)}
	s.holdsChanged()
}

// releaseHolds frees every nick held for account id (its owner identified
// or used RECOVER).
func (s *Services) releaseHolds(id int64) {
	changed := false
	for k, h := range s.holds {
		if h.account == id {
			delete(s.holds, k)
			changed = true
		}
	}
	if changed {
		s.holdsChanged()
	}
}

// expireHolds drops holds that ran out.
func (s *Services) expireHolds(now time.Time) {
	changed := false
	for k, h := range s.holds {
		if !now.Before(h.until) {
			delete(s.holds, k)
			changed = true
		}
	}
	if changed {
		s.holdsChanged()
	}
}

func (s *Services) holdsChanged() {
	if s.holdHook != nil {
		s.holdHook()
	}
}

// OnNickHolds sets what runs when a nick hold starts or ends: the server
// sends the holds to its links as Q-lines.
func (s *Services) OnNickHolds(f func()) { s.holdHook = f }

// NickHeld reports whether nick is held for an owner other than account
// (the account name the person is identified to, "" for none).
func (s *Services) NickHeld(nick, account string) bool {
	if len(s.holds) == 0 {
		return false
	}
	h, ok := s.holds[irc.Fold(nick)]
	if !ok || !time.Now().Before(h.until) {
		return false
	}
	if account == "" {
		return true
	}
	if irc.EqualFold(account, h.name) {
		return false
	}
	a, err := s.store.AccountByNick(account) // the account may have been renamed
	return err != nil || a == nil || a.ID != h.account
}

// HeldNickReason is the text shown when NickHeld refuses a nick.
const HeldNickReason = holdReason

// NickHolds are the holds in force, as forbids, for the links (Q-lines).
func (s *Services) NickHolds() []store.Forbid {
	now := time.Now()
	var out []store.Forbid
	for _, h := range s.holds {
		if now.Before(h.until) {
			out = append(out, store.Forbid{Name: h.nick, SetBy: "NickServ", Reason: holdReason, SetAt: h.since, Expires: h.until})
		}
	}
	return out
}
