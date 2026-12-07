package services

import (
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// NickServ LOGOUT <nick> for opers (Anope's ns_logout) and RECOVER's
// restoreonrecover (ns_recover).

// nsLogoutOther is LOGOUT <nick> [REVALIDATE]: an oper with flag s logs
// someone else out. REVALIDATE asks them to identify again, as NickServ
// does for anyone on a registered nick.
func nsLogoutOther(s *Services, c *Client, args []string) {
	if !s.needFlag(c, s.nickServ, 's') {
		return
	}
	nick := args[0]
	t := s.net.UserByNick(nick)
	tc := (*Client)(nil)
	if t != nil && !t.Service {
		tc = s.clients[t.UID]
	}
	switch {
	case tc == nil || tc.closed:
		s.ns(c, "Nick %s isn't currently in use.", nick)
		return
	case tc != c && tc.isOper():
		s.ns(c, "You can't logout %s, they are an IRC operator.", t.Nick)
		return
	case tc.accountID == 0:
		s.ns(c, "%s isn't identified.", t.Nick)
		return
	}
	s.nsLogCmd(c, "to logout %s", t.Nick)
	if tc != c {
		s.audit(c, s.nickServ, "LOGOUT %s", t.Nick)
	}
	s.logout(tc, true)
	s.ns(c, "Nick %s has been logged out.", t.Nick)
	if strings.EqualFold(argAt(args, 1), "REVALIDATE") {
		s.nickCheck(tc)
	}
}

// rankModes are the status ranks with their mode letters, highest first.
var rankModes = []struct {
	rank state.Rank
	mode byte
}{{state.RankOwner, 'q'}, {state.RankAdmin, 'a'}, {state.RankOp, 'o'}, {state.RankHalfop, 'h'}, {state.RankVoice, 'v'}}

// recoverChannels is, for RECOVER of nick by account id, the channels the
// session on nick is in with its status there: only when that session is
// identified to the same account (an old connection of the same person)
// and [services] restore_on_recover is on. nil otherwise.
func (s *Services) recoverChannels(nick string, id int64) map[string]state.Rank {
	if !s.cfg.Services.RestoreOnRecoverOn() {
		return nil
	}
	t := s.net.UserByNick(nick)
	if t == nil || t.Service {
		return nil
	}
	if tc := s.clients[t.UID]; tc == nil || tc.accountID != id {
		return nil
	}
	out := map[string]state.Rank{}
	for _, ch := range t.Channels {
		if m := ch.Member(t); m != nil {
			out[irc.Fold(ch.Name)] = m.Ranks
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// recoverRejoin puts c in the channels the recovered session was in and
// gives back its status (as Anope does after the nick change: SVSJOIN,
// then the modes when the join arrives).
func (s *Services) recoverRejoin(c *Client, ranks map[string]state.Rank) {
	if len(ranks) == 0 {
		return
	}
	c.recoverRanks = ranks
	for name := range ranks {
		if ch := s.net.Channel(name); ch != nil && ch.Member(c.user) != nil {
			s.recoverRestore(c, ch)
		} else {
			s.host.ForceJoin(c.user.UID, name)
		}
	}
}

// recoverRestore gives c the status RECOVER kept for ch, once.
func (s *Services) recoverRestore(c *Client, ch *state.Channel) {
	key := irc.Fold(ch.Name)
	r, ok := c.recoverRanks[key]
	if !ok {
		return
	}
	delete(c.recoverRanks, key)
	if len(c.recoverRanks) == 0 {
		c.recoverRanks = nil
	}
	var changes []modeChange
	for _, rm := range rankModes {
		if r&rm.rank != 0 {
			changes = append(changes, modeChange{add: true, mode: rm.mode, arg: c.user.Nick})
		}
	}
	if len(changes) > 0 {
		s.csMode(ch, changes)
	}
}
