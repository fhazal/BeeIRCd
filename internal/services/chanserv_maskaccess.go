package services

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// ChanServ ACCESS entries by mask and by #channel (Anope 2.0's
// ChanAccess::Matches). A mask entry counts for everyone in the channel
// whose nick!user@host matches it (or, for a mask, whose nick or one of
// whose account's nicks does). A #channel entry counts for everyone on
// that channel's access list, its founder too. Someone gets the highest
// level any of their entries gives. Commands still need you identified;
// the levels count for the status ChanServ gives on join for everyone.

// isAccessMask reports whether arg names a mask rather than a nick.
func isAccessMask(arg string) bool { return strings.ContainsAny(arg, "!@*?") }

// maskLevel is the highest level u (identified to accountID, 0 for none)
// gets from reg's mask and #channel entries; store.LevelNone for none.
// seen stops a loop of channels naming each other.
func (s *Services) maskLevel(reg *store.Channel, u *state.User, accountID int64, seen map[int64]bool) int {
	list := s.store.MaskAccessList(reg)
	if len(list) == 0 {
		return store.LevelNone
	}
	if seen == nil {
		seen = map[int64]bool{}
	}
	seen[reg.ID] = true
	for _, m := range list { // highest level first
		if s.maskMatches(m.Mask, u, accountID, seen) {
			return m.Level
		}
	}
	return store.LevelNone
}

// maskMatches reports whether one mask or #channel entry covers u.
func (s *Services) maskMatches(mask string, u *state.User, accountID int64, seen map[int64]bool) bool {
	if irc.IsChannel(mask) {
		other, _ := s.store.ChannelByName(mask)
		if other == nil || seen[other.ID] {
			return false
		}
		if accountID != 0 {
			if lvl, _ := s.store.ChanAccess(other, accountID); lvl != store.LevelNone {
				return true
			}
		}
		return s.maskLevel(other, u, accountID, seen) != store.LevelNone
	}
	if u != nil {
		if isAccessMask(mask) && irc.Match(mask, u.Nick) {
			return true
		}
		if matchesMask(mask, u) { // as AKICK matches: shown host, real host, IP
			return true
		}
	}
	if accountID != 0 {
		if a, _ := s.store.AccountByID(accountID); a != nil {
			nicks, _ := s.store.Nicks(a)
			for _, n := range nicks {
				if irc.Match(mask, n) {
					return true
				}
			}
		}
	}
	return false
}

// accessMaskArg turns what ACCESS ADD got into a mask or #channel entry,
// as Anope's cs_access does: a registered #channel (not reg itself), a
// mask (nick!user@host, filled in), or the nick of someone online who has
// no account, which becomes *!*@their host. ok false: c was told why.
// isMask false: arg is a registered nick, for the account path.
func (s *Services) accessMaskArg(c *Client, reg *store.Channel, arg string) (mask string, isMask, ok bool) {
	if irc.IsChannel(arg) {
		other, err := s.store.ChannelByName(arg)
		switch {
		case err != nil:
			s.dbErr(c, s.chanServ, err)
			return "", true, false
		case other == nil:
			s.cs(c, "Channel %s isn't registered.", arg)
			return "", true, false
		case other.ID == reg.ID:
			s.cs(c, "You can't add a channel to its own access list.")
			return "", true, false
		}
		return other.Name, true, true
	}
	if a, err := s.store.AccountByNick(arg); err != nil {
		s.dbErr(c, s.chanServ, err)
		return "", false, false
	} else if a != nil {
		return "", false, true
	}
	if isAccessMask(arg) {
		if strings.HasPrefix(arg, "~") || strings.ContainsAny(arg, " ,") {
			s.cs(c, "%s isn't a mask like nick!user@host.", arg)
			return "", true, false
		}
		return irc.NormalizeMask(arg), true, true
	}
	if u := s.net.UserByNick(arg); u != nil && !u.Service {
		return "*!*@" + u.Host, true, true
	}
	s.cs(c, "%s isn't a registered nick.", arg)
	return "", true, false
}

// accessAddMask is ACCESS ADD for a mask or #channel entry.
func (s *Services) accessAddMask(c *Client, reg *store.Channel, lvl access, mask string, newLevel int, note string) {
	old, had := s.store.MaskLevel(reg, mask)
	if !s.accessChange(c, reg, lvl, old, newLevel, mask) {
		return
	}
	if had && old == newLevel {
		s.cs(c, "%s is at level %s on %s already.", mask, store.LevelName(newLevel), reg.Name)
		return
	}
	if err := s.store.SetMaskAccess(reg, mask, newLevel, c.user.Account, note, time.Now()); err != nil {
		s.dbErr(c, s.chanServ, err)
		return
	}
	s.csUsed(c, reg)
	s.csLog(c, reg.Name, false, "to add %s with level %d", mask, newLevel)
	if !had {
		s.cs(c, "%s added to the access list of %s at level %s.", mask, reg.Name, store.LevelName(newLevel))
	} else {
		s.cs(c, "%s moved from level %s to %s on %s.", mask, store.LevelName(old), store.LevelName(newLevel), reg.Name)
	}
	s.afterMaskChange(reg)
}

// afterMaskChange brings everyone's status in reg in line with the access
// list after a mask or #channel entry changed: who it covers isn't known
// without matching each of them.
func (s *Services) afterMaskChange(reg *store.Channel) {
	live := s.net.Channel(reg.Name)
	if live == nil {
		return
	}
	for _, m := range live.Members {
		if !m.User.Service {
			s.statusUpdate(reg, live, m.User)
		}
	}
}
