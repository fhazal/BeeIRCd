package services

import (
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
)

// memoFull reports whether a box holding n memos with this limit is full.
// A limit of -1 (SET LIMIT NONE) never fills; 0 takes no memos at all.
func memoFull(n, limit int) bool { return !store.MemoUnlimited(limit) && n >= limit }

// msSetLimit is SET LIMIT, as Anope 2.0's ms_set. Everyone may set the
// limit of their own box or a channel box they have MEMO on, from 1 to 50
// (500 for opers), unless an oper made it HARD. Opers with flag s (Anope's
// memoserv/set-limit) may set anyone's: SET LIMIT [<nick> | #chan]
// {<n> | NONE} [HARD], n from 0; NONE is no limit, HARD keeps the owner
// from changing it, and leaving HARD out lets them again.
func (s *Services) msSetLimit(c *Client, a *store.Account, args []string) {
	if c.can('s') {
		s.msSetLimitAdmin(c, a, args)
		return
	}
	b, rest, ok := s.msBox(c, args)
	if !ok {
		return
	}
	switch {
	case b.reg != nil && b.reg.MemoHardMax:
		s.ms(c, "The memo limit for %s may not be changed.", b.reg.Name)
		return
	case b.reg == nil && a.MemoHardMax:
		s.ms(c, "You are not permitted to change your memo limit.")
		return
	}
	top := maxMemoLimit
	if c.isOper() {
		top = maxMemoOperLimit
	}
	n, err := strconv.Atoi(argAt(rest, 0))
	if err != nil || n < 1 || n > top || len(rest) > 1 {
		s.ms(c, "Syntax: SET LIMIT [#chan] <n>, from 1 to %d", top)
		return
	}
	if b.reg != nil {
		b.reg.MemoLimit = n
		if err := s.store.SaveChannel(b.reg); err != nil {
			s.dbErr(c, s.memoServ, err)
			return
		}
		s.ms(c, "The memo box of %s now keeps at most %s.", b.reg.Name, plural(n, "memo"))
		return
	}
	a.MemoLimit = n
	if err := s.store.SaveAccount(a); err != nil {
		s.dbErr(c, s.memoServ, err)
		return
	}
	s.ms(c, "You now keep at most %s.", plural(n, "memo"))
}

// msSetLimitAdmin is SET LIMIT for an oper with flag s.
func (s *Services) msSetLimitAdmin(c *Client, me *store.Account, args []string) {
	acct, name := me, ""
	var reg *store.Channel
	switch {
	case len(args) > 0 && irc.IsChannel(args[0]):
		r, err := s.store.ChannelByName(args[0])
		if err != nil {
			s.dbErr(c, s.memoServ, err)
			return
		}
		if r == nil {
			s.ms(c, "%s isn't registered with ChanServ.", args[0])
			return
		}
		reg, name, args = r, r.Name, args[1:]
	case len(args) > 1 && !strings.EqualFold(args[1], "HARD"):
		t, err := s.store.AccountByNick(args[0])
		if err != nil {
			s.dbErr(c, s.memoServ, err)
			return
		}
		if t == nil {
			s.ms(c, "%s isn't a registered nick.", args[0])
			return
		}
		acct, name, args = t, t.Name, args[1:]
	}
	n, err := strconv.Atoi(argAt(args, 0))
	if strings.EqualFold(argAt(args, 0), "NONE") {
		n, err = store.MemoNoLimit, nil
	} else if err == nil && (n < 0 || n > maxMemoOperLimit) {
		err = strconv.ErrRange
	}
	if err != nil || len(args) > 2 || (len(args) == 2 && !strings.EqualFold(args[1], "HARD")) {
		s.ms(c, "Syntax: SET LIMIT [<nick> | #chan] {<n> | NONE} [HARD], n from 0 to %d", maxMemoOperLimit)
		return
	}
	hard := len(args) == 2
	if reg != nil {
		reg.MemoLimit, reg.MemoHardMax = n, hard
		err = s.store.SaveChannel(reg)
	} else {
		acct.MemoLimit, acct.MemoHardMax = n, hard
		err = s.store.SaveAccount(acct)
	}
	if err != nil {
		s.dbErr(c, s.memoServ, err)
		return
	}
	limit := strconv.Itoa(n)
	if store.MemoUnlimited(n) {
		limit = "NONE"
	}
	if hard {
		limit += " HARD"
	}
	own := reg == nil && acct.ID == me.ID
	if !own {
		s.msLog(c, "", "to set the memo limit of %s to %s", name, limit)
	}
	switch { // Anope's replies
	case own && n > 0 && !store.MemoUnlimited(n):
		s.ms(c, "Your memo limit has been set to %d.", n)
	case own && n == 0:
		s.ms(c, "You will no longer be able to receive memos.")
	case own:
		s.ms(c, "Your memo limit has been disabled.")
	case !store.MemoUnlimited(n):
		s.ms(c, "Memo limit for %s set to %d.", name, n)
	default:
		s.ms(c, "Memo limit disabled for %s.", name)
	}
}
