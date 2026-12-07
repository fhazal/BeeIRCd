package server

import (
	"strconv"

	"github.com/fhazal/beeircd/internal/irc"
)

// SERVLIST and SQUERY (RFC 2812 services commands) for the services bots,
// and SUMMON and USERS, which every modern server answers as switched off.

func init() {
	commands["SERVLIST"] = command{0, false, (*Server).cmdServlist}
	commands["SQUERY"] = command{0, false, (*Server).cmdSquery}
	commands["SUMMON"] = command{0, false, (*Server).cmdSummon}
	commands["USERS"] = command{0, false, (*Server).cmdUsers}
}

// cmdServlist is SERVLIST [mask [type]]: the services bots on the network
// (ours, or those of the services server we link to).
func (s *Server) cmdServlist(c *Client, m irc.Message) {
	mask, kind := m.Param(0), m.Param(1)
	if mask == "" {
		mask = "*"
	}
	if kind == "" {
		kind = "*"
	}
	_, servicesSID, _ := s.cfg.ServicesServer()
	for _, u := range s.net.Users() {
		if !u.Service || !irc.Match(mask, u.Nick) {
			continue
		}
		hops := 0
		switch sid := uidServer(u.UID); {
		case sid == s.cfg.Server.SID:
		case sid == servicesSID:
			hops = 1 // our services' pseudo-server hangs off us
		default:
			hops = s.hopsOf(sid)
		}
		s.reply(c, irc.RplServList, u.Nick, u.Server, "*", "0", strconv.Itoa(hops), u.Realname)
	}
	s.reply(c, irc.RplServListEnd, mask, kind, "End of service listing")
}

// cmdSquery is SQUERY <service> :<text>: a private message that only goes
// to a services bot, so a typo in the name can't send your password to
// someone else.
func (s *Server) cmdSquery(c *Client, m irc.Message) {
	name := m.Param(0)
	if name == "" {
		s.reply(c, irc.ErrNoRecipient, "No recipient given (SQUERY)")
		return
	}
	t := s.net.UserByNick(name)
	if t == nil || !t.Service {
		s.reply(c, irc.ErrNoSuchService, name, "No such service")
		return
	}
	s.message(c, irc.Message{Tags: m.Tags, Command: "PRIVMSG", Params: []string{t.Nick, m.Param(1)}}, "PRIVMSG")
}

func (s *Server) cmdSummon(c *Client, m irc.Message) {
	s.reply(c, irc.ErrSummonDisabled, "SUMMON has been disabled")
}

func (s *Server) cmdUsers(c *Client, m irc.Message) {
	s.reply(c, irc.ErrUsersDisabled, "USERS has been disabled")
}
