package services

// NickServ SET MESSAGE (Anope's ns_set_message): an account with it on
// gets what the service bots say as PRIVMSG instead of NOTICE, while
// [services] use_privmsg is on (Anope's options:useprivmsg).

// privmsgHost is the server side of SET MESSAGE: a PRIVMSG from a bot to
// one person. A host without it (tests) gets notices.
type privmsgHost interface {
	Privmsg(fromUID, toUID, text string)
}

// wantsPrivmsg reports whether the person behind uid gets PRIVMSG from
// the bots: identified to an account with SET MESSAGE on.
func (s *Services) wantsPrivmsg(uid string) bool {
	if !s.cfg.Services.UsePrivmsgOn() {
		return false
	}
	c := s.clients[uid]
	if c == nil || c.accountID == 0 {
		return false
	}
	a, _ := s.store.AccountByID(c.accountID)
	return a != nil && a.UseMsg
}

// botSay sends text from a bot to uid: a NOTICE, or a PRIVMSG for
// someone with SET MESSAGE on.
func (s *Services) botSay(fromUID, toUID, text string) {
	if ph, ok := s.host.(privmsgHost); ok && s.wantsPrivmsg(toUID) {
		ph.Privmsg(fromUID, toUID, text)
		return
	}
	s.host.Notice(fromUID, toUID, text)
}
