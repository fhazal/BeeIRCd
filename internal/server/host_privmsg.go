package server

import "github.com/fhazal/beeircd/internal/link"

// Privmsg sends a PRIVMSG from a service bot to toUID: what the bots say
// to someone with NickServ SET MESSAGE on. Like Notice, it goes over the
// link for someone on another server.
func (h host) Privmsg(fromUID, toUID, text string) {
	s := h.s
	from, to := s.net.UserByUID(fromUID), s.clients[toUID]
	if from != nil && to == nil {
		s.sendRemote(toUID, &link.Message{Source: fromUID, Verb: "PRIVMSG", Target: toUID, Text: text})
		return
	}
	if from == nil || to == nil || to.user == nil {
		return
	}
	to.deliver(s.out(from, "PRIVMSG", to.target(), text).text())
}
