package server

// Phone notifications over server links (webpush.go). Everything travels
// in BEE WEBPUSH lines, which only BeeIRCd servers send each other.
//
// From the server that runs services (its SID is the source); a server
// takes them only from that server and passes them on to its other links:
//
//	KEY <vapid public key> | KEY -   the key to offer (- = off there)
//	BEGIN, ..., END                  the whole watch list, in the burst;
//	                                 END makes it the list
//	WATCH <account> <p|m|pm|->       an account's entry, new or replacing
//	                                 the old one: p private messages, m
//	                                 mentions; its nicks and channels follow
//	NICKS <account> :<nick> ...      (folded) nicks of the entry, added
//	CHANS <account> :<#chan> ...     (folded) channels of the entry, added
//	UNWATCH <account>                the account left the list
//	REPLY <sid> <id> :<line>         one line of the answer to CMD id,
//	DONE <sid> <id>                  and its end, for server sid
//
// From another server to the services server (its SID first), passed on
// towards it:
//
//	CMD <sid> <uid> <id> <params..>  someone there typed WEBPUSH <params>
//	PUSH <sid> <account> :<line>     push line to account's phones (a
//	                                 private message to one of its nicks or
//	                                 a mention, seen there)

import (
	"sort"
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
)

const wpSub = "WEBPUSH"

func wpBee(sid string, args ...string) *link.Bee {
	return &link.Bee{Source: sid, Sub: wpSub, Args: args}
}

// wpBroadcast sends it to every BeeIRCd link.
func (s *Server) wpBroadcast(it *link.Bee) {
	for _, o := range s.upLinks(nil) {
		sendBee(o, it)
	}
}

// wpEntryBees are the lines for account key's entry w, from sid.
func wpEntryBees(sid, key string, w *wpWatch) []*link.Bee {
	out := []*link.Bee{wpBee(sid, "WATCH", key, w.flags())}
	for _, c := range pmChunks(w.nicks) {
		out = append(out, wpBee(sid, "NICKS", key, c))
	}
	for _, c := range pmChunks(w.chans) {
		out = append(out, wpBee(sid, "CHANS", key, c))
	}
	return out
}

// wpListBees are the KEY and the whole list from sid.
func (s *Server) wpListBees(sid, key string, list map[string]*wpWatch) []*link.Bee {
	if key == "" {
		key = "-"
	}
	out := []*link.Bee{wpBee(sid, "KEY", key), wpBee(sid, "BEGIN")}
	keys := make([]string, 0, len(list))
	for k := range list {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, wpEntryBees(sid, k, list[k])...)
	}
	return append(out, wpBee(sid, "END"))
}

// wpHubAnnounced is the key the services server tells others: ours, or
// "" when phone notifications are off here.
func (s *Server) wpHubAnnounced() string {
	if !s.cfg.WebPush.On() {
		return ""
	}
	if k := s.wpHubKey(); k != nil {
		return k.Public()
	}
	return ""
}

// wpAnnounce tells every link the key again (it came, went or changed).
func (s *Server) wpAnnounce() {
	key := s.wpHubAnnounced()
	if key == "" {
		key = "-"
	}
	s.wpBroadcast(wpBee(s.cfg.Server.SID, "KEY", key))
}

// wpBurst is the WEBPUSH part of our burst to l: our key and list on the
// services server; elsewhere the copy from it, while it is on the network
// and not behind l. Sent after the PMHISTORY part (the services server is
// known there by then).
func (s *Server) wpBurst(l *linkConn) []string {
	var bees []*link.Bee
	if !s.svc.Off() {
		bees = s.wpListBees(s.cfg.Server.SID, s.wpHubAnnounced(), s.wp.watch)
	} else if hub := s.wp.hubSID; hub != "" && s.wp.known && s.links.servers[hub] != nil && !s.behind(l, hub) {
		bees = s.wpListBees(hub, s.wp.hubKey, s.wp.watch)
	}
	var out []string
	cd := l.codecOf()
	for _, b := range bees {
		out = append(out, cd.Encode(b)...)
	}
	return out
}

// wpToHub sends a CMD or PUSH towards the services server; false when it
// isn't reached through a BeeIRCd link.
func (s *Server) wpToHub(verb string, args ...string) bool {
	hub := s.wp.hubSID
	if hub == "" || s.wp.hubKey == "" {
		return false
	}
	return s.pmToward(nil, hub, wpBee(s.cfg.Server.SID, append([]string{verb, hub}, args...)...))
}

// wpServerGone forgets the services server's key and list when it leaves
// the network; WEBPUSH commands waiting for it fail.
func (s *Server) wpServerGone(r *remoteServer) {
	if r == nil || r.sid != s.wp.hubSID {
		return
	}
	s.wp.hubSID, s.wp.hubKey, s.wp.known, s.wp.next = "", "", false, nil
	clear(s.wp.watch)
	s.wp.dirty = true
	for id, p := range s.wp.pending {
		delete(s.wp.pending, id)
		s.wpAnswer(p, []string{wpFail("INTERNAL_ERROR", "Services are not reachable right now, try again later").String()})
	}
	s.wpSync()
}

// remoteWebpush is a BEE WEBPUSH line from l.
func (s *Server) remoteWebpush(l *linkConn, it *link.Bee) {
	if len(it.Args) == 0 {
		return
	}
	verb, args := strings.ToUpper(it.Args[0]), it.Args[1:]
	switch verb {
	case "CMD", "PUSH", "REPLY", "DONE":
		if len(args) < 2 {
			return
		}
		if args[0] != s.cfg.Server.SID {
			s.pmToward(l, args[0], it) // on towards that server
			return
		}
		switch verb {
		case "CMD":
			s.wpRemoteCmd(l, it.Source, args[1:])
		case "PUSH":
			if !s.svc.Off() && len(args) >= 3 {
				s.wpPush(irc.Fold(args[1]), args[2])
			}
		case "REPLY", "DONE":
			s.wpRemoteReply(it.Source, verb, args[1:])
		}
		return
	}
	// The rest comes from the server that runs services: never ours.
	if !s.svc.Off() || it.Source == "" || it.Source != s.pmHub() {
		return
	}
	switch verb {
	case "KEY":
		if len(args) == 0 {
			return
		}
		key := args[0]
		if key == "-" {
			key = ""
		}
		s.wp.hubSID, s.wp.hubKey = it.Source, key
		s.wpSync()
	case "BEGIN":
		s.wp.next = map[string]*wpWatch{}
		return // passed on whole at END
	case "END":
		if s.wp.next == nil {
			return
		}
		s.wp.watch, s.wp.next, s.wp.known, s.wp.hubSID = s.wp.next, nil, true, it.Source
		s.wp.dirty = true
		s.wpSync()
		for _, o := range s.upLinks(l) { // the whole list at once, so it can't mix with a burst
			for _, b := range s.wpListBees(it.Source, s.wp.hubKey, s.wp.watch) {
				sendBee(o, b)
			}
		}
		return
	case "WATCH", "NICKS", "CHANS", "UNWATCH":
		if len(args) == 0 || args[0] == "" {
			return
		}
		list := s.wp.watch
		if s.wp.next != nil {
			list = s.wp.next // part of a list coming in
		} else if !s.wp.known {
			return
		}
		key := irc.Fold(args[0])
		switch verb {
		case "WATCH":
			flags := ""
			if len(args) > 1 {
				flags = args[1]
			}
			list[key] = &wpWatch{account: args[0], private: strings.Contains(flags, "p"), mentions: strings.Contains(flags, "m")}
		case "UNWATCH":
			delete(list, key)
		default:
			w := list[key]
			if w == nil || len(args) < 2 {
				return
			}
			for _, x := range strings.Fields(args[len(args)-1]) {
				if verb == "NICKS" {
					w.nicks = append(w.nicks, irc.Fold(x))
				} else {
					w.chans = append(w.chans, irc.Fold(x))
				}
			}
		}
		s.wp.dirty = true
		if s.wp.next != nil {
			return // passed on whole at END
		}
	default: // a newer server's; pass it on
	}
	for _, o := range s.upLinks(l) {
		sendBee(o, it)
	}
}

// wpRemoteCmd runs WEBPUSH for someone behind l (CMD on the services
// server) and sends the answer back to their server.
func (s *Server) wpRemoteCmd(l *linkConn, from string, args []string) {
	if s.svc.Off() || len(args) < 2 {
		return
	}
	u := s.userBehind(l, args[0])
	if u == nil {
		return
	}
	id := args[1]
	for _, m := range s.wpRun(u, args[2:]) {
		s.pmToward(nil, from, wpBee(s.cfg.Server.SID, "REPLY", from, id, m.String()))
	}
	s.pmToward(nil, from, wpBee(s.cfg.Server.SID, "DONE", from, id))
}

// wpRemoteReply is REPLY or DONE for one of our pending commands.
func (s *Server) wpRemoteReply(from, verb string, args []string) {
	if len(args) == 0 || from != s.wp.hubSID {
		return
	}
	p := s.wp.pending[args[0]]
	if p == nil {
		return
	}
	if verb == "REPLY" {
		if len(args) > 1 && len(p.raw) < 100 {
			p.raw = append(p.raw, args[1])
		}
		return
	}
	delete(s.wp.pending, args[0])
	s.wpAnswer(p, p.raw)
}
