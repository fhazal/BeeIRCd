package server

// Private chat history over server links. Every BeeIRCd server keeps
// private history for its own people (privhistory.go), so each needs the
// list of who said PRIVATEHISTORY OFF, which lives on the server that runs
// services. It travels in BEE PMHISTORY lines, which only BeeIRCd servers
// send each other: like every BEE line they go out through the link's
// codec, which writes nothing for UnrealIRCd and InspIRCd links.
//
// From every server that has all this (its SID is the source), in each
// burst, for itself and the servers it knows that said it (not behind the
// link), passed on:
//
//	HELLO                            its people can say PRIVATEHISTORY OFF
//	                                 there; only then do their private
//	                                 messages count here (pmCounts). An
//	                                 older BeeIRCd never says it.
//
// From the server that runs services (its SID is the source); a server
// takes them only from that server and passes them on to its other links:
//
//	BEGIN, LIST :<account> ..., END  the whole list, in the burst (after
//	                                 the SASL announcement, so the server
//	                                 knows who runs services): END makes it
//	                                 the list, replacing the old one
//	OFF <account>, ON <account>      someone said PRIVATEHISTORY OFF / ON
//	RENAME <old> <new>               an account got a new name: its
//	                                 conversations move (OFF/ON follow)
//	GONE <account> [<unix>]          an account is gone: its conversations
//	                                 go; with a time only those with lines
//	                                 from before it (the name was registered
//	                                 again then)
//
// From a server without services, to the server that runs them (its SID
// first), passed on towards it:
//
//	SET <sid> <uid> ON|OFF           PRIVATEHISTORY ON/OFF typed there; the
//	                                 services server answers with ON/OFF to
//	                                 all, so every copy of the list follows
//	CHECK <sid> :<account>:<unix> .. after a new list: the accounts it keeps
//	                                 conversations of and the time of their
//	                                 oldest line, as they may have been
//	                                 dropped (and registered again) while the
//	                                 servers were apart; GONE answers
//
// A server without services keeps nothing until a whole list came once.
// It saves the list in its own database (store.SetLinkPrivateHistoryOff,
// apart from a list of its own) and works with it while the services
// server is away; the burst after a relink replaces it. It sends the list
// on in its own bursts too, so a server linking to it gets it.

import (
	"sort"
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/history"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
)

const (
	pmHistorySub = "PMHISTORY"
	// pmLineBytes is about how long the account list of one LIST or CHECK
	// line gets.
	pmLineBytes = 400
)

// pmBee is a PMHISTORY line from sid.
func pmBee(sid string, args ...string) *link.Bee {
	return &link.Bee{Source: sid, Sub: pmHistorySub, Args: args}
}

// sendBee writes it to l, if l is a BeeIRCd link.
func sendBee(l *linkConn, it *link.Bee) {
	for _, line := range l.codecOf().Encode(it) {
		l.send(line)
	}
}

// linkPMHistory sends a PMHISTORY line from sid to every BeeIRCd link but
// from.
func (s *Server) linkPMHistory(from *linkConn, sid string, args ...string) {
	it := pmBee(sid, args...)
	for _, o := range s.upLinks(from) {
		sendBee(o, it)
	}
}

// pmChunks joins words into pieces of about pmLineBytes.
func pmChunks(words []string) []string {
	var out []string
	var b strings.Builder
	for _, w := range words {
		if b.Len() > 0 && b.Len()+1+len(w) > pmLineBytes {
			out = append(out, b.String())
			b.Reset()
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(w)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// pmListBees is a whole list from sid: BEGIN, LIST lines, END.
func pmListBees(sid string, off map[string]bool) []*link.Bee {
	names := make([]string, 0, len(off))
	for a, on := range off {
		if on {
			names = append(names, a)
		}
	}
	sort.Strings(names)
	out := []*link.Bee{pmBee(sid, "BEGIN")}
	for _, c := range pmChunks(names) {
		out = append(out, pmBee(sid, "LIST", c))
	}
	return append(out, pmBee(sid, "END"))
}

// pmHistoryBurst is the PMHISTORY part of our burst to l: HELLO for us and
// for the servers not behind l that said it, then the list: ours on the
// services server; elsewhere the copy from it, while it is on the network
// and not behind l. Sent after the SASL announcement.
func (s *Server) pmHistoryBurst(l *linkConn) []string {
	cd := l.codecOf()
	out := cd.Encode(pmBee(s.cfg.Server.SID, "HELLO"))
	sids := make([]string, 0, len(s.links.servers))
	for sid, r := range s.links.servers {
		if r.pmHistory && !s.behind(l, sid) {
			sids = append(sids, sid)
		}
	}
	sort.Strings(sids)
	for _, sid := range sids {
		out = append(out, cd.Encode(pmBee(sid, "HELLO"))...)
	}
	sid := s.cfg.Server.SID
	if s.svc.Off() {
		sid = s.pmHub()
		if !s.pmKnown || sid == "" || s.behind(l, sid) {
			return out
		}
	}
	for _, it := range pmListBees(sid, s.pmOff) {
		out = append(out, cd.Encode(it)...)
	}
	return out
}

// pmHub is the SID of the BeeIRCd server that runs services, as a server
// without them knows it: the one the SASL server (its services'
// pseudo-server) hangs off, else a BeeIRCd link that said it runs
// services; "" when it isn't on the network.
func (s *Server) pmHub() string {
	if t := s.saslTarget(); t != "" {
		if r := s.serverByName(t); r != nil && s.links.servers[r.uplink] != nil {
			return r.uplink
		}
	}
	for l := range s.links.conns {
		if l.up && !l.closed && l.peer.Bee && l.peer.Tokens["BEESVC"] == "1" {
			return l.peer.SID
		}
	}
	return ""
}

// pmToward sends it towards server sid; false when sid isn't reached
// through a BeeIRCd link (but from).
func (s *Server) pmToward(from *linkConn, sid string, it *link.Bee) bool {
	r := s.links.servers[sid]
	if sid == "" || r == nil || r.via == nil || r.via == from || !r.via.peer.Bee {
		return false
	}
	sendBee(r.via, it)
	return true
}

// pmAsk sends uid's PRIVATEHISTORY ON/OFF to the services server; false
// when it isn't on the network or doesn't take it (an older BeeIRCd).
func (s *Server) pmAsk(uid string, off bool) bool {
	hub := s.pmHub()
	if r := s.links.servers[hub]; r == nil || !r.pmHistory {
		return false
	}
	return s.pmToward(nil, hub, pmBee(s.cfg.Server.SID, "SET", hub, uid, pmVerb(off)))
}

// remotePMHistory is a BEE PMHISTORY line from l.
func (s *Server) remotePMHistory(l *linkConn, it *link.Bee) {
	if len(it.Args) == 0 {
		return
	}
	verb, args := strings.ToUpper(it.Args[0]), it.Args[1:]
	switch verb {
	case "HELLO":
		if r := s.links.servers[it.Source]; r != nil && r.via == l && !r.pmHistory {
			r.pmHistory = true
			s.linkPMHistory(l, it.Source, verb)
		}
		return
	case "SET", "CHECK":
		if len(args) < 2 {
			return
		}
		if args[0] != s.cfg.Server.SID {
			s.pmToward(l, args[0], it) // on towards the services server
			return
		}
		if s.svc.Off() {
			return
		}
		if verb == "SET" {
			s.pmRemoteSet(l, args[1:])
		} else {
			s.pmRemoteCheck(args[1:])
		}
		return
	}
	// The rest comes from the server that runs services: never ours.
	if !s.svc.Off() || it.Source == "" || it.Source != s.pmHub() {
		return
	}
	switch verb {
	case "BEGIN":
		s.pmNext = map[string]bool{}
	case "LIST":
		if s.pmNext == nil || len(args) == 0 {
			return
		}
		for _, a := range strings.Fields(args[len(args)-1]) {
			s.pmNext[irc.Fold(a)] = true
		}
	case "END":
		if s.pmNext == nil {
			return
		}
		s.pmOff, s.pmNext, s.pmKnown = s.pmNext, nil, true
		s.pmSave()
		s.privateSweep()
		for _, o := range s.upLinks(l) { // the whole list, at once, so it can't mix with a burst
			for _, b := range pmListBees(it.Source, s.pmOff) {
				sendBee(o, b)
			}
		}
		s.pmCheck(it.Source)
	case "OFF", "ON":
		if len(args) == 0 || args[0] == "" {
			return
		}
		s.pmSet(irc.Fold(args[0]), verb == "OFF")
		s.linkPMHistory(l, it.Source, verb, irc.Fold(args[0]))
	case "RENAME":
		if len(args) < 2 || args[0] == "" || args[1] == "" {
			return
		}
		old, now := irc.Fold(args[0]), irc.Fold(args[1])
		if old != now {
			s.privateRename(old, now)
		}
		s.linkPMHistory(l, it.Source, verb, old, now)
	case "GONE":
		if len(args) == 0 || args[0] == "" {
			return
		}
		pass := []string{verb, irc.Fold(args[0])}
		before := int64(-1) // every line
		if len(args) > 1 {
			n, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil {
				return
			}
			before = n
			pass = append(pass, args[1])
		}
		s.privateGone(irc.Fold(args[0]), before)
		s.linkPMHistory(l, it.Source, pass...)
	default:
		s.linkPMHistory(l, it.Source, it.Args...) // a newer server's; pass it on
	}
}

// privateGone drops the conversations of account that hold lines from
// before the unix time before (all of them when before is -1).
func (s *Server) privateGone(account string, before int64) {
	for _, k := range s.hist.store.ConversationsOf(account) {
		if before >= 0 && s.hist.store.Oldest(k).Unix() >= before {
			continue
		}
		s.hist.store.Drop(k)
		s.hist.dirty = true
	}
}

// pmRemoteSet is SET <uid> ON|OFF on the services server: someone on the
// server behind l typed PRIVATEHISTORY. Their account is the one our
// services know them by. The answer goes to all, changed or not, so the
// asking server is in step.
func (s *Server) pmRemoteSet(l *linkConn, args []string) {
	if len(args) < 2 {
		return
	}
	u := s.userBehind(l, args[0])
	if u == nil || u.Account == "" || u.Service {
		return
	}
	var off bool
	switch strings.ToUpper(args[1]) {
	case "OFF":
		off = true
	case "ON":
	default:
		return
	}
	acc := irc.Fold(u.Account)
	s.pmSet(acc, off)
	s.linkPMHistory(nil, s.cfg.Server.SID, pmVerb(off), acc)
}

// pmRemoteCheck is CHECK on the services server: for each account:unix,
// GONE when it is no account now, or one registered after that time.
func (s *Server) pmRemoteCheck(args []string) {
	if len(args) == 0 {
		return
	}
	for _, item := range strings.Fields(args[len(args)-1]) {
		name, at, ok := strings.Cut(item, ":")
		since, err := strconv.ParseInt(at, 10, 64)
		if !ok || err != nil || name == "" {
			continue
		}
		name = irc.Fold(name)
		a, _ := s.store.AccountByNick(name)
		switch {
		case a == nil || irc.Fold(a.Name) != name:
			s.linkPMHistory(nil, s.cfg.Server.SID, "GONE", name)
		case a.Registered.Unix() > since:
			s.linkPMHistory(nil, s.cfg.Server.SID, "GONE", name, strconv.FormatInt(a.Registered.Unix(), 10))
		}
	}
}

// pmCheck asks the services server (hub) about every account we keep
// conversations of, with the time of its oldest line.
func (s *Server) pmCheck(hub string) {
	oldest := map[string]int64{}
	for _, k := range s.hist.store.Conversations() {
		at := s.hist.store.Oldest(k).Unix()
		a, b, _ := history.PrivatePair(k)
		for _, acc := range []string{a, b} {
			if v, ok := oldest[acc]; !ok || at < v {
				oldest[acc] = at
			}
		}
	}
	if len(oldest) == 0 {
		return
	}
	items := make([]string, 0, len(oldest))
	for acc, at := range oldest {
		items = append(items, acc+":"+strconv.FormatInt(at, 10))
	}
	sort.Strings(items)
	for _, c := range pmChunks(items) {
		if !s.pmToward(nil, hub, pmBee(s.cfg.Server.SID, "CHECK", hub, c)) {
			return
		}
	}
}
