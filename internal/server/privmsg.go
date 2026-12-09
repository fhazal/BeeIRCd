package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/state"
)

func (s *Server) cmdPrivmsg(c *Client, m irc.Message) { s.message(c, m, "PRIVMSG") }
func (s *Server) cmdNotice(c *Client, m irc.Message)  { s.message(c, m, "NOTICE") }

// cmdTagmsg carries only tags, like +typing. It reaches only clients with
// message-tags and never sends errors back.
func (s *Server) cmdTagmsg(c *Client, m irc.Message) { s.message(c, m, "TAGMSG") }

// message delivers PRIVMSG, NOTICE or TAGMSG. Only PRIVMSG sends errors.
func (s *Server) message(c *Client, m irc.Message, verb string) {
	quiet := verb != "PRIVMSG"
	fail := func(code string, params ...string) {
		if !quiet {
			s.reply(c, code, params...)
		}
	}
	if len(m.Params) == 0 || m.Params[0] == "" {
		fail(irc.ErrNoRecipient, "No recipient given ("+verb+")")
		return
	}
	tagOnly := verb == "TAGMSG"
	if !tagOnly && (len(m.Params) < 2 || m.Params[1] == "") {
		fail(irc.ErrNoTextToSend, "No text to send")
		return
	}
	u := c.user
	tags := clientTags(m.Tags)
	if tagOnly && len(tags) == 0 {
		return
	}
	if !tagOnly {
		c.lastMsg = time.Now()
	}
	targets := strings.Split(m.Params[0], ",")
	if len(targets) > maxTargets {
		targets = targets[:maxTargets]
	}
	for _, target := range targets {
		status := ""
		name := target
		if len(name) > 1 && strings.IndexByte(s.rankPrefixes(), name[0]) >= 0 && irc.IsChannel(name[1:]) {
			status, name = name[:1], name[1:]
		}
		text := m.Param(1)
		build := func(to string) *outMsg {
			params := []string{to}
			if !tagOnly {
				params = append(params, text)
			}
			o := s.out(u, verb, params...)
			o.msg.Trailing = !tagOnly
			o.tags = tags
			o.msgid = s.newMsgID()
			if s.ml != nil {
				o.multi = s.ml.partsFor(text)
			}
			if tagOnly {
				o.needCap = "message-tags"
			}
			return o
		}
		if len(name) > 1 && name[0] == '$' {
			// $servermask: to everyone on the matching servers (opers
			// with flag g, as UnrealIRCd's chat:notice:global).
			if tagOnly || !s.needFlag(c, nil, 'g') {
				continue
			}
			o := build(name)
			if s.maskHere(name) {
				s.deliverMask(o, c)
			}
			if c.caps["echo-message"] {
				c.deliver(o)
			}
			for _, l := range s.upLinks(nil) {
				for _, line := range l.codecOf().Encode(&link.Message{Source: c.uid, Verb: verb, Target: name, Text: text, Tags: tags}) {
					l.send(line)
				}
			}
			continue
		}
		if irc.IsChannel(name) {
			ch := s.net.Channel(name)
			if ch == nil {
				fail(irc.ErrNoSuchNick, name, "No such nick/channel")
				continue
			}
			if why, soft := cannotSendWhy(ch, u); why != "" {
				if !soft || !ch.HasMode('U') || tagOnly {
					fail(irc.ErrCannotSendToChan, ch.Name, why)
					continue
				}
				// +U: what +m or a ban stops goes to the ops only.
				status = "@"
			}
			if why := s.restrictedMessage(c, verb, true); why != "" && !tagOnly {
				fail(irc.ErrCannotSendToChan, ch.Name, why)
				continue
			}
			if why := s.antiSpam(c, ch, nil, verb, text); why != "" {
				fail(irc.ErrCannotSendToChan, ch.Name, why)
				continue
			}
			if mem := ch.Member(u); mem != nil && mem.Hidden {
				if tagOnly {
					continue // typing in a +D channel would show you're there
				}
				s.reveal(u, ch)
			}
			if file, ok := dccFile(text); ok && !tagOnly && !c.isOper() {
				if d := s.dccDenied(file, false); d != nil {
					fail(irc.ErrCannotSendToChan, ch.Name, "Cannot DCC SEND file "+file+" ("+dccReason(d)+")")
					continue
				}
			}
			if !tagOnly {
				t, why, drop := s.channelText(c, ch, verb, text)
				if why != "" {
					fail(irc.ErrCannotSendToChan, ch.Name, why)
					continue
				}
				if drop || s.net.Channel(ch.Name) == nil {
					continue
				}
				text = t
			}
			o := build(status + ch.Name)
			for _, mem := range ch.Members {
				if mem.User == u || mem.User.HasMode('d') { // +d: deaf to channel messages
					continue
				}
				if status != "" && !mem.AtLeast(state.RankForPrefix(status[0])) {
					continue
				}
				s.deliverTo(mem.User, o)
			}
			s.mlRouteChannel(u.UID, ch, status, verb, text, tags, o.msgid)
			if !tagOnly {
				s.noteMsg(o.msgid, u, ch.Name)
			}
			if c.caps["echo-message"] {
				c.deliver(o)
			}
			if status == "" {
				s.mlRecordHistory(ch, o)
				if verb == "PRIVMSG" {
					s.noteTalk(ch, c.uid)              // Hive Panel Spotlight
					s.svc.ChannelText(c.uid, ch, text) // BotServ kickers
					s.wpMention(c, ch, o, text)        // phone notifications (webpush.go)
				}
			}
			continue
		}
		t := s.net.UserByNick(name)
		if t == nil {
			fail(irc.ErrNoSuchNick, name, "No such nick/channel")
			if verb == "PRIVMSG" {
				s.wpOffline(c, name, text) // a phone that gets a notification (webpush.go)
			}
			continue
		}
		if why := s.restrictedMessage(c, verb, false); why != "" && !tagOnly && !t.Service {
			fail(irc.ErrCantSendToUser, t.Nick, why)
			continue
		}
		if s.cfg.Limits.RestrictMsg && !tagOnly && t != u && !c.isOper() && !t.HasMode('o') && !t.Service && !s.svc.IsBot(t) {
			fail(irc.ErrCantSendToUser, t.Nick, "You can only send private messages to IRC operators on this network")
			continue
		}
		if why := s.refusesMessage(c, t, verb, text); why != "" {
			if !tagOnly {
				fail(irc.ErrCantSendToUser, t.Nick, why)
			}
			continue
		}
		if s.callerBlocked(t, u, verb == "PRIVMSG") || s.farCallerBlocked(t, u, verb == "PRIVMSG") {
			continue
		}
		if why := s.antiSpam(c, nil, t, verb, text); why != "" {
			fail(irc.ErrCantSendToUser, t.Nick, why)
			continue
		}
		if file, ok := dccFile(text); ok && !tagOnly && !c.isOper() && !t.Service {
			if d := s.dccDenied(file, false); d != nil {
				fail(irc.ErrCantSendToUser, t.Nick, "Cannot DCC SEND file "+file+" ("+dccReason(d)+")")
				continue
			}
			if s.dccSoftBlocked(u, t, file) {
				continue
			}
		}
		if u.HasMode('g') && t != u && !t.Service && !tagOnly {
			s.acceptAdd(c, t) // +g: whoever you write to may answer
		}
		if t.HasMode('G') && t != u && !tagOnly {
			text = censor(text, s.cfg.Censor.Words, s.cfg.CensorReplace()) // +G: they don't want to read those words
		}
		o := build(t.Nick)
		if !tagOnly {
			s.noteMsg(o.msgid, u, t.Nick)
		}
		if c.caps["echo-message"] {
			c.deliver(o)
		}
		if s.silenced(t, u) {
			continue // SILENCE: dropped without a word, like UnrealIRCd
		}
		if s.svc.IsBot(t) {
			if verb == "PRIVMSG" {
				for _, line := range s.mlTexts(m.Params[1]) {
					s.svc.Message(c.uid, t, line)
				}
			}
			continue
		}
		if t == u && c.caps["echo-message"] && c.capture != nil {
			// To yourself with echo-message: the echo carries the label,
			// the delivered copy goes out on its own, unlabeled.
			held := c.capture
			c.capture = nil
			c.deliver(o)
			c.capture = held
			continue
		}
		if !s.ours(t.UID) {
			s.mlRouteUser(u.UID, t, verb, text, tags, o.msgid)
		} else {
			s.deliverTo(t, o)
		}
		s.recordPrivate(u, t, o)
		if verb == "PRIVMSG" && t.Away != "" {
			s.reply(c, irc.RplAway, t.Nick, t.Away)
			s.wpAway(c, t, o, text) // every session away: a phone notification too (webpush.go)
		}
	}
}

// cannotSendWhy returns why u may not talk in ch, or "" when it may. soft
// reports a stop that +U turns into a message for the ops (+m and bans).
func cannotSendWhy(ch *state.Channel, u *state.User) (why string, soft bool) {
	mem := ch.Member(u)
	if mem != nil && mem.AtLeast(state.RankVoice) {
		return "", false
	}
	switch {
	case mem == nil && ch.HasMode('n') && !ch.Bypasses(u, "external"):
		return "Cannot send to channel (no external messages)", false
	case ch.HasMode('m') && !ch.Bypasses(u, "moderated"):
		return "Cannot send to channel (+m)", true
	case ch.HasMode('M') && u.Account == "":
		return "You need to identify to a registered nick to talk in that channel", false
	case ch.IsMuted(u):
		return "Cannot send to channel (you're banned)", true
	}
	if p := ch.Param('W'); p != "" && mem != nil && !u.Service && !u.Modes['o'] {
		if n, err := strconv.Atoi(p); err == nil {
			if left := time.Duration(n)*time.Second - time.Since(mem.Joined); left > 0 {
				return "You must wait " + strconv.Itoa(int(left/time.Second)+1) + " more seconds before you can talk in this channel (+W)", false
			}
		}
	}
	return "", false
}
