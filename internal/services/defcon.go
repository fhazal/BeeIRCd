package services

// OperServ DEFCON (Anope 2.0's os_defcon). 5 is normal; what levels 4 to
// 1 do is set in [services] defcon_level4 .. defcon_level1 (options in
// config.DefconOptions). Unset, each lower level adds to the one above:
//   4  no new nick or channel registrations
//   3  no new memos (opers still may)
//   2  new connections are disconnected (opers' and linked servers'
//      netjoins are not)
//   1  services answer IRC operators only
// Everyone gets a Global notice when the level changes (defcon_global).

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// defconBusy is the reply Anope gives while DEFCON blocks something.
const defconBusy = "Services are in DefCon mode, please try again later."

// defconSessionReason is Anope's kill reason for reducedsessions.
const defconSessionReason = "Defcon session limit exceeded"

// DefconLevel is the network's DEFCON level (5 = normal).
func (s *Services) DefconLevel() int {
	if s.defcon == 0 {
		return 5
	}
	return s.defcon
}

// defconOn reports whether the current level does opt.
func (s *Services) defconOn(opt string) bool {
	l := s.DefconLevel()
	return l < 5 && s.cfg.Services.DefconHas(l, opt)
}

// defconBlocks reports whether DEFCON option opt is on, and tells c why.
func (s *Services) defconBlocks(c *Client, sv *service, opt string) bool {
	if !s.defconOn(opt) {
		return false
	}
	s.svcReply(c, sv, defconBusy)
	return true
}

// defconLines says what level does, one line per option (Anope's
// SendLevels).
func (s *Services) defconLines(level int) []string {
	if level >= 5 {
		return nil
	}
	cfg := s.cfg.Services
	var out []string
	for _, o := range []struct{ opt, text string }{
		{"nonewchannels", "No new channel registrations"},
		{"nonewnicks", "No new nick registrations"},
		{"nomlockchanges", "No mode lock changes"},
		{"forcechanmodes", fmt.Sprintf("Force channel modes (%s) to be set on all channels", cfg.DefconChanModesOr())},
		{"reducedsessions", fmt.Sprintf("Use the reduced session limit of %d", cfg.DefconSessionLimitOr())},
		{"nonewclients", "Kill any new clients connecting"},
		{"operonly", "Ignore non-opers with a message"},
		{"silentoperonly", "Silently ignore non-opers"},
		{"akillnewclients", "AKILL any new clients connecting"},
		{"nonewmemos", "No new memos sent"},
	} {
		if cfg.DefconHas(level, o.opt) {
			out = append(out, o.text)
		}
	}
	return out
}

// DefconWords says what DEFCON level n does, in one line.
func (s *Services) DefconWords(n int) string {
	if n >= 5 {
		return "normal"
	}
	lines := s.defconLines(n)
	if len(lines) == 0 {
		return "nothing set"
	}
	for i, l := range lines {
		if !strings.HasPrefix(l, "AKILL") {
			lines[i] = strings.ToLower(l[:1]) + l[1:]
		}
	}
	return strings.Join(lines, ", ")
}

func osDefcon(s *Services, c *Client, args []string) {
	if len(args) == 0 {
		s.defconShow(c)
		return
	}
	if !s.needFlag(c, s.operServ, 'a') {
		return
	}
	n, err := strconv.Atoi(args[0])
	if err != nil || n < 1 || n > 5 {
		s.os(c, "Syntax: DEFCON [1|2|3|4|5]")
		return
	}
	was := s.DefconLevel()
	s.defconSet(n)
	s.audit(c, s.operServ, "DEFCON %d (was %d)", n, was)
	s.osLog(c, "to change the DefCon level to %d", n)
	s.defconShow(c)
	if n != was {
		s.defconGlobal(n)
		s.snotice('a', "%s changed the DEFCON level to %d (%s)", c.user.Nick, n, s.DefconWords(n))
	}
}

// defconShow is DEFCON's answer: the level and what it does.
func (s *Services) defconShow(c *Client) {
	s.os(c, "Services are now at DEFCON %d.", s.DefconLevel())
	for _, l := range s.defconLines(s.DefconLevel()) {
		s.os(c, "* %s", l)
	}
}

// defconSet moves to level n: starts the timeout back to 5 (Anope: every
// DEFCON command starts it again) and sets or takes back the forced
// channel modes.
func (s *Services) defconSet(n int) {
	s.defcon = n
	s.defconUntil = time.Time{}
	if d := s.cfg.Services.DefconTimeoutOr(); d > 0 && n < 5 {
		s.defconUntil = time.Now().Add(d)
	}
	s.defconRun()
}

// defconGlobal sends the Global notices for a change to level n, as
// Anope: at 5 defcon_off_message (BeeIRCd: else the level, as before),
// below it the level and then defcon_message.
func (s *Services) defconGlobal(n int) {
	cfg := s.cfg.Services
	if !cfg.DefconGlobalOn() {
		return
	}
	lines := []string{fmt.Sprintf("The Defcon level is now at: %d", n)} // Anope's wording
	switch {
	case n == 5 && cfg.DefconOffMessage != "":
		lines = []string{cfg.DefconOffMessage}
	case n < 5 && cfg.DefconMessage != "":
		lines = append(lines, cfg.DefconMessage)
	}
	for _, oc := range s.clients {
		if !oc.closed {
			for _, l := range lines {
				s.botSay(s.global.user.UID, oc.user.UID, l)
			}
		}
	}
}

// defconTick returns to DEFCON 5 once defcon_timeout ran out.
func (s *Services) defconTick(now time.Time) {
	if s.defconUntil.IsZero() || now.Before(s.defconUntil) {
		return
	}
	s.defconUntil = time.Time{}
	if s.DefconLevel() == 5 {
		return
	}
	s.defconSet(5)
	s.logTo(s.operServ, "Defcon level timeout, returning to level 5")
	s.snotice('a', "DEFCON timed out: back to level 5 (normal)")
	s.defconGlobal(5)
}

// defconNewUser deals with someone who just connected, as Anope's
// OnUserConnect: akillnewclients AKILLs their host, it and nonewclients
// disconnect them, reducedsessions disconnects them when their IP has
// more than defcon_session_limit connections and no session exception.
// Opers and people older than a minute (a netjoin) are left alone.
func (s *Services) defconNewUser(c *Client) bool {
	u := c.user
	if s.DefconLevel() == 5 || u.Service || c.isOper() || time.Since(u.SignOn) > time.Minute {
		return false
	}
	reason := s.cfg.Services.DefconAkillReason
	if reason == "" {
		reason = "This network is in DEFCON " + strconv.Itoa(s.DefconLevel()) + ": no new connections for now, please try again later"
	}
	if s.defconOn("akillnewclients") {
		s.defconAkill(u, reason)
	}
	if s.defconOn("nonewclients") || s.defconOn("akillnewclients") {
		if !c.closed {
			s.host.Kill(u.UID, s.operServ.user.Nick, reason)
		}
		return true
	}
	if s.defconOn("reducedsessions") {
		if _, ok := s.sessionExcept(c.ip, u.RealHost); !ok && s.sessionCounts()[s.clientCloneKey(c)] > s.cfg.Services.DefconSessionLimitOr() {
			s.host.Kill(u.UID, s.operServ.user.Nick, defconSessionReason)
			return true
		}
	}
	return false
}

// defconAkill is akillnewclients: an AKILL on *@host for
// defcon_akill_expire, which removes everyone on it.
func (s *Services) defconAkill(u *state.User, reason string) {
	if s.readonly {
		return
	}
	mask, problem := s.netbanMask(store.BanAkill, "*@"+u.RealHost)
	if problem != "" {
		return
	}
	for _, b := range s.liveAkills() {
		if b.Mask == mask {
			return
		}
	}
	now := time.Now()
	b := store.NetBan{Kind: store.BanAkill, Mask: mask, Reason: s.akillReason("", reason), SetBy: s.operServ.user.Nick, SetAt: now, Expires: now.Add(s.cfg.Services.DefconAkillExpireOr())}
	if err := s.store.AddNetBan(b); err != nil {
		s.log.Printf("services database: %v", err)
		return
	}
	s.reloadOperData()
	s.snotice('x', "%s", banAddedText(b.SetBy, b.Kind, mask, b.Reason, now, b.Expires))
	s.logTo(s.operServ, "DEFCON: adding akill for "+mask)
	for _, oc := range s.banHits(&b) {
		ou := oc.user
		if ou.Service || s.exempt(ou.TrueIdent(), ou.RealHost, ou.IP) {
			continue
		}
		s.logNetBanHit(&b, ou)
		s.reply(oc, irc.ErrYoureBannedCreep, "You are banned from this network: "+b.Reason)
		s.quit(oc, "Banned: "+b.Reason)
	}
}

// defconOperOnly is operonly (services tell everyone but opers they are
// busy) and silentoperonly (they say nothing).
func (s *Services) defconOperOnly(c *Client, sv *service) bool {
	if s.DefconLevel() == 5 || c.isOper() {
		return false
	}
	if s.defconOn("operonly") {
		s.svcReply(c, sv, defconBusy)
		return true
	}
	return s.defconOn("silentoperonly")
}

// defconModes reads defcon_chanmodes into changes.
func (s *Services) defconModes() []modeChange {
	fields := strings.Fields(s.cfg.Services.DefconChanModesOr())
	if len(fields) == 0 {
		return nil
	}
	args, add := fields[1:], true
	var out []modeChange
	for _, m := range []byte(fields[0]) {
		switch {
		case m == '+' || m == '-':
			add = m == '+'
		case m == 'l' && add:
			if len(args) == 0 {
				continue
			}
			out = append(out, modeChange{true, 'l', args[0]})
			args = args[1:]
		default:
			out = append(out, modeChange{add, m, ""})
		}
	}
	return out
}

// defconRun sets defcon_chanmodes on every channel when forcechanmodes
// comes on, and the reverse when it goes off (Anope's runDefCon).
func (s *Services) defconRun() {
	on := s.defconOn("forcechanmodes")
	if on == s.defconModesSet {
		return
	}
	s.defconModesSet = on
	changes := s.defconModes()
	if !on {
		for i := range changes {
			changes[i].add = !changes[i].add
			if changes[i].mode == 'l' {
				changes[i].arg = ""
			}
		}
	}
	if len(changes) == 0 {
		return
	}
	s.logTo(s.operServ, "DEFCON: setting "+modeText(changes)+" on all channels")
	for _, ch := range s.net.Channels() {
		s.svcMode(s.operServ, ch, changes)
	}
}

// modeText writes changes as a mode string, like +R-c.
func modeText(changes []modeChange) string {
	var b strings.Builder
	var args []string
	sign := byte(0)
	for _, m := range changes {
		if want := map[bool]byte{true: '+', false: '-'}[m.add]; want != sign {
			sign = want
			b.WriteByte(sign)
		}
		b.WriteByte(m.mode)
		if m.arg != "" {
			args = append(args, m.arg)
		}
	}
	return strings.Join(append([]string{b.String()}, args...), " ")
}

// defconNewChannel sets the forced modes on a channel just made (Anope's
// OnChannelSync).
func (s *Services) defconNewChannel(name string) {
	if !s.defconOn("forcechanmodes") {
		return
	}
	if ch := s.net.Channel(name); ch != nil {
		s.svcMode(s.operServ, ch, s.defconModes())
	}
}

// defconModeCheck undoes what someone (not a service or a server) changed
// of the forced modes while forcechanmodes is on.
func (s *Services) defconModeCheck(ch *state.Channel, e *state.ChannelMode) {
	if !s.defconOn("forcechanmodes") {
		return
	}
	if u := s.net.UserByUID(e.Source); u == nil || u.Service {
		return
	}
	forced := s.defconModes()
	var undo []modeChange
	for _, m := range e.Changes {
		for _, f := range forced {
			if f.mode == m.Mode && f.add != m.Add {
				arg := f.arg
				if !f.add && f.mode == 'l' {
					arg = ""
				}
				undo = append(undo, modeChange{f.add, f.mode, arg})
			}
		}
	}
	if len(undo) > 0 {
		s.svcMode(s.operServ, ch, undo)
	}
}

// AddCommands adds commands the server runs to an existing service
// (OperServ JUPE, NOOP, SERVER live in the server).
func (s *Services) AddCommands(botNick string, cmds map[string]BotCommand) {
	sv := s.services[irc.Fold(botNick)]
	if sv == nil {
		return
	}
	for name, bc := range cmds {
		run := bc.Run
		sv.cmds[name] = svcCmd{bc.Syntax, bc.Short, bc.Long, func(_ *Services, c *Client, args []string) { run(c.user.UID, args) }}
		sv.order = append(sv.order, name)
	}
	sort.Strings(sv.order)
}
