package services

import (
	"strings"
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// [services] max_entrymsgs, max_access and max_channels change the limits
// at once (the config is read live, as after a rehash).
func TestServicesLimitSettings(t *testing.T) {
	svc, h := newServices(t)
	ns, cs := h.net.UserByNick("NickServ"), h.net.UserByNick("ChanServ")
	bee := regChannel(t, svc, h, "1LFAAAAAA", "Bee")

	svc.cfg.Services.MaxEntryMsgs = 2
	for _, l := range []string{"one", "two", "three"} {
		svc.Message(bee.UID, cs, "ENTRYMSG #hive ADD "+l)
	}
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "has 2 lines already") {
		t.Errorf("ENTRYMSG past max_entrymsgs 2: %q", got)
	}

	svc.cfg.Services.MaxAccess = 1
	svc.Message(bee.UID, ns, "ACCESS ADD ~bee@one.example")
	svc.Message(bee.UID, ns, "ACCESS ADD ~bee@two.example")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "access list is full (1 masks)") {
		t.Errorf("ACCESS past max_access 1: %q", got)
	}

	svc.cfg.Services.MaxChannels = 1
	h.emitFlush(t, &state.Join{UID: bee.UID, Channel: "#comb", TS: 1})
	svc.Message(bee.UID, cs, "REGISTER #comb comb")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "You found 1 channels already") {
		t.Errorf("REGISTER past max_channels 1: %q", got)
	}
}

// pmHost is fakeHost with PRIVMSG (SET MESSAGE): those land in pms.
type pmHost struct {
	*fakeHost
	pms []string
}

func (h *pmHost) Privmsg(from, to, text string) {
	if u := h.net.UserByUID(to); u != nil {
		h.pms = append(h.pms, u.Nick+": "+text)
	}
}

// NickServ SET MESSAGE ON: the bots answer with PRIVMSG; [services]
// use_privmsg = false refuses the option and sends notices again.
func TestSetMessage(t *testing.T) {
	svc, fh := newServices(t)
	h := &pmHost{fakeHost: fh}
	svc.host = h
	ns := fh.net.UserByNick("NickServ")
	bee := regNick(t, svc, fh, "1LFAAAAAA", "Bee")

	svc.Message(bee.UID, ns, "SET MESSAGE ON")
	if len(h.pms) != 1 || !strings.Contains(h.pms[0], "reply to Bee with messages") {
		t.Fatalf("SET MESSAGE ON: pms %q, notices %q", h.pms, noticeTo(fh, "Bee"))
	}
	svc.Message(bee.UID, ns, "INFO Bee")
	if got := strings.Join(h.pms, "\n"); !strings.Contains(got, "message mode") || noticeTo(fh, "Bee") != "" {
		t.Errorf("INFO with SET MESSAGE: pms %q", got)
	}

	h.pms = nil
	off := false
	svc.cfg.Services.UsePrivmsg = &off
	svc.Message(bee.UID, ns, "SET MESSAGE OFF")
	if got := noticeTo(fh, "Bee"); len(h.pms) != 0 || !strings.Contains(got, "You cannot SET MESSAGE on this network") {
		t.Errorf("use_privmsg off: pms %q, notices %q", h.pms, got)
	}

	// SASET MESSAGE for opers (flag s).
	svc.cfg.Services.UsePrivmsg = nil
	boss := regNick(t, svc, fh, "1LFAAAAAB", "Boss")
	fh.opers = map[string]string{boss.UID: "os"}
	svc.Message(boss.UID, ns, "SASET MESSAGE Bee OFF")
	if got := noticeTo(fh, "Boss"); !strings.Contains(got, "reply to Bee with notices") {
		t.Errorf("SASET MESSAGE: %q", got)
	}
	a, _ := svc.store.AccountByNick("Bee")
	if a.UseMsg {
		t.Error("SASET MESSAGE OFF didn't save")
	}
}

// fjHost is fakeHost whose ForceJoin really joins.
type fjHost struct {
	*fakeHost
	joins []string
}

func (h *fjHost) ForceJoin(uid, channel string) {
	h.joins = append(h.joins, channel)
	h.Emit(&state.Join{UID: uid, Channel: channel, TS: 1})
}

// NickServ LOGOUT <nick> needs oper flag s, won't log out another oper,
// and REVALIDATE starts the identify timer again.
func TestLogoutOther(t *testing.T) {
	svc, h := newServices(t)
	ns := h.net.UserByNick("NickServ")
	bee := regNick(t, svc, h, "1LFAAAAAA", "Bee")
	wasp := regNick(t, svc, h, "1LFAAAAAB", "Wasp")
	boss := regNick(t, svc, h, "1LFAAAAAC", "Boss")

	svc.Message(wasp.UID, ns, "LOGOUT Bee")
	if got := noticeTo(h, "Wasp"); !strings.Contains(got, "oper flag s") || svc.AccountID(bee.UID) == 0 {
		t.Fatalf("non-oper LOGOUT Bee: %q", got)
	}
	h.opers = map[string]string{boss.UID: "os", wasp.UID: "o"}
	svc.Message(boss.UID, ns, "LOGOUT Wasp")
	if got := noticeTo(h, "Boss"); !strings.Contains(got, "they are an IRC operator") || svc.AccountID(wasp.UID) == 0 {
		t.Errorf("LOGOUT an oper: %q", got)
	}
	svc.Message(boss.UID, ns, "LOGOUT Nobody")
	if got := noticeTo(h, "Boss"); !strings.Contains(got, "isn't currently in use") {
		t.Errorf("LOGOUT nobody: %q", got)
	}
	svc.Message(boss.UID, ns, "LOGOUT Bee REVALIDATE")
	if got := noticeTo(h, "Boss"); !strings.Contains(got, "Nick Bee has been logged out") {
		t.Errorf("LOGOUT Bee: %q", got)
	}
	if svc.AccountID(bee.UID) != 0 || bee.Account != "" {
		t.Error("Bee still identified")
	}
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "registered and protected") {
		t.Errorf("REVALIDATE didn't ask Bee to identify: %q", got)
	}
	svc.Message(boss.UID, ns, "LOGOUT Bee")
	if got := noticeTo(h, "Boss"); !strings.Contains(got, "Bee isn't identified") {
		t.Errorf("LOGOUT twice: %q", got)
	}
}

// RECOVER of an old session of the same account rejoins its channels and
// gives back its status there (restore_on_recover); a session of someone
// else gives nothing back.
func TestRecoverRestoresStatus(t *testing.T) {
	svc, fh := newServices(t)
	h := &fjHost{fakeHost: fh}
	svc.host = h
	ns := fh.net.UserByNick("NickServ")
	old := regNick(t, svc, fh, "1LFAAAAAA", "Bee")
	wasp := helpUser(t, fh, "1LFAAAAAB", "Wasp")
	fh.emitFlush(t, &state.Join{UID: wasp.UID, Channel: "#free", TS: 1})
	fh.emitFlush(t, &state.Join{UID: old.UID, Channel: "#free", TS: 1})
	fh.emitFlush(t, &state.ChannelMode{Source: wasp.UID, Channel: "#free", Changes: []state.ModeChange{{Add: true, Mode: 'v', Arg: "Bee", UID: old.UID}}})

	fresh := helpUser(t, fh, "1LFAAAAAC", "Bee_")
	svc.Message(fresh.UID, ns, "IDENTIFY Bee honeypot42")
	fh.waitFor("Bee_", "recognized")
	svc.Message(fresh.UID, ns, "RECOVER Bee")
	if got := noticeTo(fh, "Bee"); fresh.Nick != "Bee" || !strings.Contains(got, "You now have Bee") {
		t.Fatalf("RECOVER: nick %s, %q", fresh.Nick, got)
	}
	ch := fh.net.Channel("#free")
	if m := ch.Member(fresh); m == nil || !m.Has(state.RankVoice) {
		t.Fatalf("after RECOVER: member %+v, joins %v", m, h.joins)
	}
	if c := svc.clients[fresh.UID]; c.recoverRanks != nil {
		t.Errorf("left to restore: %v", c.recoverRanks)
	}

	// Off: nothing is rejoined.
	off := false
	svc.cfg.Services.RestoreOnRecover = &off
	again := helpUser(t, fh, "1LFAAAAAD", "Bee__")
	svc.Message(again.UID, ns, "IDENTIFY Bee honeypot42")
	fh.waitFor("Bee__", "recognized")
	h.joins = nil
	svc.Message(again.UID, ns, "RECOVER Bee")
	noticeTo(fh, "Bee")
	if again.Nick != "Bee" || len(h.joins) != 0 {
		t.Errorf("restore_on_recover off: nick %s, joins %v", again.Nick, h.joins)
	}
}

// ChanServ ACCESS by mask and by #channel: a matching (even unidentified)
// person gets the status on join; a #channel entry covers everyone on that
// channel's access list. LIST shows them after the nicks; DEL takes the
// mask or its number.
func TestAccessMaskAndChannel(t *testing.T) {
	svc, h := newServices(t)
	cs := h.net.UserByNick("ChanServ")
	bee := regChannel(t, svc, h, "1LFAAAAAA", "Bee")

	svc.Message(bee.UID, cs, "ACCESS #hive ADD *!~wasp@leaf.example AOP")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "*!~wasp@leaf.example added to the access list of #hive at level AOP") {
		t.Fatalf("ACCESS ADD mask: %q", got)
	}
	wasp := helpUser(t, h, "1LFAAAAAB", "Wasp")
	h.emitFlush(t, &state.Join{UID: wasp.UID, Channel: "#hive", TS: 1})
	if m := h.net.Channel("#hive").Member(wasp); m == nil || !m.Has(state.RankOp) {
		t.Errorf("Wasp (mask AOP) not opped on join: %+v", m)
	}

	// #comb's access list counts on #hive.
	moth := regNick(t, svc, h, "1LFAAAAAC", "Moth")
	h.emitFlush(t, &state.Join{UID: moth.UID, Channel: "#comb", TS: 1})
	svc.Message(moth.UID, cs, "REGISTER #comb comb")
	h.waitFor("Moth", "You are its Founder")
	ant := regNick(t, svc, h, "1LFAAAAAD", "Ant")
	svc.Message(moth.UID, cs, "ACCESS #comb ADD Ant 3")
	svc.Message(bee.UID, cs, "ACCESS #hive ADD #comb VOP")
	svc.Message(bee.UID, cs, "ACCESS #hive ADD #hive VOP")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "#comb added to the access list of #hive") || !strings.Contains(got, "can't add a channel to its own") {
		t.Fatalf("ACCESS ADD #channel: %q", got)
	}
	h.emitFlush(t, &state.Join{UID: ant.UID, Channel: "#hive", TS: 1})
	if m := h.net.Channel("#hive").Member(ant); m == nil || !m.Has(state.RankVoice) {
		t.Errorf("Ant (on #comb's list) not voiced in #hive: %+v", m)
	}
	reg, _ := svc.store.ChannelByName("#hive")
	if lvl := svc.clientLevel(svc.clients[moth.UID], reg).level; lvl != 3 {
		t.Errorf("Moth (#comb's founder) on #hive: level %d, want 3", lvl)
	}

	svc.Message(bee.UID, cs, "ACCESS #hive LIST")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "*!~wasp@leaf.example") || !strings.Contains(got, "#comb") {
		t.Errorf("ACCESS LIST: %q", got)
	}
	svc.Message(bee.UID, cs, "ACCESS #hive DEL *!~wasp@leaf.example")
	svc.Message(bee.UID, cs, "ACCESS #hive DEL 1")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "*!~wasp@leaf.example removed") || !strings.Contains(got, "#comb removed") {
		t.Errorf("ACCESS DEL: %q", got)
	}
	if n := len(svc.store.MaskAccessList(reg)); n != 0 {
		t.Errorf("%d mask entries left", n)
	}
	if m := h.net.Channel("#hive").Member(wasp); m.Has(state.RankOp) {
		t.Error("Wasp kept op after the mask entry went")
	}
	if err := svc.store.VerifyCache(); err != nil {
		t.Error(err)
	}
}

// CLONE ... LEVELS copies only the levels; SET SIGNKICK LEVEL signs only
// kicks by people without the SIGNKICK privilege, ON every kick.
func TestCloneLevelsAndSignKick(t *testing.T) {
	svc, h := newServices(t)
	cs := h.net.UserByNick("ChanServ")
	bee := regChannel(t, svc, h, "1LFAAAAAA", "Bee")
	h.emitFlush(t, &state.Join{UID: bee.UID, Channel: "#comb", TS: 1})
	svc.Message(bee.UID, cs, "REGISTER #comb comb")
	h.waitFor("Bee", "You are its Founder")
	regNick(t, svc, h, "1LFAAAAAB", "Wasp")
	svc.Message(bee.UID, cs, "LEVELS #hive SET TOPIC 50")
	svc.Message(bee.UID, cs, "ACCESS #hive ADD Wasp 5")
	svc.Message(bee.UID, cs, "CLONE #hive #comb LEVELS")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "Copied from #hive to #comb: levels.") {
		t.Fatalf("CLONE LEVELS: %q", got)
	}
	comb, _ := svc.store.ChannelByName("#comb")
	if svc.privLevel(comb, "TOPIC") != 50 {
		t.Errorf("TOPIC on #comb is %d", svc.privLevel(comb, "TOPIC"))
	}
	if l, _ := svc.store.AccessList(comb, 0); len(l) != 0 {
		t.Errorf("CLONE LEVELS copied access: %+v", l)
	}

	hive, _ := svc.store.ChannelByName("#hive")
	c := svc.clients[bee.UID]
	founder := svc.clientLevel(c, hive)
	if got := svc.signed(hive, c, founder, "bye"); got != "bye" {
		t.Errorf("default (LEVEL): founder's kick signed: %q", got)
	}
	svc.Message(bee.UID, cs, "SET #hive SIGNKICK ON")
	hive, _ = svc.store.ChannelByName("#hive")
	if got := svc.signed(hive, c, founder, "bye"); got != "(Bee) bye" {
		t.Errorf("SIGNKICK ON: founder's kick %q", got)
	}
	svc.Message(bee.UID, cs, "SET #hive SIGNKICK LEVEL")
	svc.Message(bee.UID, cs, "INFO #hive")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "sign kick level") {
		t.Errorf("INFO after SIGNKICK LEVEL: %q", got)
	}
	hive, _ = svc.store.ChannelByName("#hive")
	if !hive.SignKick || hive.SignKickAlways || svc.signed(hive, c, founder, "bye") != "bye" {
		t.Errorf("SIGNKICK LEVEL: %+v", hive)
	}
}

// ChanServ LIST: #from-to ranges, description matches, NOEXPIRE for opers.
func TestChanServListRanges(t *testing.T) {
	svc, h := newServices(t)
	cs := h.net.UserByNick("ChanServ")
	bee := regChannel(t, svc, h, "1LFAAAAAA", "Bee")
	for _, name := range []string{"#comb", "#wax"} {
		h.emitFlush(t, &state.Join{UID: bee.UID, Channel: name, TS: 1})
		svc.Message(bee.UID, cs, "REGISTER "+name+" sweet "+name)
		h.waitFor("Bee", "You are its Founder")
	}
	svc.Message(bee.UID, cs, "LIST #2-3")
	got := noticeTo(h, "Bee")
	if strings.Contains(got, "#comb ") || !strings.Contains(got, "#hive") || !strings.Contains(got, "#wax") {
		t.Errorf("LIST #2-3: %q", got)
	}
	svc.Message(bee.UID, cs, "LIST sweet*")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "2 channels match") {
		t.Errorf("LIST by description: %q", got)
	}
	wax, _ := svc.store.ChannelByName("#wax")
	wax.NoExpire = true
	svc.store.SaveChannel(wax)
	svc.Message(bee.UID, cs, "LIST * NOEXPIRE")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "3 channels match") {
		t.Errorf("non-oper NOEXPIRE filter must be ignored: %q", got)
	}
	h.opers = map[string]string{bee.UID: "o"}
	svc.Message(bee.UID, cs, "LIST * NOEXPIRE")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "!#wax") || !strings.Contains(got, "1 channel matches") {
		t.Errorf("oper LIST * NOEXPIRE: %q", got)
	}
}

// MemoServ SET LIMIT for opers with flag s: anyone's box, NONE, 0 and
// HARD, which keeps the owner from changing it (Anope's ms_set).
func TestMemoSetLimitOper(t *testing.T) {
	svc, h := newServices(t)
	ms := h.net.UserByNick("MemoServ")
	bee := regChannel(t, svc, h, "1LFAAAAAA", "Bee")
	wasp := regNick(t, svc, h, "1LFAAAAAB", "Wasp")
	boss := regNick(t, svc, h, "1LFAAAAAC", "Boss")
	h.opers = map[string]string{boss.UID: "os"}
	say := func(u *state.User, line, want string) {
		t.Helper()
		svc.Message(u.UID, ms, line)
		if got := noticeTo(h, u.Nick); !strings.Contains(got, want) {
			t.Errorf("%s %q: got %q, want %q", u.Nick, line, got, want)
		}
	}
	say(wasp, "SET LIMIT Bee 5", "Syntax: SET LIMIT [#chan] <n>, from 1 to 50")
	say(boss, "SET LIMIT Bee 2 HARD", "Memo limit for Bee set to 2.")
	say(bee, "SET LIMIT 10", "You are not permitted to change your memo limit.")
	say(bee, "INFO", "Your memo limit is 2, and may not be changed.")
	say(boss, "SEND Bee one", "Memo sent")
	say(boss, "SEND Bee two", "Memo sent")
	say(boss, "SEND Bee three", "memo box is full")
	say(boss, "SET LIMIT Bee NONE", "Memo limit disabled for Bee.")
	say(boss, "SEND Bee three", "Memo sent")
	say(bee, "INFO", "You have no limit on the number of memos you may keep.")
	say(bee, "SET LIMIT 10", "You now keep at most 10 memos.")
	say(boss, "SET LIMIT #hive 0 HARD", "Memo limit for #hive set to 0.")
	say(bee, "SET LIMIT #hive 5", "The memo limit for #hive may not be changed.")
	say(boss, "SEND #hive hi", "memo box of #hive is full")
	say(boss, "SET LIMIT 0", "You will no longer be able to receive memos.")
	say(boss, "SET LIMIT NONE HARD", "Your memo limit has been disabled.")
	say(boss, "SET LIMIT Bee lots", "Syntax: SET LIMIT [<nick> | #chan] {<n> | NONE} [HARD]")
	say(boss, "SET LIMIT Nobody 5", "Nobody isn't a registered nick.")
	if a, _ := svc.store.AccountByNick("Boss"); a == nil || a.MemoLimit != store.MemoNoLimit || !a.MemoHardMax {
		t.Errorf("Boss box: %+v", a)
	}
	if err := svc.store.VerifyCache(); err != nil {
		t.Error(err)
	}
}

// [services] global_show_nick puts "[nick] " in front of GLOBAL lines
// (Anope's anonymousglobal = no); off, they come from Global alone.
func TestGlobalShowNick(t *testing.T) {
	svc, h := newServices(t)
	gl := h.net.UserByNick("Global")
	op := helpUser(t, h, "1LFAAAAAB", "Op")
	helpUser(t, h, "1LFAAAAAC", "Plain")
	h.opers = map[string]string{op.UID: "og"}
	svc.Message(op.UID, gl, "GLOBAL hello all")
	if got := noticeTo(h, "Plain"); got != "hello all" {
		t.Errorf("anonymous: %q", got)
	}
	svc.cfg.Services.GlobalShowNick = true
	svc.Message(op.UID, gl, "QUEUE ADD one")
	svc.Message(op.UID, gl, "QUEUE ADD two")
	svc.Message(op.UID, gl, "GLOBAL")
	if got := noticeTo(h, "Plain"); got != "[Op] one\n[Op] two" {
		t.Errorf("with nick: %q", got)
	}
}

// newcomer connects now from ip (not a netjoin).
func newcomer(t *testing.T, h *fakeHost, uid, nick, ip string) *state.User {
	t.Helper()
	u := &state.User{UID: uid, Nick: nick, Ident: "~x", Host: nick + ".example", RealHost: nick + ".example",
		IP: ip, Server: "leaf.test", Modes: map[byte]bool{}, SignOn: time.Now()}
	h.emitFlush(t, &state.UserAdd{User: u})
	return u
}

// The DEFCON options of Anope's os_defcon: each level does what
// [services] defcon_levelN says.
func TestDefconOptions(t *testing.T) {
	svc, h := newServices(t)
	os, ns, cs := h.net.UserByNick("OperServ"), h.net.UserByNick("NickServ"), h.net.UserByNick("ChanServ")
	bee := regChannel(t, svc, h, "1LFAAAAAA", "Bee")
	boss := helpUser(t, h, "1LFAAAAAC", "Boss")
	h.opers = map[string]string{boss.UID: "oa"}
	sc := &svc.cfg.Services
	sc.DefconLevel4 = "nomlockchanges forcechanmodes"
	sc.DefconLevel3 = "none"
	sc.DefconLevel2 = "silentoperonly reducedsessions"
	sc.DefconLevel1 = "akillnewclients"
	sc.DefconSessionLimit = 1
	sc.DefconAkillReason = "Closed for now"
	sc.DefconMessage, sc.DefconOffMessage = "Hold tight.", "All clear."
	sc.DefconTimeout = &config.Duration{Duration: time.Hour}
	hive := func() *state.Channel { return h.net.Channel("#hive") }

	// 4: mode locks frozen, +R forced everywhere and kept.
	svc.Message(boss.UID, os, "DEFCON 4")
	got := noticeTo(h, "Boss")
	if !strings.Contains(got, "Services are now at DEFCON 4.") || !strings.Contains(got, "* No mode lock changes") ||
		!strings.Contains(got, "* Force channel modes (+R) to be set on all channels") || strings.Contains(got, "registrations") {
		t.Errorf("DEFCON 4: %q", got)
	}
	if got := noticeTo(h, "Bee"); got != "The Defcon level is now at: 4\nHold tight." {
		t.Errorf("Global at 4: %q", got)
	}
	if !hive().HasMode('R') {
		t.Error("#hive not +R")
	}
	svc.Message(bee.UID, cs, "MODE #hive LOCK ADD +s")
	svc.Message(bee.UID, cs, "SET #hive MLOCK +s")
	if got := noticeTo(h, "Bee"); strings.Count(got, defconBusy) != 2 {
		t.Errorf("mode lock at 4: %q", got)
	}
	h.emitFlush(t, &state.ChannelMode{Source: bee.UID, Channel: "#hive", By: "Bee", Changes: []state.ModeChange{{Add: false, Mode: 'R'}}})
	if !hive().HasMode('R') {
		t.Error("-R by Bee stayed")
	}
	h.emitFlush(t, &state.Join{UID: bee.UID, Channel: "#new", TS: 2})
	if ch := h.net.Channel("#new"); ch == nil || !ch.HasMode('R') {
		t.Error("new channel not +R")
	}

	// 3 ("none"): nothing, and the forced modes are taken back.
	svc.Message(boss.UID, os, "DEFCON 3")
	if got := noticeTo(h, "Boss"); strings.Contains(got, "* ") {
		t.Errorf("DEFCON 3 does something: %q", got)
	}
	if hive().HasMode('R') || h.net.Channel("#new").HasMode('R') {
		t.Error("+R not taken back")
	}

	// 2: silent for non-opers; a second connection from one IP goes.
	svc.Message(boss.UID, os, "DEFCON 2")
	noticeTo(h, "Bee")
	svc.Message(bee.UID, ns, "INFO Bee")
	if got := noticeTo(h, "Bee"); got != "" {
		t.Errorf("silentoperonly answered: %q", got)
	}
	newcomer(t, h, "1LFAAAAAD", "One", "192.0.2.7")
	newcomer(t, h, "1LFAAAAAE", "Two", "192.0.2.7")
	if h.net.UserByNick("One") == nil || h.net.UserByNick("Two") != nil {
		t.Error("reducedsessions: want One kept and Two gone")
	}

	// 1: an AKILL on the newcomer's host, and out.
	svc.Message(boss.UID, os, "DEFCON 1")
	newcomer(t, h, "1LFAAAAAF", "Three", "192.0.2.8")
	if h.net.UserByNick("Three") != nil {
		t.Error("akillnewclients: Three still on")
	}
	found := false
	for _, b := range svc.liveAkills() {
		found = found || (strings.EqualFold(b.Mask, "*@Three.example") && strings.Contains(b.Reason, "Closed for now") && b.Kind == store.BanAkill)
	}
	if !found {
		t.Errorf("no AKILL on *@Three.example: %+v", svc.liveAkills())
	}

	// The timeout brings 5 back, with the off message.
	noticeTo(h, "Bee")
	svc.Tick(time.Now().Add(2 * time.Hour))
	if svc.DefconLevel() != 5 {
		t.Errorf("after the timeout: DEFCON %d", svc.DefconLevel())
	}
	if got := noticeTo(h, "Bee"); got != "All clear." {
		t.Errorf("off message: %q", got)
	}
}
