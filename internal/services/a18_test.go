package services

import (
	"strings"
	"testing"

	"github.com/fhazal/beeircd/internal/state"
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
