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
