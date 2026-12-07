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
