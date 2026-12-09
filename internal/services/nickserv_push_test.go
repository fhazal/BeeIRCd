package services

import (
	"strings"
	"testing"
	"time"
)

// NickServ PUSH: list the phones, change what they get, remove one; the
// server hears of each change.
func TestNickServPush(t *testing.T) {
	svc, h := newServices(t)
	ns := h.net.UserByNick("NickServ")
	bee := helpUser(t, h, "1LFAAAAAA", "Bee")
	var changed []string
	svc.OnWebPush(func(account string) { changed = append(changed, account) })

	svc.Message(bee.UID, ns, "PUSH LIST")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "Identify") && !strings.Contains(got, "identify") {
		t.Errorf("PUSH before identifying: %q", got)
	}
	svc.Message(bee.UID, ns, "REGISTER honeypot42")
	h.waitFor("Bee", "registered")
	noticeTo(h, "Bee")
	a, _ := svc.store.AccountByNick("Bee")
	if _, err := svc.store.AddWebPushSub(a.ID, "https://fcm.googleapis.com/fcm/send/abc", "k1", "a1", time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.AddWebPushSub(a.ID, "https://updates.push.services.mozilla.com/wpush/v2/x", "k2", "a2", time.Unix(1700000100, 0)); err != nil {
		t.Fatal(err)
	}

	svc.Message(bee.UID, ns, "PUSH LIST")
	got := noticeTo(h, "Bee")
	for _, want := range []string{"Phones and browsers that get notifications for Bee:", "1   Chrome", "2   Firefox",
		"no notification yet", "said in a channel are ON", "private messages are ON", "don't show the message text"} {
		if !strings.Contains(got, want) {
			t.Errorf("PUSH LIST lacks %q:\n%s", want, got)
		}
	}

	svc.Message(bee.UID, ns, "PUSH SET TEXT ON")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "Notifications show the message text.") {
		t.Errorf("SET TEXT ON: %q", got)
	}
	svc.Message(bee.UID, ns, "PUSH SET MENTIONS OFF")
	noticeTo(h, "Bee")
	if set := svc.store.WebPushSettings(a.ID); !set.Text || set.Mentions || !set.Private {
		t.Errorf("settings after SET: %+v", set)
	}
	svc.Message(bee.UID, ns, "PUSH SET LOUD ON")
	if got := noticeTo(h, "Bee"); !strings.HasPrefix(got, "Syntax: PUSH") {
		t.Errorf("SET LOUD: %q", got)
	}

	svc.Message(bee.UID, ns, "PUSH DEL 3")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "no device number 3") {
		t.Errorf("DEL 3: %q", got)
	}
	svc.Message(bee.UID, ns, "PUSH DEL 1")
	if got := noticeTo(h, "Bee"); got != "Device 1 (Chrome) gets no more notifications." {
		t.Errorf("DEL 1: %q", got)
	}
	if subs := svc.store.WebPushSubs(a.ID); len(subs) != 1 || !strings.Contains(subs[0].Endpoint, "mozilla") {
		t.Errorf("after DEL 1: %+v", subs)
	}
	if len(changed) != 3 || changed[0] != "Bee" {
		t.Errorf("server told of changes: %q", changed)
	}

	// Malay.
	svc.Message(bee.UID, ns, "SET LANGUAGE ms")
	noticeTo(h, "Bee")
	svc.Message(bee.UID, ns, "PUSH SET PRIVATE OFF")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "Pemberitahuan untuk mesej peribadi OFF.") {
		t.Errorf("Malay SET PRIVATE OFF: %q", got)
	}

	// Off on the network: said so.
	off := false
	svc.cfg.WebPush.Enabled = &off
	svc.Message(bee.UID, ns, "PUSH LIST")
	if got := noticeTo(h, "Bee"); !strings.Contains(got, "dimatikan") {
		t.Errorf("PUSH while off: %q", got)
	}
}
