package services

import (
	"strings"
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/store"
)

// A ZLINE is kept one way however it was typed, and matches the IP the
// server checks: by the nick of someone on ::1 it was 0::1 and matched
// nobody; a full-form IPv6 typed by hand matched only that text.
func TestZlineOneForm(t *testing.T) {
	svc, h := newServices(t)
	u := helpUser(t, h, "1LFAAAAAE", "Loopy")
	u.IP = "::1"
	for _, tc := range []struct{ arg, want, ip string }{
		{"Loopy", "0::1", "::1"},
		{"2001:DB8:0:0:0:0:0:1", "2001:db8::1", "2001:db8::1"},
		{"0:0:0:0:0:0:0:1", "0::1", "::1"},
		{"::ffff:192.0.2.7", "192.0.2.7", "192.0.2.7"},
		{"2001:db8:0:0::/32", "2001:db8::/32", "2001:db8::5"},
		{"192.0.2.*", "192.0.2.*", "192.0.2.9"},
	} {
		mask, problem := svc.netbanMask(store.BanZline, tc.arg)
		if problem != "" || mask != tc.want {
			t.Errorf("ZLINE %s kept as %q (%s), want %q", tc.arg, mask, problem, tc.want)
			continue
		}
		b := store.NetBan{Kind: store.BanZline, Mask: mask}
		if !svc.banMatches(&b, "", "", tc.ip, "") {
			t.Errorf("ZLINE %s (%s) doesn't match %s", tc.arg, mask, tc.ip)
		}
	}
	// One kept in another form before still matches the same IP.
	old := store.NetBan{Kind: store.BanZline, Mask: "2001:db8:0:0:0:0:0:1"}
	if !svc.banMatches(&old, "", "", "2001:db8::1", "") || svc.banMatches(&old, "", "", "2001:db8::2", "") {
		t.Error("full-form ZLINE matched wrong")
	}
	// The panel removes one by the form it shows, the old one as typed.
	for _, m := range []string{"0::1", "2001:db8:0:0:0:0:0:1"} {
		if err := svc.store.AddNetBan(store.NetBan{Kind: store.BanZline, Mask: m, Reason: "r", SetBy: "Boss"}); err != nil {
			t.Fatal(err)
		}
	}
	svc.reloadOperData()
	if got, p := svc.BanDelVia("Boss", "panel", store.BanZline, "::1"); p != "" || got != "0::1" {
		t.Errorf("panel DEL ::1 = %q, %q", got, p)
	}
	if got, p := svc.BanDelVia("Boss", "panel", store.BanZline, "2001:db8:0:0:0:0:0:1"); p != "" || got != "2001:db8:0:0:0:0:0:1" {
		t.Errorf("panel DEL of the old full form = %q, %q", got, p)
	}
}

// akill_add_oper and akill_ids: "[oper] reason [#ID]" within 200
// characters, each ID new; JSON-RPC bans keep the reason as given.
func TestAkillReasonAndID(t *testing.T) {
	svc, _ := newServices(t)
	r := svc.akillReason("Ann", "spam")
	id := banID(r)
	if len(id) != 6 || r != "[Ann] spam [#"+id+"]" {
		t.Fatalf("reason %q, id %q", r, id)
	}
	if got := idArg("#" + strings.ToLower(id)); got != id {
		t.Errorf("idArg = %q", got)
	}
	if idArg("[#"+id+"]") != id || idArg("*@host") != "" || idArg("#") != "" || idArg("#a.b") != "" {
		t.Error("idArg takes the wrong things")
	}
	if long := svc.akillReason("Ann", strings.Repeat("x", 300)); len(long) != 200 || banID(long) == "" {
		t.Errorf("long reason: %d chars, %q", len(long), long[len(long)-12:])
	}
	if r := svc.akillReason("", "flood"); !strings.HasPrefix(r, "flood [#") {
		t.Errorf("no oper: %q", r)
	}
	off := false
	svc.cfg.Services.AkillAddOper, svc.cfg.Services.AkillIDs = &off, &off
	if r := svc.akillReason("Ann", "spam"); r != "spam" {
		t.Errorf("both off: %q", r)
	}
	if _, _, problem := svc.BanVia("tool", "RPC", "akill", "*@rpc.example", "as given", 0); problem != "" {
		t.Fatal(problem)
	}
	svc.cfg.Services.AkillAddOper, svc.cfg.Services.AkillIDs = nil, nil
	if _, _, problem := svc.BanVia("tool", "RPC", "akill", "*@rpc2.example", "as given", 0); problem != "" {
		t.Fatal(problem)
	}
	for _, b := range svc.liveAkills() {
		if b.Reason != "as given" {
			t.Errorf("RPC ban reason %q", b.Reason)
		}
	}
}

// max_session_kill counts refusals while the IP still has connections;
// SessionsGone starts the count again. Off (0) by default.
func TestSessionAutokillCount(t *testing.T) {
	svc, _ := newServices(t)
	for range 20 {
		svc.LogSessionLimit("192.0.2.1", 3, "")
	}
	if len(svc.liveAkills()) != 0 {
		t.Fatal("AKILL with max_session_kill 0")
	}
	svc.cfg.Services.MaxSessionKill = 3
	svc.LogSessionLimit("192.0.2.1", 3, "")
	svc.LogSessionLimit("192.0.2.1", 3, "")
	svc.SessionsGone("192.0.2.1")
	svc.LogSessionLimit("192.0.2.1", 3, "")
	svc.LogSessionLimit("192.0.2.1", 3, "")
	if len(svc.liveAkills()) != 0 {
		t.Fatal("the count didn't start again")
	}
	svc.LogSessionLimit("192.0.2.1", 3, "")
	ak := svc.liveAkills()
	if len(ak) != 1 || ak[0].Mask != "*@192.0.2.1" || !strings.HasPrefix(ak[0].Reason, "Session limit exceeded [#") {
		t.Fatalf("AKILLs: %+v", ak)
	}
	if left := time.Until(ak[0].Expires); left < 29*time.Minute || left > 30*time.Minute {
		t.Errorf("lasts %s, want 30m", left)
	}
}
