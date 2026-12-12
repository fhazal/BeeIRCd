package services

import (
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// OperServ SESSION and the Hive Panel count IPv6 per /64, like the
// server's session limit; an exception on a range covers the range.
func TestSessionCountsPer64(t *testing.T) {
	svc, _ := newServices(t)
	for i, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:3::1", "192.0.2.1"} {
		uid := "0BEAAAAA" + string(rune('A'+i))
		svc.clients[uid] = &Client{s: svc, user: &state.User{UID: uid}, ip: ip}
	}
	c := svc.sessionCounts()
	if c["2001:db8:1:2::/64"] != 2 || c["2001:db8:1:3::/64"] != 1 || c["192.0.2.1"] != 1 || len(c) != 3 {
		t.Fatalf("counts: %v", c)
	}
	if err := svc.store.SaveSessionExcept(store.SessionExcept{Mask: "2001:db8:1:2::/64", Max: 7, Reason: "lab", SetBy: "test", SetAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	svc.reloadOperData()
	if n := svc.sessionLimit("2001:db8:1:2::/64"); n != 7 {
		t.Errorf("limit shown for the /64: %d, want 7", n)
	}
	_, busiest, _ := svc.WebSessions(10)
	if len(busiest) == 0 || busiest[0].IP != "2001:db8:1:2::/64" || busiest[0].Count != 2 || busiest[0].Limit != 7 {
		t.Errorf("Hive Panel sessions: %+v", busiest)
	}
	svc.cfg.Server.IPv6CloneMask = 128
	if c := svc.sessionCounts(); c["2001:db8:1:2::1"] != 1 || len(c) != 4 {
		t.Errorf("counts with mask 128: %v", c)
	}
}

// max_session_kill on a /64 AKILLs the range; a changed mask starts the
// counts again.
func TestSessionAutokillRange(t *testing.T) {
	svc, _ := newServices(t)
	svc.cfg.Services.MaxSessionKill = 2
	svc.LogSessionLimit("2001:db8:1:2::/64", 1, "")
	svc.SessionKeysChanged()
	svc.LogSessionLimit("2001:db8:1:2::/64", 1, "")
	if len(svc.liveAkills()) != 0 {
		t.Fatal("the count didn't start again after the mask changed")
	}
	svc.LogSessionLimit("2001:db8:1:2::/64", 1, "")
	ak := svc.liveAkills()
	if len(ak) != 1 || ak[0].Mask != "*@2001:db8:1:2::/64" {
		t.Fatalf("AKILLs: %+v", ak)
	}
}

// People who came through a [[webirc]] block with clone_mask = 128 (a
// Discord bridge) are counted per address in SESSION and the Hive Panel,
// as the server counts them; everyone else in the /64 still per /64.
func TestSessionCountsWebircCloneMask(t *testing.T) {
	svc, _ := newServices(t)
	svc.cfg.WebIRC = []config.WebIRC{{Name: "discord", CloneMask: 128}, {Name: "beeroom"}}
	for i, u := range []state.User{
		{IP: "fd75:f5f5:226f:1::10", Gateway: "discord"},
		{IP: "fd75:f5f5:226f:1::11", Gateway: "discord"},
		{IP: "fd75:f5f5:226f:1::12", Gateway: "beeroom"},
		{IP: "fd75:f5f5:226f:1::13"},
	} {
		uid := "0BEAAAAA" + string(rune('A'+i))
		u.UID = uid
		svc.clients[uid] = &Client{s: svc, user: &u, ip: u.IP}
	}
	c := svc.sessionCounts()
	if c["fd75:f5f5:226f:1::10"] != 1 || c["fd75:f5f5:226f:1::11"] != 1 || c["fd75:f5f5:226f:1::/64"] != 2 || len(c) != 3 {
		t.Fatalf("counts: %v", c)
	}
	if k := svc.viewKey("fd75:f5f5:226f:1::10"); k != "fd75:f5f5:226f:1::10" {
		t.Errorf("SESSION VIEW of a bridged address: %s", k)
	}
	if k := svc.viewKey("fd75:f5f5:226f:1::13"); k != "fd75:f5f5:226f:1::/64" {
		t.Errorf("SESSION VIEW of a plain address: %s", k)
	}
}
