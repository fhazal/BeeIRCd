package store

import (
	"testing"
	"time"
)

// Subscriptions, choices and remembered channels survive a reopen, an
// endpoint moves between accounts, and a dropped account takes all of it.
func TestWebPush(t *testing.T) {
	s, path := open(t)
	now := time.Unix(1_800_000_000, 0)
	bee, _ := s.CreateAccount("Bee", "hash", "", now)
	nova, _ := s.CreateAccount("Nova", "hash", "", now)

	if got := s.WebPushSettings(bee.ID); got != DefaultWebPushSettings || !got.Mentions || !got.Private || got.Text {
		t.Fatalf("defaults %+v", got)
	}
	a, err := s.AddWebPushSub(bee.ID, "https://fcm.googleapis.com/fcm/send/a", "pa", "aa", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddWebPushSub(bee.ID, "https://web.push.apple.com/b", "pb", "ab", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddWebPushSub(999, "https://x.example/c", "p", "a", now); err != ErrNoAccount {
		t.Errorf("a sub for no account: %v", err)
	}
	if err := s.SetWebPushSettings(bee.ID, WebPushSettings{Mentions: false, Private: true, Text: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchWebPushSub(a.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetWebPushChans(bee.ID, map[string]time.Time{"#Bees": now, "#bees": now.Add(time.Second), "#hive": now}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetWebPushVAPID("secret-key"); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	subs := s.WebPushSubs(bee.ID)
	if len(subs) != 2 || subs[0].Endpoint != "https://fcm.googleapis.com/fcm/send/a" || subs[0].LastUsed.Unix() != now.Add(time.Hour).Unix() ||
		subs[1].LastUsed.Unix() != 0 || subs[1].P256dh != "pb" {
		t.Fatalf("after reopen: %+v", subs)
	}
	if got := s.WebPushSettings(bee.ID); got != (WebPushSettings{Private: true, Text: true}) {
		t.Errorf("settings %+v", got)
	}
	if ch := s.WebPushChans(bee.ID); len(ch) != 2 || !ch["#bees"].Equal(now.Add(time.Second)) || ch["#hive"].IsZero() {
		t.Errorf("channels %v", ch)
	}
	if k, err := s.WebPushVAPID(); k != "secret-key" || err != nil {
		t.Errorf("vapid %q %v", k, err)
	}
	if ids := s.WebPushAccounts(); len(ids) != 1 || ids[0] != bee.ID {
		t.Errorf("accounts with subs %v", ids)
	}

	// The same browser signs in to Nova: the endpoint moves, with new keys.
	moved, err := s.AddWebPushSub(nova.ID, "https://fcm.googleapis.com/fcm/send/a", "pa2", "aa2", now)
	if err != nil || moved.ID != a.ID || moved.AccountID != nova.ID {
		t.Fatalf("move: %+v %v", moved, err)
	}
	if len(s.WebPushSubs(bee.ID)) != 1 || len(s.WebPushSubs(nova.ID)) != 1 {
		t.Errorf("after the move: bee %v nova %v", s.WebPushSubs(bee.ID), s.WebPushSubs(nova.ID))
	}
	if got := s.WebPushSubByEndpoint("https://fcm.googleapis.com/fcm/send/a"); got == nil || got.P256dh != "pa2" {
		t.Errorf("by endpoint %+v", got)
	}
	if ok, err := s.DelWebPushSub(moved.ID); !ok || err != nil {
		t.Errorf("delete: %v %v", ok, err)
	}
	if ok, _ := s.DelWebPushSub(moved.ID); ok {
		t.Error("deleted twice")
	}

	// A dropped account takes its rows with it, in the database too.
	if _, err := s.DeleteAccount(bee.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.WebPushSubs(bee.ID)) != 0 || len(s.WebPushChans(bee.ID)) != 0 || s.WebPushSettings(bee.ID) != DefaultWebPushSettings {
		t.Error("the dropped account's push data stayed in memory")
	}
	var n int
	s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM webpush_subs) + (SELECT COUNT(*) FROM webpush_settings) + (SELECT COUNT(*) FROM webpush_chans)`).Scan(&n)
	if n != 0 {
		t.Errorf("%d rows left in the database", n)
	}
}

func TestChannelsWithAccess(t *testing.T) {
	s, _ := open(t)
	now := time.Unix(1_800_000_000, 0)
	bee, _ := s.CreateAccount("Bee", "hash", "", now)
	nova, _ := s.CreateAccount("Nova", "hash", "", now)
	own, _ := s.CreateChannel("#own", bee, "", now)
	_ = own
	other, _ := s.CreateChannel("#other", nova, "", now)
	if _, err := s.SetLevel(other, bee, LevelVOP, "Nova", "", now); err != nil {
		t.Fatal(err)
	}
	s.CreateChannel("#none", nova, "", now)
	if got := s.ChannelsWithAccess(bee.ID); len(got) != 2 || got[0] != "#other" || got[1] != "#own" {
		t.Errorf("bee's channels %v", got)
	}
}
