package store

import "testing"

func TestPrivateHistoryOff(t *testing.T) {
	s, path := open(t)
	if got, err := s.PrivateHistoryOff(); err != nil || len(got) != 0 {
		t.Fatalf("empty list: %v, %v", got, err)
	}
	if err := s.SetPrivateHistoryOff(map[string]bool{"bee": true, "nova": true, "ember": false}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, err := s2.PrivateHistoryOff()
	if err != nil || len(got) != 2 || !got["bee"] || !got["nova"] {
		t.Errorf("after reopen: %v, %v", got, err)
	}
}

// A server without services keeps the copy of the list it got from the
// services server apart from a list of its own; an empty copy it got is
// still a list it got.
func TestLinkPrivateHistoryOff(t *testing.T) {
	s, path := open(t)
	if got, ok, err := s.LinkPrivateHistoryOff(); err != nil || ok || len(got) != 0 {
		t.Fatalf("never got one: %v, %v, %v", got, ok, err)
	}
	if err := s.SetLinkPrivateHistoryOff(map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.LinkPrivateHistoryOff(); err != nil || !ok || len(got) != 0 {
		t.Fatalf("empty copy: %v, %v, %v", got, ok, err)
	}
	if err := s.SetLinkPrivateHistoryOff(map[string]bool{"bee": true, "nova": false}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, ok, err := s2.LinkPrivateHistoryOff()
	if err != nil || !ok || len(got) != 1 || !got["bee"] {
		t.Errorf("after reopen: %v, %v, %v", got, ok, err)
	}
	if own, err := s2.PrivateHistoryOff(); err != nil || len(own) != 0 {
		t.Errorf("own list touched: %v, %v", own, err)
	}
}
