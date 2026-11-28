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
