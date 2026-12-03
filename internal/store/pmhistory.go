package store

import (
	"database/sql"
	"errors"
	"sort"
	"strings"
)

// The accounts that said no to private chat history (PRIVATEHISTORY OFF),
// case-folded, kept as one row of the meta table. The server that runs
// services keeps its own list; a server without services keeps the copy
// it last got from the services server, under its own key, so it knows
// the list again after a restart even while the services server is away.

const (
	pmHistoryOffKey     = "pm_history_off"
	pmHistoryOffLinkKey = "pm_history_off_link"
)

// PrivateHistoryOff returns the accounts that turned private history off.
func (s *Store) PrivateHistoryOff() (map[string]bool, error) {
	off, _, err := s.pmList(pmHistoryOffKey)
	return off, err
}

// SetPrivateHistoryOff saves the whole list.
func (s *Store) SetPrivateHistoryOff(accounts map[string]bool) error {
	return s.setPMList(pmHistoryOffKey, accounts)
}

// LinkPrivateHistoryOff returns the copy of the list a server without
// services last got from the services server; ok is false when it never
// got one.
func (s *Store) LinkPrivateHistoryOff() (off map[string]bool, ok bool, err error) {
	return s.pmList(pmHistoryOffLinkKey)
}

// SetLinkPrivateHistoryOff saves the copy of the list from the services
// server.
func (s *Store) SetLinkPrivateHistoryOff(accounts map[string]bool) error {
	return s.setPMList(pmHistoryOffLinkKey, accounts)
}

func (s *Store) pmList(key string) (map[string]bool, bool, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]bool{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := map[string]bool{}
	for _, a := range strings.Fields(v) {
		out[a] = true
	}
	return out, true, nil
}

func (s *Store) setPMList(key string, accounts map[string]bool) error {
	list := make([]string, 0, len(accounts))
	for a, off := range accounts {
		if off {
			list = append(list, a)
		}
	}
	sort.Strings(list)
	_, err := s.db.Exec("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		key, strings.Join(list, " "))
	return err
}
