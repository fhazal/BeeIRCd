package store

import (
	"database/sql"
	"errors"
	"sort"
	"strings"
)

// The accounts that said no to private chat history (PRIVATEHISTORY OFF),
// case-folded, kept as one row of the meta table.

const pmHistoryOffKey = "pm_history_off"

// PrivateHistoryOff returns the accounts that turned private history off.
func (s *Store) PrivateHistoryOff() (map[string]bool, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM meta WHERE key = ?", pmHistoryOffKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, a := range strings.Fields(v) {
		out[a] = true
	}
	return out, nil
}

// SetPrivateHistoryOff saves the whole list.
func (s *Store) SetPrivateHistoryOff(accounts map[string]bool) error {
	list := make([]string, 0, len(accounts))
	for a, off := range accounts {
		if off {
			list = append(list, a)
		}
	}
	sort.Strings(list)
	_, err := s.db.Exec("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		pmHistoryOffKey, strings.Join(list, " "))
	return err
}
