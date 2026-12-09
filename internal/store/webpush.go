package store

import (
	"database/sql"
	"errors"
	"sort"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
)

// Phone notifications (IRCv3 draft/webpush): the push subscriptions of
// each account (one per browser or phone), the account's choices, and the
// channels it was in when it last disconnected. All three are new tables
// that go with the account (ON DELETE CASCADE), so an older BeeIRCd that
// opens this database simply leaves them alone. The server's VAPID key is
// a row in meta.

const webPushSchema = `
CREATE TABLE IF NOT EXISTS webpush_subs (
	id         INTEGER PRIMARY KEY,
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	endpoint   TEXT NOT NULL UNIQUE,
	p256dh     TEXT NOT NULL,
	auth       TEXT NOT NULL,
	created    INTEGER NOT NULL,
	last_used  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS webpush_subs_account ON webpush_subs(account_id);
CREATE TABLE IF NOT EXISTS webpush_settings (
	account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
	mentions   INTEGER NOT NULL DEFAULT 1,
	private    INTEGER NOT NULL DEFAULT 1,
	show_text  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS webpush_chans (
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	channel    TEXT NOT NULL,
	at         INTEGER NOT NULL,
	PRIMARY KEY (account_id, channel)
);
`

// webPushVAPIDKey is the meta row with the server's VAPID private key.
const webPushVAPIDKey = "webpush_vapid"

// WebPushSub is one push subscription.
type WebPushSub struct {
	ID        int64
	AccountID int64
	Endpoint  string
	P256dh    string // base64url, as the browser gave it
	Auth      string
	Created   time.Time
	LastUsed  time.Time // Unix 0 = never
}

// WebPushSettings are an account's choices: pushes for mentions and for
// private messages, and whether the push carries the message text.
type WebPushSettings struct {
	Mentions bool
	Private  bool
	Text     bool
}

// DefaultWebPushSettings: mentions and private messages on, the text off
// (a locked phone shows only "Tap to read").
var DefaultWebPushSettings = WebPushSettings{Mentions: true, Private: true}

// wpCache keeps the three tables in memory.
type wpCache struct {
	subs       map[int64]*WebPushSub // by id
	byAccount  map[int64][]int64     // account -> sub ids, oldest first
	byEndpoint map[string]int64
	settings   map[int64]WebPushSettings
	chans      map[int64]map[string]wpChan // account -> folded channel -> entry
}

type wpChan struct {
	name string
	at   time.Time
}

func loadWebPush(db *sql.DB) (*wpCache, error) {
	w := &wpCache{subs: map[int64]*WebPushSub{}, byAccount: map[int64][]int64{}, byEndpoint: map[string]int64{},
		settings: map[int64]WebPushSettings{}, chans: map[int64]map[string]wpChan{}}
	err := eachRow(db, `SELECT id, account_id, endpoint, p256dh, auth, created, last_used FROM webpush_subs ORDER BY created, id`, func(r *sql.Rows) error {
		var sub WebPushSub
		var created, used int64
		if err := r.Scan(&sub.ID, &sub.AccountID, &sub.Endpoint, &sub.P256dh, &sub.Auth, &created, &used); err != nil {
			return err
		}
		sub.Created, sub.LastUsed = time.Unix(created, 0), time.Unix(used, 0)
		w.add(&sub)
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = eachRow(db, `SELECT account_id, mentions, private, show_text FROM webpush_settings`, func(r *sql.Rows) error {
		var id int64
		var set WebPushSettings
		if err := r.Scan(&id, &set.Mentions, &set.Private, &set.Text); err != nil {
			return err
		}
		w.settings[id] = set
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = eachRow(db, `SELECT account_id, channel, at FROM webpush_chans`, func(r *sql.Rows) error {
		var id, at int64
		var name string
		if err := r.Scan(&id, &name, &at); err != nil {
			return err
		}
		if w.chans[id] == nil {
			w.chans[id] = map[string]wpChan{}
		}
		key := irc.Fold(name)
		if have, ok := w.chans[id][key]; !ok || have.at.Unix() < at {
			w.chans[id][key] = wpChan{name: name, at: time.Unix(at, 0)}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (w *wpCache) add(sub *WebPushSub) {
	w.subs[sub.ID] = sub
	w.byAccount[sub.AccountID] = append(w.byAccount[sub.AccountID], sub.ID)
	w.byEndpoint[sub.Endpoint] = sub.ID
}

func (w *wpCache) remove(id int64) {
	sub := w.subs[id]
	if sub == nil {
		return
	}
	delete(w.subs, id)
	delete(w.byEndpoint, sub.Endpoint)
	ids := w.byAccount[sub.AccountID]
	for i, x := range ids {
		if x == id {
			ids = append(ids[:i:i], ids[i+1:]...)
			break
		}
	}
	if len(ids) == 0 {
		delete(w.byAccount, sub.AccountID)
	} else {
		w.byAccount[sub.AccountID] = ids
	}
}

func (w *wpCache) dropAccount(id int64) {
	for _, sid := range append([]int64(nil), w.byAccount[id]...) {
		w.remove(sid)
	}
	delete(w.settings, id)
	delete(w.chans, id)
}

// WebPushSubs are account id's subscriptions, oldest first.
func (s *Store) WebPushSubs(accountID int64) []WebPushSub {
	var out []WebPushSub
	for _, id := range s.wp.byAccount[accountID] {
		out = append(out, *s.wp.subs[id])
	}
	return out
}

// WebPushAccounts are the accounts with at least one subscription.
func (s *Store) WebPushAccounts() []int64 {
	out := make([]int64, 0, len(s.wp.byAccount))
	for id := range s.wp.byAccount {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// WebPushSubByEndpoint finds a subscription by its endpoint, or nil.
func (s *Store) WebPushSubByEndpoint(endpoint string) *WebPushSub {
	if id, ok := s.wp.byEndpoint[endpoint]; ok {
		sub := *s.wp.subs[id]
		return &sub
	}
	return nil
}

// ErrNoAccount means the account is gone.
var ErrNoAccount = errors.New("no such account")

// AddWebPushSub keeps a subscription for account id. An endpoint that is
// there already gets the new keys, and moves to this account if it was
// another's (the browser signed in to another nick).
func (s *Store) AddWebPushSub(accountID int64, endpoint, p256dh, auth string, now time.Time) (*WebPushSub, error) {
	if s.c.accounts[accountID] == nil {
		return nil, ErrNoAccount
	}
	if id, ok := s.wp.byEndpoint[endpoint]; ok {
		if _, err := s.db.Exec(`UPDATE webpush_subs SET account_id = ?, p256dh = ?, auth = ? WHERE id = ?`, accountID, p256dh, auth, id); err != nil {
			return nil, err
		}
		old := *s.wp.subs[id]
		s.wp.remove(id)
		old.AccountID, old.P256dh, old.Auth = accountID, p256dh, auth
		s.wp.add(&old)
		s.wp.byAccount[accountID] = sortSubs(s.wp, s.wp.byAccount[accountID])
		sub := old
		return &sub, nil
	}
	res, err := s.db.Exec(`INSERT INTO webpush_subs (account_id, endpoint, p256dh, auth, created) VALUES (?, ?, ?, ?, ?)`,
		accountID, endpoint, p256dh, auth, now.Unix())
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	sub := &WebPushSub{ID: id, AccountID: accountID, Endpoint: endpoint, P256dh: p256dh, Auth: auth, Created: sec(now), LastUsed: time.Unix(0, 0)}
	s.wp.add(sub)
	out := *sub
	return &out, nil
}

// sortSubs orders ids oldest first, as loading does.
func sortSubs(w *wpCache, ids []int64) []int64 {
	sort.Slice(ids, func(i, j int) bool {
		a, b := w.subs[ids[i]], w.subs[ids[j]]
		if !a.Created.Equal(b.Created) {
			return a.Created.Before(b.Created)
		}
		return a.ID < b.ID
	})
	return ids
}

// DelWebPushSub deletes subscription id; false when it wasn't there.
func (s *Store) DelWebPushSub(id int64) (bool, error) {
	if s.wp.subs[id] == nil {
		return false, nil
	}
	if _, err := s.db.Exec(`DELETE FROM webpush_subs WHERE id = ?`, id); err != nil {
		return false, err
	}
	s.wp.remove(id)
	return true, nil
}

// TouchWebPushSub notes that a push to subscription id went through.
func (s *Store) TouchWebPushSub(id int64, at time.Time) error {
	sub := s.wp.subs[id]
	if sub == nil {
		return nil
	}
	if _, err := s.db.Exec(`UPDATE webpush_subs SET last_used = ? WHERE id = ?`, at.Unix(), id); err != nil {
		return err
	}
	sub.LastUsed = sec(at)
	return nil
}

// WebPushSettings are account id's choices (the defaults when never set).
func (s *Store) WebPushSettings(accountID int64) WebPushSettings {
	if set, ok := s.wp.settings[accountID]; ok {
		return set
	}
	return DefaultWebPushSettings
}

// SetWebPushSettings saves account id's choices.
func (s *Store) SetWebPushSettings(accountID int64, set WebPushSettings) error {
	if s.c.accounts[accountID] == nil {
		return ErrNoAccount
	}
	if _, err := s.db.Exec(`INSERT INTO webpush_settings (account_id, mentions, private, show_text) VALUES (?, ?, ?, ?)
		ON CONFLICT(account_id) DO UPDATE SET mentions = excluded.mentions, private = excluded.private, show_text = excluded.show_text`,
		accountID, set.Mentions, set.Private, set.Text); err != nil {
		return err
	}
	s.wp.settings[accountID] = set
	return nil
}

// WebPushChans are the channels account id was in when it last
// disconnected, with when, by name.
func (s *Store) WebPushChans(accountID int64) map[string]time.Time {
	out := map[string]time.Time{}
	for _, c := range s.wp.chans[accountID] {
		out[c.name] = c.at
	}
	return out
}

// SetWebPushChans replaces account id's remembered channels.
func (s *Store) SetWebPushChans(accountID int64, chans map[string]time.Time) error {
	if s.c.accounts[accountID] == nil {
		return ErrNoAccount
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM webpush_chans WHERE account_id = ?`, accountID); err != nil {
		return err
	}
	keep := map[string]wpChan{}
	for name, at := range chans {
		key := irc.Fold(name)
		if have, ok := keep[key]; ok && !have.at.Before(at) {
			continue
		}
		keep[key] = wpChan{name: name, at: sec(at)}
	}
	for _, c := range keep {
		if _, err := tx.Exec(`INSERT INTO webpush_chans (account_id, channel, at) VALUES (?, ?, ?)`, accountID, c.name, c.at.Unix()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(keep) == 0 {
		delete(s.wp.chans, accountID)
	} else {
		s.wp.chans[accountID] = keep
	}
	return nil
}

// WebPushVAPID is the kept VAPID private key, "" before the first one.
func (s *Store) WebPushVAPID() (string, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM meta WHERE key = ?", webPushVAPIDKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetWebPushVAPID keeps the VAPID private key.
func (s *Store) SetWebPushVAPID(key string) error {
	_, err := s.db.Exec("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", webPushVAPIDKey, key)
	return err
}

// ChannelsWithAccess are the registered channels where account id is the
// founder or on the access list with a level above zero, by name.
func (s *Store) ChannelsWithAccess(accountID int64) []string {
	var out []string
	for id, c := range s.c.channels {
		if c.FounderID == accountID {
			out = append(out, c.Name)
			continue
		}
		if l := s.c.levels[id][accountID]; l != nil && l.level > LevelNone {
			out = append(out, c.Name)
		}
	}
	sort.Strings(out)
	return out
}
