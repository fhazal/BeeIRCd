package store

import (
	"database/sql"
	"sort"
	"strings"
	"time"
)

// ChanServ ACCESS entries that are not an account (Anope 2.0's access
// masks): a mask like *!*@*.example.org, matched against the people in
// the channel, or a #channel, matched by everyone on that channel's
// access list.

// MaskAccess is one mask or #channel entry on a channel's access list.
type MaskAccess struct {
	Mask    string
	Level   int
	AddedBy string
	AddedAt time.Time
	Note    string
}

const maskAccessSchema = `
CREATE TABLE IF NOT EXISTS chan_access_mask (
	channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
	mask       TEXT NOT NULL COLLATE NOCASE,
	level      INTEGER NOT NULL,
	added_by   TEXT NOT NULL,
	added_at   INTEGER NOT NULL,
	note       TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (channel_id, mask)
);
`

func migrateMaskAccess(db *sql.DB) error {
	_, err := db.Exec(maskAccessSchema)
	return err
}

func loadMaskAccess(db *sql.DB, c *cache) error {
	return eachRow(db, "SELECT channel_id, mask, level, added_by, added_at, note FROM chan_access_mask", func(r *sql.Rows) error {
		var ch, at int64
		var m MaskAccess
		if err := r.Scan(&ch, &m.Mask, &m.Level, &m.AddedBy, &at, &m.Note); err != nil {
			return err
		}
		m.AddedAt = time.Unix(at, 0)
		c.maskAccess[ch] = sortMaskAccess(append(c.maskAccess[ch], m))
		return nil
	})
}

// sortMaskAccess orders entries highest level first, then oldest, then
// by mask.
func sortMaskAccess(list []MaskAccess) []MaskAccess {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Level != b.Level {
			return a.Level > b.Level
		}
		if !a.AddedAt.Equal(b.AddedAt) {
			return a.AddedAt.Before(b.AddedAt)
		}
		return strings.ToLower(a.Mask) < strings.ToLower(b.Mask)
	})
	return list
}

// MaskAccessList is c's mask and #channel entries, highest level first.
func (s *Store) MaskAccessList(c *Channel) []MaskAccess {
	return append([]MaskAccess(nil), s.c.maskAccess[c.ID]...)
}

// MaskLevel is the level of mask's entry on c (case doesn't matter), and
// whether it has one.
func (s *Store) MaskLevel(c *Channel, mask string) (int, bool) {
	for _, m := range s.c.maskAccess[c.ID] {
		if strings.EqualFold(m.Mask, mask) {
			return m.Level, true
		}
	}
	return LevelNone, false
}

// SetMaskAccess puts mask on c's access list at lvl, replacing an entry
// it has.
func (s *Store) SetMaskAccess(c *Channel, mask string, lvl int, by, note string, now time.Time) error {
	if s.c.channels[c.ID] == nil {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO chan_access_mask (channel_id, mask, level, added_by, added_at, note) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (channel_id, mask) DO UPDATE SET mask = excluded.mask, level = excluded.level, added_by = excluded.added_by,
		added_at = excluded.added_at, note = excluded.note`, c.ID, mask, lvl, by, now.Unix(), note)
	if err != nil {
		return err
	}
	list := without(s.c.maskAccess[c.ID], func(m MaskAccess) bool { return strings.EqualFold(m.Mask, mask) })
	list = append(append([]MaskAccess(nil), list...), MaskAccess{Mask: mask, Level: lvl, AddedBy: by, AddedAt: sec(now), Note: note})
	s.c.maskAccess[c.ID] = sortMaskAccess(list)
	return nil
}

// RemoveMaskAccess takes mask off c's access list; false when it wasn't
// on it.
func (s *Store) RemoveMaskAccess(c *Channel, mask string) (bool, error) {
	gone, err := s.affected("DELETE FROM chan_access_mask WHERE channel_id = ? AND mask = ?", c.ID, mask)
	if err != nil || !gone {
		return gone, err
	}
	s.c.maskAccess[c.ID] = without(s.c.maskAccess[c.ID], func(m MaskAccess) bool { return strings.EqualFold(m.Mask, mask) })
	return true, nil
}
