package services

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
)

// Oper data kept in memory: checked on every connect, join and nick.

func (s *Services) loadOperData() error {
	bans, err := s.store.NetBans("")
	if err != nil {
		return err
	}
	news, err := s.store.AllNews()
	if err != nil {
		return err
	}
	ex, err := s.store.SessionExcepts()
	if err != nil {
		return err
	}
	forbids := make(map[string][]store.Forbid)
	for _, kind := range store.ForbidKinds {
		list, err := s.store.Forbids(kind)
		if err != nil {
			return err
		}
		forbids[kind] = list
	}
	ignores, err := s.store.SvcIgnores()
	if err != nil {
		return err
	}
	old := s.netbans
	s.netbans, s.news, s.sessionExcepts, s.forbids, s.ignores = bans, news, ex, forbids, ignores
	s.banDue = time.Time{}
	due := func(t time.Time) {
		// The database keeps whole seconds; PurgeExpired takes them once
		// that second has come.
		if t = time.Unix(t.Unix(), 0); t.Unix() > 0 && (s.banDue.IsZero() || t.Before(s.banDue)) {
			s.banDue = t
		}
	}
	for _, b := range bans {
		due(b.Expires)
	}
	for _, e := range ex {
		due(e.Expires)
	}
	for _, list := range forbids {
		for _, f := range list {
			due(f.Expires)
		}
	}
	if s.operHook != nil {
		defer s.operHook()
	}
	if s.bansLoaded {
		s.banChanges(old, bans)
	}
	s.bansLoaded = true
	return nil
}

// reloadOperData reloads after a change; failures go to the log.
func (s *Services) reloadOperData() {
	if err := s.loadOperData(); err != nil {
		s.log.Printf("services database: %v", err)
	}
}

// Unlimited is the session limit of an exception with limit 0 (as in
// Anope: zero means no limit).
const Unlimited = 1 << 30

// sessionLimit is how many connections ip may have.
func (s *Services) sessionLimit(ip string) int {
	if n, ok := s.sessionExcept(ip, ""); ok {
		return n
	}
	return s.cfg.Limits.SessionLimit
}

// SessionLimitFor is SessionLimit for someone whose hostname is known:
// exceptions on host names (*.example.org) count too.
func (s *Services) SessionLimitFor(ip, host string) int {
	if n, ok := s.sessionExcept(ip, host); ok {
		return n
	}
	return s.cfg.Limits.SessionLimit
}

// SessionExcept is the limit of the session exception that covers ip (or
// host, when known), and false when there is none. A connect class's own
// session_limit gives way to it.
func (s *Services) SessionExcept(ip, host string) (int, bool) { return s.sessionExcept(ip, host) }

func (s *Services) sessionExcept(ip, host string) (int, bool) {
	if p, err := netip.ParsePrefix(ip); err == nil {
		// An IPv6 range the sessions are counted under (SESSION, the Hive
		// Panel): exceptions are looked up for its first address.
		ip = p.Addr().String()
	}
	now := s.banNow() // NOEXPIRE keeps run-out entries in force
	for _, e := range s.allExcepts() {
		if !(e.Expires.IsZero() || now.Before(e.Expires)) {
			continue
		}
		if irc.MatchHost(e.Mask, ip) || (host != "" && hostMask(e.Mask) && irc.MatchHost(e.Mask, host)) {
			if e.Max == 0 {
				return Unlimited, true
			}
			return e.Max, true
		}
	}
	return 0, false
}

// HostExcepts reports whether any session exception is on a host name,
// so a connection over its IP's limit waits for its hostname first.
func (s *Services) HostExcepts() bool {
	for _, e := range s.allExcepts() {
		if hostMask(e.Mask) {
			return true
		}
	}
	return false
}

// hostMask: a mask on host names, not on IPs or CIDR ranges.
func hostMask(m string) bool {
	return !strings.Contains(m, ":") && strings.Trim(m, "0123456789.*?/") != ""
}

// limitText shows an exception's limit: a number, or "unlimited" for 0.
func limitText(n int) string {
	if n == 0 {
		return "unlimited"
	}
	return strconv.Itoa(n)
}

// expireBans drops network bans, forbids and session exceptions that ran
// out.
func (s *Services) expireBans(now time.Time) {
	if s.readonly || s.noexpire {
		return
	}
	gone, err := s.store.PurgeExpired(now)
	if err != nil {
		s.log.Printf("services database: %v", err)
	}
	if len(gone) > 0 {
		s.reloadOperData()
		for _, e := range gone {
			s.snotice('x', "%s", expiredNotice(e, now))
			s.logTo(s.operServ, anopeExpired(e))
		}
	}
}

// forbidden returns the first forbid of kind that matches name (names may
// be patterns with * and ?).
func (s *Services) forbidden(kind, name string) (store.Forbid, bool) {
	now := s.banNow() // NOEXPIRE keeps run-out entries in force
	for _, f := range s.forbids[kind] {
		if (f.Expires.IsZero() || now.Before(f.Expires)) && irc.Match(f.Name, name) {
			return f, true
		}
	}
	return store.Forbid{}, false
}

// registerForbidden reports why name (a nick or channel) can't be
// registered, or "".
func (s *Services) registerForbidden(name string) string {
	kind := store.ForbidNick
	if irc.IsChannel(name) {
		kind = store.ForbidChan
	}
	if f, ok := s.forbidden(kind, name); ok {
		return name + " is forbidden by the network (" + f.Reason + ") and can't be registered."
	}
	if f, ok := s.forbidden(store.ForbidRegister, name); ok {
		return name + " can't be registered here (" + f.Reason + ")."
	}
	return ""
}

// emailForbidden reports why email can't be used, or "".
func (s *Services) emailForbidden(email string) string {
	if f, ok := s.forbidden(store.ForbidEmail, email); ok {
		return "That email can't be used here (" + f.Reason + ")."
	}
	return ""
}

// allExcepts are the session exceptions in force here: our own, and on a
// server whose services are off, those the services server sent.
func (s *Services) allExcepts() []store.SessionExcept {
	if len(s.linkedExcepts) == 0 {
		return s.sessionExcepts
	}
	return append(append([]store.SessionExcept(nil), s.sessionExcepts...), s.linkedExcepts...)
}

// SessionExcepts are this server's own session exceptions (empty when its
// services are off), for sending to linked servers.
func (s *Services) SessionExcepts() []store.SessionExcept {
	return append([]store.SessionExcept(nil), s.sessionExcepts...)
}

// SetLinkedExcepts replaces the session exceptions the services server
// sent (a server whose services are off uses those).
func (s *Services) SetLinkedExcepts(ex []store.SessionExcept) { s.linkedExcepts = ex }

// LinkedExcepts are the session exceptions the services server sent.
func (s *Services) LinkedExcepts() []store.SessionExcept {
	return append([]store.SessionExcept(nil), s.linkedExcepts...)
}
