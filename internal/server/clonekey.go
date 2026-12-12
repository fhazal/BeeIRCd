package server

import (
	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
)

// Connections are counted per "clone key": the IP for IPv4, and for IPv6
// the range [server] ipv6_clone_mask names (a /64 by default), because one
// home or VPS usually gets a whole /64 and could otherwise take a new
// address for every connection. The session limit (perIP), the logging-in
// cap (throttle.unreg), the connect throttle and max_session_kill all use
// it. Bans and exceptions still match the person's own address. People
// who came through a [[webirc]] block with clone_mask are counted with that
// mask instead (clientCloneKey).

// cloneKey is what connections from ip are counted under.
func (s *Server) cloneKey(ip string) string {
	return irc.CloneKey(ip, s.cfg.Server.CloneMask())
}

// clientCloneKey is what c is counted under: the clone key of its IP with
// the mask of the [[webirc]] block it came through (c.webirc), else the
// server's.
func (s *Server) clientCloneKey(c *Client) string {
	return irc.CloneKey(c.ip, s.cfg.CloneMaskFor(c.webirc))
}

// countIP counts c under its clone key and remembers the key, so it is
// taken off the same count later even if the mask changed.
func (s *Server) countIP(c *Client) {
	c.ipKey = s.clientCloneKey(c)
	s.perIP[c.ipKey]++
}

// uncountIP takes c off its IP's count.
func (s *Server) uncountIP(c *Client) {
	if s.perIP[c.ipKey]--; s.perIP[c.ipKey] <= 0 {
		delete(s.perIP, c.ipKey)
		s.svc.SessionsGone(c.ipKey) // max_session_kill counts again from 0
	}
}

// recountIPs counts every connection again after a rehash changed
// ipv6_clone_mask or a [[webirc]] clone_mask: the counts kept under the
// old keys would never reach 0 otherwise. The throttle's windows start
// over (a few connections more get in at most), and so does
// max_session_kill's count.
func (s *Server) recountIPs() {
	clear(s.perIP)
	clear(s.throttle.unreg)
	clear(s.throttle.hits)
	s.throttle.unregAll = 0
	for _, c := range s.clients {
		s.countIP(c)
		if c.unregCounted {
			s.throttle.unreg[c.ipKey]++
			s.throttle.unregAll++
		}
	}
	s.svc.SessionKeysChanged()
}

// cloneMasksChanged reports whether a rehash from old to fresh counts
// anyone under another mask: [server] ipv6_clone_mask, or the clone_mask
// of a [[webirc]] block (added, removed or changed).
func cloneMasksChanged(old, fresh *config.Config) bool {
	if old.Server.CloneMask() != fresh.Server.CloneMask() {
		return true
	}
	for _, list := range [][]config.WebIRC{old.WebIRC, fresh.WebIRC} {
		for _, w := range list {
			if old.CloneMaskFor(w.Name) != fresh.CloneMaskFor(w.Name) {
				return true
			}
		}
	}
	return false
}
