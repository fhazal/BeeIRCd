package services

import (
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
)

// Session autokill (Anope's maxsessionkill and sessionautokillexpiry): an
// IP refused for its session limit [services] max_session_kill times gets
// an AKILL for session_autokill_expiry. As in Anope, the count lives as
// long as the IP's session: it starts again once the IP has no
// connections left (SessionsGone).

const sessionKillReason = "Session limit exceeded"

// sessionHit counts one session limit refusal for ip.
func (s *Services) sessionHit(ip string) {
	max := s.cfg.Services.MaxSessionKill
	if max <= 0 || s.off || ip == "" {
		return
	}
	s.sessionHits[ip]++
	if s.sessionHits[ip] < max {
		return
	}
	delete(s.sessionHits, ip)
	s.sessionAutokill(ip)
}

// SessionsGone tells services ip has no connections left: its count of
// session limit refusals starts again.
func (s *Services) SessionsGone(ip string) {
	if len(s.sessionHits) > 0 {
		delete(s.sessionHits, ip)
	}
}

// sessionAutokill AKILLs *@ip and removes the people on it.
func (s *Services) sessionAutokill(ip string) {
	if s.readonly {
		return
	}
	mask, problem := s.netbanMask(store.BanAkill, "*@"+ip)
	if problem != "" {
		return
	}
	for _, b := range s.liveAkills() {
		if b.Mask == mask {
			return // Anope: only when there isn't one already
		}
	}
	life := s.cfg.Services.SessionAutokillExpiryOr()
	now := time.Now()
	b := store.NetBan{Kind: store.BanAkill, Mask: mask, Reason: s.akillReason("", sessionKillReason), SetBy: s.operServ.user.Nick, SetAt: now, Expires: now.Add(life)}
	if err := s.store.AddNetBan(b); err != nil {
		s.log.Printf("services database: %v", err)
		return
	}
	s.reloadOperData()
	s.snotice('x', "%s", banAddedText(b.SetBy, b.Kind, mask, b.Reason, now, b.Expires))
	s.logTo(s.operServ, "AKILL: Added a temporary AKILL for "+mask+" due to excessive connections")
	for _, oc := range s.banHits(&b) {
		ou := oc.user
		if ou.Service || s.exempt(ou.TrueIdent(), ou.RealHost, ou.IP) {
			continue
		}
		s.logNetBanHit(&b, ou)
		s.reply(oc, irc.ErrYoureBannedCreep, "You are banned from this network: "+b.Reason)
		s.quit(oc, "Banned: "+b.Reason)
	}
}
