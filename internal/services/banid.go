package services

import (
	"math/rand/v2"
	"regexp"
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
)

// AKILL reasons as Anope's addakiller and akillids make them: "[oper]
// reason [#ID]". The ID is kept in the reason, so it travels to the links
// and the banned person sees it; AKILL DEL #ID removes the ban.

// banIDChars are the letters of a ban ID (no 0/O or 1/I to mix up).
const banIDChars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

var banIDEnd = regexp.MustCompile(`\[#([A-Z0-9]{4,12})\]$`)

// banID is the ID at the end of a ban reason, or "".
func banID(reason string) string {
	if m := banIDEnd.FindStringSubmatch(reason); m != nil {
		return m[1]
	}
	return ""
}

// idArg is the ID an oper typed as "#ID" or "[#ID]", or "".
func idArg(arg string) string {
	a := strings.TrimSuffix(strings.TrimPrefix(arg, "["), "]")
	id, ok := strings.CutPrefix(a, "#")
	if !ok || id == "" || strings.Trim(strings.ToUpper(id), banIDChars) != "" {
		return ""
	}
	return strings.ToUpper(id)
}

// newBanID is an ID no ban uses yet.
func (s *Services) newBanID() string {
	for {
		b := make([]byte, 6)
		for i := range b {
			b[i] = banIDChars[rand.IntN(len(banIDChars))]
		}
		id, used := string(b), false
		for _, nb := range s.netbans {
			if banID(nb.Reason) == id {
				used = true
				break
			}
		}
		if !used {
			return id
		}
	}
}

// akillReason is the reason a new AKILL keeps: the oper's nick in front
// ([services] akill_add_oper; by "" adds none) and an ID at the end
// (akill_ids), within the 200 characters a reason may have.
func (s *Services) akillReason(by, reason string) string {
	pre, post := "", ""
	if by != "" && s.cfg.Services.AkillAddOperOn() {
		pre = "[" + by + "] "
	}
	if s.cfg.Services.AkillIDsOn() {
		post = " [#" + s.newBanID() + "]"
	}
	return pre + irc.Truncate(reason, 200-len(pre)-len(post)) + post
}
