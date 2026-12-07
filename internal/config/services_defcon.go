package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefconOptions are what a DEFCON level can do (Anope 2.0's os_defcon),
// in the order OperServ DEFCON lists them.
var DefconOptions = []string{
	"nonewchannels",   // no ChanServ REGISTER
	"nonewnicks",      // no NickServ REGISTER or GROUP
	"nomlockchanges",  // no ChanServ MODE LOCK or SET MLOCK
	"forcechanmodes",  // defcon_chanmodes on every channel
	"reducedsessions", // defcon_session_limit connections per IP
	"nonewclients",    // new connections are killed
	"operonly",        // services answer opers only, others are told
	"silentoperonly",  // services answer opers only, others hear nothing
	"akillnewclients", // new connections get an AKILL on their host
	"nonewmemos",      // no MemoServ SEND (opers still may)
}

// defconDefaults are BeeIRCd's levels from before they could be set.
var defconDefaults = [5]string{
	1: "nonewchannels nonewnicks nonewmemos nonewclients operonly",
	2: "nonewchannels nonewnicks nonewmemos nonewclients",
	3: "nonewchannels nonewnicks nonewmemos",
	4: "nonewchannels nonewnicks",
}

func (s Services) defconLevelText(level int) string {
	var v string
	switch level {
	case 1:
		v = s.DefconLevel1
	case 2:
		v = s.DefconLevel2
	case 3:
		v = s.DefconLevel3
	case 4:
		v = s.DefconLevel4
	default:
		return ""
	}
	switch strings.TrimSpace(strings.ToLower(v)) {
	case "":
		return defconDefaults[level]
	case "none":
		return ""
	}
	return v
}

// DefconHas reports whether DEFCON level (1 to 4; 5 is normal) does opt.
func (s Services) DefconHas(level int, opt string) bool {
	for _, f := range strings.Fields(s.defconLevelText(level)) {
		if strings.EqualFold(f, opt) {
			return true
		}
	}
	return false
}

// DefconSessionLimitOr is defcon_session_limit with its default (2).
func (s Services) DefconSessionLimitOr() int {
	if s.DefconSessionLimit <= 0 {
		return 2
	}
	return s.DefconSessionLimit
}

// DefconAkillExpireOr is defcon_akill_expire with its default (5m).
func (s Services) DefconAkillExpireOr() time.Duration {
	if s.DefconAkillExpire == nil || s.DefconAkillExpire.Duration <= 0 {
		return 5 * time.Minute
	}
	return s.DefconAkillExpire.Duration
}

// DefconChanModesOr is defcon_chanmodes with its default (+R).
func (s Services) DefconChanModesOr() string {
	if m := strings.TrimSpace(s.DefconChanModes); m != "" {
		return m
	}
	return "+R"
}

// DefconTimeoutOr is defcon_timeout; 0 (the default) means never.
func (s Services) DefconTimeoutOr() time.Duration {
	if s.DefconTimeout == nil || s.DefconTimeout.Duration < 0 {
		return 0
	}
	return s.DefconTimeout.Duration
}

// DefconGlobalOn is defcon_global with its default (on).
func (s Services) DefconGlobalOn() bool { return s.DefconGlobal == nil || *s.DefconGlobal }

// checkDefcon checks the DEFCON settings.
func (s Services) checkDefcon() error {
	for level := 1; level <= 4; level++ {
		for _, f := range strings.Fields(s.defconLevelText(level)) {
			known := false
			for _, o := range DefconOptions {
				known = known || strings.EqualFold(f, o)
			}
			if !known {
				return fmt.Errorf("[services] defcon_level%d: unknown option %q (options: %s, or \"none\")", level, f, strings.Join(DefconOptions, " "))
			}
		}
	}
	if s.DefconSessionLimit < 0 {
		return fmt.Errorf("[services] defcon_session_limit %d: must be 1 or more (unset or 0 = 2)", s.DefconSessionLimit)
	}
	return checkDefconModes(s.DefconChanModesOr())
}

// checkDefconModes checks defcon_chanmodes: simple channel modes, and
// +l with a number. Status, list, key and other value modes can't be
// forced.
func checkDefconModes(text string) error {
	fields := strings.Fields(text)
	if !strings.HasPrefix(fields[0], "+") && !strings.HasPrefix(fields[0], "-") {
		return fmt.Errorf("[services] defcon_chanmodes %q: give modes like +R or +Rl 50", text)
	}
	args, add := fields[1:], true
	for _, m := range fields[0] {
		switch {
		case m == '+' || m == '-':
			add = m == '+'
		case m == 'l' && add:
			if len(args) == 0 {
				return fmt.Errorf("[services] defcon_chanmodes %q: +l needs a number", text)
			}
			if n, err := strconv.Atoi(args[0]); err != nil || n < 1 {
				return fmt.Errorf("[services] defcon_chanmodes %q: +l needs a number", text)
			}
			args = args[1:]
		case strings.ContainsRune("qaohvbeIkBEFHJLWf", m) || !(m >= 'a' && m <= 'z' || m >= 'A' && m <= 'Z'):
			return fmt.Errorf("[services] defcon_chanmodes %q: %c can't be forced", text, m)
		}
	}
	if len(args) > 0 {
		return fmt.Errorf("[services] defcon_chanmodes %q: too many values", text)
	}
	return nil
}
