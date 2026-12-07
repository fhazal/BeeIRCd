package config

import "fmt"

// A services list limit: its [services] key, default and highest value.
type svcLimit struct {
	key      string
	get      func(Services) int
	def, max int
}

var svcLimits = []svcLimit{
	{"max_access", func(s Services) int { return s.MaxAccess }, 32, 1000},
	{"max_nicks", func(s Services) int { return s.MaxNicks }, 10, 100},
	{"max_akick", func(s Services) int { return s.MaxAkick }, 100, 5000},
	{"max_entrymsgs", func(s Services) int { return s.MaxEntryMsgs }, 5, 100},
	{"max_badwords", func(s Services) int { return s.MaxBadwords }, 32, 1000},
	{"max_channels", func(s Services) int { return s.MaxChannels }, 20, 1000},
}

// SvcLimitMax is the highest value [services] key (one of the list
// limits) takes, for AdminServ SET.
func SvcLimitMax(key string) int {
	for _, l := range svcLimits {
		if l.key == key {
			return l.max
		}
	}
	return 0
}

func (s Services) limitOr(key string) int {
	for _, l := range svcLimits {
		if l.key == key {
			if n := l.get(s); n > 0 {
				return n
			}
			return l.def
		}
	}
	return 0
}

// MaxAccessOr is max_access with its default (32).
func (s Services) MaxAccessOr() int { return s.limitOr("max_access") }

// MaxNicksOr is max_nicks with its default (10).
func (s Services) MaxNicksOr() int { return s.limitOr("max_nicks") }

// MaxAkickOr is max_akick with its default (100).
func (s Services) MaxAkickOr() int { return s.limitOr("max_akick") }

// MaxEntryMsgsOr is max_entrymsgs with its default (5).
func (s Services) MaxEntryMsgsOr() int { return s.limitOr("max_entrymsgs") }

// MaxBadwordsOr is max_badwords with its default (32).
func (s Services) MaxBadwordsOr() int { return s.limitOr("max_badwords") }

// MaxChannelsOr is max_channels with its default (20).
func (s Services) MaxChannelsOr() int { return s.limitOr("max_channels") }

// checkMore checks the [services] settings added in 1.8.
func (s Services) checkMore() error {
	for _, l := range svcLimits {
		if n := l.get(s); n < 0 || n > l.max {
			return fmt.Errorf("[services] %s %d: must be 1 to %d (unset or 0 = %d)", l.key, n, l.max, l.def)
		}
	}
	return s.checkDefcon()
}

// UsePrivmsgOn is use_privmsg with its default (on).
func (s Services) UsePrivmsgOn() bool { return s.UsePrivmsg == nil || *s.UsePrivmsg }

// RestoreOnRecoverOn is restore_on_recover with its default (on).
func (s Services) RestoreOnRecoverOn() bool { return s.RestoreOnRecover == nil || *s.RestoreOnRecover }
