package server

import (
	"strconv"

	"github.com/fhazal/beeircd/internal/config"
)

// svcMoreSettings are the [services] settings added in 1.8: the list
// limits and the on/off switches. All are network settings.
func svcMoreSettings() []setting {
	limit := func(name, key, help string, get func(config.Services) int) setting {
		return setting{name: name, table: "services", key: key, help: help, kind: 'i', lo: 1, hi: int64(config.SvcLimitMax(key)),
			get: func(c *config.Config) string { return strconv.Itoa(get(c.Services)) }, apply: servicesApply}
	}
	return []setting{
		limit("max-access", "max_access", "masks on one NickServ ACCESS list", config.Services.MaxAccessOr),
		limit("max-nicks", "max_nicks", "nicks one account may group", config.Services.MaxNicksOr),
		limit("max-akick", "max_akick", "entries on one channel's AKICK list", config.Services.MaxAkickOr),
		limit("max-entrymsgs", "max_entrymsgs", "lines in one channel's ENTRYMSG", config.Services.MaxEntryMsgsOr),
		limit("max-badwords", "max_badwords", "words on one channel's BotServ BADWORDS list", config.Services.MaxBadwordsOr),
		limit("max-registered-channels", "max_channels", "channels one account may register with ChanServ", config.Services.MaxChannelsOr),
	}
}

func init() {
	for _, st := range svcMoreSettings() {
		settingScopes[st.name] = scopeNetwork
	}
}
