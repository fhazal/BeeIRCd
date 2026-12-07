package config

import (
	"strings"
	"testing"
)

// The [services] list limits keep today's numbers unless set, and a bad
// value is refused with the key's name.
func TestServicesLimits(t *testing.T) {
	c, err := Load(write(t, good))
	if err != nil {
		t.Fatal(err)
	}
	sv := c.Services
	if sv.MaxAccessOr() != 32 || sv.MaxNicksOr() != 10 || sv.MaxAkickOr() != 100 ||
		sv.MaxEntryMsgsOr() != 5 || sv.MaxBadwordsOr() != 32 || sv.MaxChannelsOr() != 20 {
		t.Errorf("defaults: %d %d %d %d %d %d", sv.MaxAccessOr(), sv.MaxNicksOr(), sv.MaxAkickOr(),
			sv.MaxEntryMsgsOr(), sv.MaxBadwordsOr(), sv.MaxChannelsOr())
	}
	c, err = Load(write(t, good+"\n[services]\nmax_access = 4\nmax_channels = 50\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Services.MaxAccessOr() != 4 || c.Services.MaxChannelsOr() != 50 || c.Services.MaxNicksOr() != 10 {
		t.Errorf("set: %+v", c.Services)
	}
	for _, bad := range []string{"max_access = -1", "max_nicks = 101", "max_akick = 5001", "max_entrymsgs = 101", "max_badwords = 1001", "max_channels = 1001"} {
		_, err := Load(write(t, good+"\n[services]\n"+bad+"\n"))
		if err == nil || !strings.Contains(err.Error(), strings.Fields(bad)[0]) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// Unknown DEFCON options and modes that can't be forced are config
// errors; the defaults are BeeIRCd's old levels.
func TestDefconSettings(t *testing.T) {
	for _, bad := range []Services{
		{DefconLevel2: "nonewclients nosuchthing"},
		{DefconChanModes: "R"},
		{DefconChanModes: "+o"},
		{DefconChanModes: "+l"},
		{DefconChanModes: "+Rk key"},
		{DefconSessionLimit: -1},
	} {
		if err := bad.checkMore(); err == nil {
			t.Errorf("%+v: no error", bad)
		}
	}
	ok := Services{DefconLevel3: "none", DefconChanModes: "+Rl 50", DefconLevel1: "forcechanmodes SilentOperOnly"}
	if err := ok.checkMore(); err != nil {
		t.Error(err)
	}
	var def Services
	if !def.DefconHas(4, "nonewnicks") || def.DefconHas(4, "nonewmemos") || !def.DefconHas(1, "operonly") ||
		ok.DefconHas(3, "nonewnicks") || !ok.DefconHas(1, "silentoperonly") || def.DefconHas(5, "nonewnicks") {
		t.Error("DefconHas")
	}
}
