package config

import (
	"strings"
	"testing"
)

func TestWebPushConfig(t *testing.T) {
	c, err := Load(write(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if !c.WebPush.On() || c.WebPush.Devices() != DefaultWebPushDevices || c.WebPushSubject() != "https://irc.beenet.org" {
		t.Errorf("defaults: on %v, devices %d, subject %q", c.WebPush.On(), c.WebPush.Devices(), c.WebPushSubject())
	}
	c, err = Load(write(t, good+"\n[webpush]\nenabled = false\nmax_devices = 3\nsubject = \"mailto:admin@beenet.org\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.WebPush.On() || c.WebPush.Devices() != 3 || c.WebPushSubject() != "mailto:admin@beenet.org" {
		t.Errorf("set: %+v", c.WebPush)
	}
	for _, bad := range []string{"max_devices = 51", "max_devices = -1", `subject = "admin@beenet.org"`, `subject = "http://beenet.org"`, `subject = "mailto:"`} {
		if _, err := Load(write(t, good+"\n[webpush]\n"+bad+"\n")); err == nil || !strings.Contains(err.Error(), "[webpush]") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
