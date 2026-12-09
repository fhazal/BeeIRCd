package config

import (
	"fmt"
	"strings"
)

// WebPush is [webpush]: phone notifications (IRCv3 draft/webpush). A
// registered nick's phone or browser gets a push when their nick is said
// or a private message comes while they are connected nowhere. The
// server that runs services keeps the subscriptions and sends; the others
// pass requests on to it.
type WebPush struct {
	// Enabled is on by default (it also needs [server] ircv3_drafts).
	Enabled *bool `toml:"enabled"`
	// MaxDevices is how many phones and browsers one account may
	// subscribe (5 by default).
	MaxDevices int `toml:"max_devices"`
	// Subject is the contact push services may write to about this
	// server's pushes (VAPID "sub"): a mailto: or https:// address. Empty:
	// mailto: of [tls] acme_email when set, else https://<[server] name>.
	Subject string `toml:"subject"`
}

// DefaultWebPushDevices is max_devices when not set.
const DefaultWebPushDevices = 5

// On reports whether phone notifications are on.
func (w WebPush) On() bool { return w.Enabled == nil || *w.Enabled }

// Devices is max_devices, or its default.
func (w WebPush) Devices() int {
	if w.MaxDevices <= 0 {
		return DefaultWebPushDevices
	}
	return w.MaxDevices
}

// WebPushSubject is the VAPID subject: [webpush] subject, else mailto: of
// the Let's Encrypt email, else the server's https:// address.
func (c *Config) WebPushSubject() string {
	if s := strings.TrimSpace(c.WebPush.Subject); s != "" {
		return s
	}
	if e := strings.TrimSpace(c.TLS.ACMEEmail); e != "" {
		return "mailto:" + e
	}
	return "https://" + c.Server.Name
}

func (w WebPush) check() error {
	if w.MaxDevices < 0 || w.MaxDevices > 50 {
		return fmt.Errorf("[webpush] max_devices %d: use 1 to 50", w.MaxDevices)
	}
	if s := strings.TrimSpace(w.Subject); s != "" {
		mail, isMail := strings.CutPrefix(s, "mailto:")
		web, isWeb := strings.CutPrefix(s, "https://")
		if !(isMail && strings.Contains(mail, "@") || isWeb && web != "") || strings.ContainsAny(s, " \t") {
			return fmt.Errorf("[webpush] subject %q: use a mailto: or https:// address, like \"mailto:admin@example.org\"", s)
		}
	}
	return nil
}
