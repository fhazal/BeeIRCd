package services

import (
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/webpush"
)

// NickServ PUSH: the phones and browsers that get notifications for an
// account (IRCv3 draft/webpush, which apps use to sign them up), for
// people whose IRC app doesn't show them.

const pushSyntax = "Syntax: PUSH {LIST | DEL <number> | SET {MENTIONS | PRIVATE | TEXT} {ON | OFF}}"

func nsPushCmd() svcCmd {
	return svcCmd{"PUSH {LIST | DEL | SET} [number | option] [ON | OFF]", "phones that get notifications",
		"PUSH LIST\nPUSH DEL <number>\nPUSH SET {MENTIONS | PRIVATE | TEXT} {ON | OFF}\nA phone or browser can get a notification when your nick is said or\nsomeone sends you a private message while you are connected nowhere\nor away on every connection.\nYour IRC app signs it up; here you see them and choose what they get.\nLIST shows them, numbered; DEL removes one.\nSET MENTIONS: your nick said in a channel you were in or have access to (on)\nSET PRIVATE: private messages (on)\nSET TEXT: the message itself in the notification (off: only who wrote)", nsPush}
}

// OnWebPush sets what runs after an account's push devices or choices
// changed here (the server updates what it watches for that account).
func (s *Services) OnWebPush(f func(account string)) { s.webPushHook = f }

func (s *Services) webPushChanged(account string) {
	if s.webPushHook != nil {
		s.webPushHook(account)
	}
}

// pushStatus are the three sentences saying an account's choices.
func (s *Services) pushStatus(c *Client, set store.WebPushSettings) {
	if set.Mentions {
		s.ns(c, "Notifications when your nick is said in a channel are ON.")
	} else {
		s.ns(c, "Notifications when your nick is said in a channel are OFF.")
	}
	if set.Private {
		s.ns(c, "Notifications for private messages are ON.")
	} else {
		s.ns(c, "Notifications for private messages are OFF.")
	}
	if set.Text {
		s.ns(c, "Notifications show the message text.")
	} else {
		s.ns(c, "Notifications don't show the message text, only who wrote.")
	}
}

func nsPush(s *Services, c *Client, args []string) {
	sub := strings.ToUpper(argAt(args, 0))
	if sub != "LIST" && sub != "DEL" && sub != "SET" {
		s.ns(c, pushSyntax)
		return
	}
	if !s.cfg.WebPush.On() {
		s.ns(c, "Phone notifications are off on this network.")
		return
	}
	a, ok := s.identified(c)
	if !ok {
		return
	}
	subs := s.store.WebPushSubs(a.ID)
	switch sub {
	case "LIST":
		if len(subs) == 0 {
			s.ns(c, "No phone or browser gets notifications for %s. Your IRC app signs them up in its settings.", a.Name)
		} else {
			s.ns(c, "Phones and browsers that get notifications for %s:", a.Name)
			for i, p := range subs {
				if p.LastUsed.Unix() > 0 {
					s.ns(c, "  %-3d %-10s added %s, last notification %s", i+1, webpush.Label(p.Endpoint), showTime(p.Created), showTime(p.LastUsed))
				} else {
					s.ns(c, "  %-3d %-10s added %s, no notification yet", i+1, webpush.Label(p.Endpoint), showTime(p.Created))
				}
			}
		}
		s.pushStatus(c, s.store.WebPushSettings(a.ID))
	case "DEL":
		n, err := strconv.Atoi(argAt(args, 1))
		if err != nil {
			s.ns(c, pushSyntax)
			return
		}
		if n < 1 || n > len(subs) {
			s.ns(c, "There is no device number %d. /ns push list shows them.", n)
			return
		}
		p := subs[n-1]
		if _, err := s.store.DelWebPushSub(p.ID); err != nil {
			s.dbErr(c, s.nickServ, err)
			return
		}
		s.ns(c, "Device %d (%s) gets no more notifications.", n, webpush.Label(p.Endpoint))
		s.webPushChanged(a.Name)
	case "SET":
		on, valid := onOff(argAt(args, 2))
		set := s.store.WebPushSettings(a.ID)
		switch strings.ToUpper(argAt(args, 1)) {
		case "MENTIONS":
			set.Mentions = on
		case "PRIVATE":
			set.Private = on
		case "TEXT":
			set.Text = on
		default:
			valid = false
		}
		if !valid {
			s.ns(c, pushSyntax)
			return
		}
		if err := s.store.SetWebPushSettings(a.ID, set); err != nil {
			s.dbErr(c, s.nickServ, err)
			return
		}
		s.pushStatus(c, set)
		s.webPushChanged(a.Name)
	}
}
