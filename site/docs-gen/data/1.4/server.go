package server

import (
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
)

// IRCv3 draft/account-registration: REGISTER <account> <email|*>
// <password> and VERIFY <account> <code>, answered with REGISTER/VERIFY
// SUCCESS, VERIFICATION_REQUIRED or FAIL. Offered only where services run
// (the services server); it works once the connection is complete.

const accountRegCap = "draft/account-registration"

func (s *Server) accountRegValue() string {
	if s.svc.RegEmailRequired() {
		return accountRegCap + "=email-required"
	}
	return accountRegCap
}

func (s *Server) regFail(c *Client, cmd, code string, params ...string) {
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: append([]string{cmd, code}, params...), Trailing: true}.String())
}

// regStart checks what both commands need; false when it answered.
func (s *Server) regStart(c *Client, cmd string, m irc.Message, need int) bool {
	switch {
	case !c.caps[accountRegCap]:
		if c.registered {
			s.reply(c, irc.ErrUnknownCommand, cmd, "Unknown command")
		} else {
			s.reply(c, irc.ErrNotRegistered, "You have not registered")
		}
		return false
	case len(m.Params) < need:
		s.regFail(c, cmd, "NEED_MORE_PARAMS", "Missing parameters")
		return false
	case !c.registered:
		s.regFail(c, cmd, "COMPLETE_CONNECTION_REQUIRED", m.Params[0], "Finish connecting first, then register")
		return false
	}
	return true
}

func (s *Server) regAnswer(c *Client, cmd string, r services.RegResult) {
	if c.closed {
		return
	}
	switch r.Code {
	case "SUCCESS", "VERIFICATION_REQUIRED":
		c.send(irc.Message{Source: s.cfg.Server.Name, Command: cmd, Params: []string{r.Code, r.Account, r.Text}, Trailing: true}.String())
	default:
		s.regFail(c, cmd, r.Code, r.Account, r.Text)
	}
}

// cmdRegister is REGISTER <account> <email|*> <password>.
func (s *Server) cmdRegister(c *Client, m irc.Message) {
	if !s.regStart(c, "REGISTER", m, 3) {
		return
	}
	s.svc.RegisterAccount(c.uid, m.Params[0], m.Params[1], m.Params[2], func(r services.RegResult) { s.regAnswer(c, "REGISTER", r) })
	s.svc.Flush()
}

// cmdVerify is VERIFY <account> <code>.
func (s *Server) cmdVerify(c *Client, m irc.Message) {
	if !s.regStart(c, "VERIFY", m, 2) {
		return
	}
	s.svc.VerifyAccount(c.uid, m.Params[0], m.Params[1], func(r services.RegResult) { s.regAnswer(c, "VERIFY", r) })
	s.svc.Flush()
}

package server

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/acmecert"
	"github.com/fhazal/beeircd/internal/version"
)

// acmeState is the Let's Encrypt renewal as the loop sees it.
type acmeState struct {
	fails   int    // renewals that failed in a row
	lastErr string // why the last one failed
	retryAt time.Time
	// obtain asks for the certificate; replaceable in tests.
	obtain func(ctx context.Context, cfg acmecert.Config) (*x509.Certificate, error)
	// first is how long after start the first check runs.
	first time.Duration
}

// acmeRetry is how long to wait after a failed renewal: Let's Encrypt
// allows only 5 failed checks per name per hour.
var acmeRetry = []time.Duration{time.Hour, 3 * time.Hour, 12 * time.Hour}

const acmeCheckEvery = 12 * time.Hour

// acmeConfig is what the renewal goroutine needs, copied on the loop.
func (s *Server) acmeConfig() acmecert.Config {
	t := s.cfg.TLS
	return acmecert.Config{
		Directory:      t.ACMEDirectory,
		Email:          t.ACMEEmail,
		Domains:        t.Domains(s.cfg.Server.Name),
		CertFile:       t.Cert,
		KeyFile:        t.Key,
		AccountKeyFile: t.AccountKey(),
		HTTPAddr:       t.ACMEHTTP,
		UserAgent:      "BeeIRCd/" + version.Version,
	}
}

// acmeLoop checks twice a day whether the certificate needs renewing and
// asks Let's Encrypt when it does. A failure keeps the current certificate
// and tells opers; the next try waits per acmeRetry.
func (s *Server) acmeLoop(cfg acmecert.Config) {
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-s.done
		cancel()
	}()
	obtain := s.acme.obtain
	if obtain == nil {
		obtain = acmecert.Obtain
	}
	wait := s.acme.first
	fails := 0
	for {
		select {
		case <-s.done:
			return
		case <-time.After(wait):
		}
		due, why := acmecert.Due(s.certs.Leaf(), cfg.Domains, time.Now())
		if !due {
			wait = acmeCheckEvery
			continue
		}
		names := strings.Join(cfg.Domains, ", ")
		s.post(func() { s.log.Printf("Let's Encrypt: asking for a certificate for %s (%s)", names, why) })
		octx, done := context.WithTimeout(ctx, 5*time.Minute)
		leaf, err := obtain(octx, cfg)
		done()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = s.certs.Reload()
		}
		if err != nil {
			fails++
			wait = acmeRetry[min(fails, len(acmeRetry))-1]
			n, msg, retry := fails, err.Error(), time.Now().Add(wait)
			s.post(func() {
				s.acme.fails, s.acme.lastErr, s.acme.retryAt = n, msg, retry
				keep := "the server keeps its current certificate"
				if l := s.certs.Leaf(); l != nil {
					keep += ", valid until " + l.NotAfter.Format("2 Jan 2006")
				}
				s.sno('a', "Let's Encrypt failed for %s: %s; %s, next try in %s", names, msg, keep, fmtWait(wait))
			})
			continue
		}
		fails, wait = 0, acmeCheckEvery
		s.post(func() {
			s.acme.fails, s.acme.lastErr, s.acme.retryAt = 0, "", time.Time{}
			s.certErr = ""
			s.certsChanged()
			s.sno('a', "Let's Encrypt: new certificate for %s, valid until %s", names, leaf.NotAfter.Format("2 Jan 2006"))
		})
	}
}

func fmtWait(d time.Duration) string {
	if d >= time.Hour {
		h := int(d / time.Hour)
		if h == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", h)
	}
	return d.Round(time.Second).String()
}

// realCert says whether the certificate in use is from a CA (not
// self-signed, and not the stand-in used until Let's Encrypt answers).
func (s *Server) realCert() bool {
	if s.certs == nil {
		return false
	}
	l := s.certs.Leaf()
	return l != nil && !acmecert.SelfSigned(l)
}

// stsValue is the IRCv3 sts value for c, or "" when not offered: only with
// a real certificate, and never to clients that can't read cap values.
// Plain connections are sent to the TLS port; TLS ones get the duration.
func (s *Server) stsValue(c *Client, v302 bool) string {
	if !v302 || !s.cfg.STSOn() || !s.realCert() {
		return ""
	}
	const duration = "duration=2592000" // 30 days
	if c.tls {
		return duration
	}
	port := s.stsPort()
	if port == 0 {
		return ""
	}
	return "port=" + strconv.Itoa(port) + "," + duration
}

// stsPort is [tls] sts_port, or the first TLS port as opened.
func (s *Server) stsPort() int {
	if s.cfg.TLS.STSPort != 0 {
		return s.cfg.TLS.STSPort
	}
	s.lmu.Lock()
	defer s.lmu.Unlock()
	for _, l := range s.listeners {
		if a, ok := l.Addr().(*net.TCPAddr); ok && l.tls {
			return a.Port
		}
	}
	return 0
}

package server

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/gate"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/tlsutil"
)

// adminCmd is one AdminServ command.
type adminCmd struct {
	syntax, short, long string
	run                 func(*Server, *Client, []string)
}

func adminCommands() map[string]adminCmd {
	return map[string]adminCmd{
		"SHOW": {"SHOW [setting]", "the settings you can change", "Shows every setting AdminServ can change, or one.", asShow},
		"SET": {"SET <setting> <value>", "change a setting now",
			"Changes a setting at once and saves it to beeircd.conf (comments stay).\nExample: /as set max-users 500   /as set cloak off   /as set nick-expire 120d\nSee them all: /as show", asSet},
		"MOTD": {"MOTD SHOW|SET|ADD|DEL|CLEAR [text]", "edit the message of the day",
			"MOTD SHOW            the MOTD with line numbers\nMOTD SET <text>      replace it with one line\nMOTD ADD <text>      add a line at the end\nMOTD DEL <number>    remove a line\nMOTD CLEAR           empty it", asMotd},
		"PORT": {"PORT ADD|DEL|LIST [port] [TLS]", "open or close a port",
			"PORT LIST\nPORT ADD <port> [TLS]   opens it now, on the same address as the first port\nPORT ADD <address:port> [TLS]\nPORT DEL <port|address:port>\nPeople already connected through a closed port stay connected.", asPort},
		"OPER": {"OPER LIST | OPER <nick> ADD|SET|DEL|DISABLE|ENABLE ...", "who is an IRC operator",
			"OPER LIST\nOPER <nick> ADD CLASS <class>|FLAGS <letters> HOST <mask> [PASSWORD <password>] [TITLE <text>]\nOPER <nick> SET CLASS <class>|OFF\nOPER <nick> SET FLAGS <letters>|OFF   flags on top of the class\nOPER <nick> SET HOST <mask> [mask ...]   globs or CIDR, like *@192.168.50.0/24\nOPER <nick> SET PASSWORD <password>|OFF   OFF: certificate only\nOPER <nick> SET CERT <fingerprint> [...]|OFF   /oper needs this TLS client certificate\nOPER <nick> SET TITLE|VHOST <text>|OFF   instead of the class's\nOPER <nick> SET SWHOIS <line> [| <line> ...]|OFF\nOPER <nick> SET REACH HOME|NETWORK   network owner only: with network their\n                   AdminServ powers count on the other servers too\nOPER <nick> DISABLE [reason]   keep the entry, refuse /oper\nOPER <nick> ENABLE\nOPER <nick> DEL\nThe server admin from beeircd.conf may SET their own TITLE, SWHOIS and VHOST.\nClasses: /as class list (helper, globop, admin, netadmin are built in).\nFlags: a admin, b bots, c links, g global, h hosts, k kill, s services.\nThe nick must be registered. Opers oper up with /oper <nick> <oper password>\nfrom a matching host; the oper password is their own, not the NickServ one.\nYou can only give flags (and classes) you have.\nExample: /as oper ember add class globop host *@192.168.50.* password Hive-2026", asOper},
		"CLASS": {"CLASS LIST | CLASS <name> ADD|SET|DEL ...", "oper classes",
			"CLASS LIST\nCLASS <name> ADD FLAGS <letters>\nCLASS <name> SET FLAGS <letters>\nCLASS <name> SET TITLE <text>|OFF   WHOIS line, like: is a Network Administrator\nCLASS <name> SET VHOST <host>|OFF   shown host at /oper, like staff.example.org\nCLASS <name> SET SWHOIS <line> [| <line> ...]|OFF\nCLASS <name> DEL   a built-in class goes back to its defaults\nClasses are saved as [[operclass]] blocks in beeircd.conf.", asClass},
		"HISTORY": {"HISTORY [count]", "the changes AdminServ made",
			"Lists the latest changes made with AdminServ (settings, MOTD, ports, opers,\nclasses), newest first. The last 200 are kept.", asHistory},
		"DIFF": {"DIFF <number>", "one change, before and after", "Shows what change <number> (from HISTORY) was before and after.", asDiff},
		"UNDO": {"UNDO <number>", "put a change back",
			"Puts back how things were before change <number> (from HISTORY): settings,\nthe MOTD, classes and oper entries. Ports are changed back with PORT ADD/DEL,\npasswords with a new one. The undo is itself a change in the history.", asUndo},
		"DNSBL": {"DNSBL LIST | CHECK <ip> | ENABLE|DISABLE <name>", "the DNS blocklists",
			"DNSBL LIST              the [[dnsbl]] lists of beeircd.conf, with their hits\nDNSBL CHECK <ip>        look an IP up in every list now, with its answers\nDNSBL DISABLE <name>    stop using a list until the server restarts\nDNSBL ENABLE <name>     use it again\nNew connections are looked up when they connect; LAN IPs, ELINEs and session\nexceptions are skipped. Each list says what a hit does: reject (refuse the\nconnection), soft-reject (let in only people who log in, with the login\nprompt), or a zline, akill or shun for its ban_time.", asDnsbl},
		"SPAMREPORT": {"SPAMREPORT LIST | KEY <name> <rpckey|OFF> | STAGING <name> ON|OFF", "where /SPAMREPORT sends spammers",
			"SPAMREPORT LIST                the [[spamreport]] places of beeircd.conf\nSPAMREPORT KEY <name> <rpckey>  save a DroneBL RPC key (adds a dronebl place\n                               called <name> when there is none). OFF removes it.\nSPAMREPORT STAGING <name> ON    send to DroneBL's test list instead of the real one\nGet a DroneBL key at https://dronebl.org/rpckey_signup. Keys are never shown.", asSpamReport},
		"SERVER": {"SERVER LIST|ADD|SET|DEL|LINK|UNLINK ... | SERVER <name> STATUS|<command>", "linked servers",
			serverHelp + "\nSERVER <name> STATUS       version, uptime, users and links of that server\nSERVER <name> <command>    run an AdminServ command there (SET, MOTD, OPER,\n                           CLASS, SHOW, HISTORY, DIFF, UNDO, DNSBL); it must\n                           take outside admins ([link] outside_admins =\n                           network) and your admin reach must be network", asServer},
		"RESTART": {"RESTART [reason]", "restart the server",
			"Starts the server again. Behind the door keeper (beeircd run on Linux) nobody\nis disconnected: everyone is handed over to the new server process. Otherwise\neveryone is disconnected and reconnects. You are asked to repeat it with a\ncode first.", asStop(stopRestart)},
		"DIE": {"DIE [reason]", "stop the server",
			"Disconnects everyone and stops the server. You are asked to repeat it with a\ncode first. Under systemd or Docker it may be started again by them.", asStop(stopDie)},
	}
}

// adminServCommands are the AdminServ commands for the services bot
// framework; each runs on the connection of whoever sent it.
func (s *Server) adminServCommands() map[string]services.BotCommand {
	out := make(map[string]services.BotCommand)
	for name, cmd := range adminCommands() {
		run := cmd.run
		name := name
		out[name] = services.BotCommand{Syntax: cmd.syntax, Short: cmd.short, Long: cmd.long, Run: func(uid string, args []string) {
			if c := s.clients[uid]; c != nil {
				if c.user != nil {
					run(s, c, args)
				}
				return
			}
			// Someone on another server: SERVER (to reach their own
			// server) always; the rest only when this server takes
			// outside admins and their reach is network.
			s.runFor(uid, func(c *Client) {
				if name != "SERVER" {
					if why := s.outsideRefusal(c); why != "" {
						s.as(c, "%s", why)
						return
					}
					s.outsideNote(c, strings.TrimSpace(name+" "+strings.Join(args, " ")))
				}
				run(s, c, args)
			})
		}}
	}
	return out
}

func (s *Server) as(c *Client, format string, a ...any) {
	s.botReply(c, s.adminServ, fmt.Sprintf(format, a...))
}

// audit notes who changed what through bot, for the log and opers with +s.
func (s *Server) audit(c *Client, bot *state.User, format string, a ...any) {
	s.svc.Audit(c.uid, bot, fmt.Sprintf(format, a...))
}

// dbErr reports a database failure without details to the user.
func (s *Server) dbErr(c *Client, bot *state.User, err error) {
	s.log.Printf("services database: %v", err)
	s.botReply(c, bot, "Something went wrong on the server. Please try again in a moment.")
}

var (
	argAt      = services.ArgAt
	onOff      = services.OnOff
	plural     = services.Plural
	randomCode = services.RandomCode
)

// confirmFor is how long a RESTART or DIE code stays valid.
const confirmFor = 2 * time.Minute

// A setting AdminServ can change.
type setting struct {
	name  string
	table string
	key   string
	help  string
	kind  byte // 'i' number, 'd' time, 'b' on/off, 't' text, 'c' channels, 'g' groups, 'f' channels by oper flag, 'e' log events
	lo    int64
	hi    int64 // numbers: limits; times: in seconds
	get   func(*config.Config) string
	apply func(dst, src *config.Config)
	check func(string) string // extra check for text, returns the problem
	offOK bool                // text: OFF empties it
	after func(s *Server, old string)
	// enc checks a list value and writes it as TOML (kinds c, g, f and e). An
	// empty lit removes the key (log-events DEFAULT).
	enc func(c *config.Config, v string) (lit, problem string)
	// owner: only the network owner may change it (never an admin from
	// another server), at AdminServ, in the Hive Panel, and by UNDO.
	owner bool
}

// outsideAdminsEnc checks the [link] outside_admins value.
func outsideAdminsEnc(_ *config.Config, v string) (string, string) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v != config.OutsideNetwork && v != config.OutsideNone {
		return "", "outside-admins is network or none."
	}
	return config.Quote(v), ""
}

// logEventsEnc checks the [services] log_events value: event names with
// commas or spaces, "*" for all, OFF for none, DEFAULT to drop the key.
func logEventsEnc(_ *config.Config, v string) (string, string) {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "default":
		return "", ""
	case "off", "none":
		return "[]", ""
	}
	var out []string
	for _, e := range splitList(v) {
		e = strings.ToLower(e)
		if e == "*" {
			return `["*"]`, ""
		}
		if !slices.Contains(config.LogEventNames, e) {
			return "", fmt.Sprintf("log-events: %q is not an event. Use %s, * for all, OFF for none or DEFAULT.", e, strings.Join(config.LogEventNames, ", "))
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return "", "log-events takes event names like connect,quit,kill (or * for all, OFF for none, DEFAULT)."
	}
	return tomlArray(out), ""
}

// logEventsGet is the events logged now: "*" for all, "off" for none.
func logEventsGet(c *config.Config) string {
	var on []string
	for _, e := range config.LogEventNames {
		if c.Services.LogEventOn(e) {
			on = append(on, e)
		}
	}
	if len(on) == len(config.LogEventNames) {
		return "*"
	}
	return listOrOff(on)
}

func limitsApply(dst, src *config.Config)   { dst.Limits = src.Limits }
func servicesApply(dst, src *config.Config) { dst.Services = src.Services }

var guestRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,9}$`)

func settings() []setting {
	return append(append(append(baseSettings(), joinSettings()...), authSettings()...), messageSettings()...)
}

// messageSettings are the [messages] settings: quit, part and ban texts.
// OFF switches each one off.
func messageSettings() []setting {
	ms := func(d, s *config.Config) { d.Messages = s.Messages }
	orOff := func(f func(*config.Config) string) func(*config.Config) string {
		return func(c *config.Config) string {
			if v := f(c); v != "" {
				return v
			}
			return "off"
		}
	}
	oneLine := func(v string) string {
		if strings.ContainsAny(v, "\r\n\x00") {
			return "Write it on one line."
		}
		return ""
	}
	return []setting{
		{name: "static-quit", table: "messages", key: "static_quit", help: "every quit reason people give becomes this text (OFF for their own)", kind: 't', hi: 300, offOK: true, apply: ms, check: oneLine,
			get: orOff(func(c *config.Config) string { return c.Messages.StaticQuit })},
		{name: "static-part", table: "messages", key: "static_part", help: "part reasons: YES drops them, other text replaces them (OFF for their own)", kind: 't', hi: 300, offOK: true, apply: ms, check: oneLine,
			get: orOff(func(c *config.Config) string {
				if strings.EqualFold(c.Messages.StaticPart, "no") {
					return ""
				}
				return c.Messages.StaticPart
			}),
			enc: func(_ *config.Config, v string) (string, string) {
				v = strings.TrimSpace(v)
				switch {
				case strings.EqualFold(v, "off"), strings.EqualFold(v, "no"):
					return `""`, ""
				case strings.EqualFold(v, "yes"):
					return `"yes"`, ""
				case v == "" || len(v) > 300:
					return "", "static-part takes YES, a text of up to 300 characters, or OFF."
				}
				if p := oneLine(v); p != "" {
					return "", p
				}
				return config.Quote(v), ""
			}},
		{name: "quit-message-min-time", table: "messages", key: "quit_message_min_time", help: "people connected for less than this quit with plain \"Quit\" (OFF for no limit)", kind: 'd', lo: 0, hi: 3600, apply: ms,
			get: func(c *config.Config) string {
				if d := c.Messages.QuitMessageMinTime.Duration; d > 0 {
					return config.FormatDuration(d)
				}
				return "off"
			},
			enc: func(_ *config.Config, v string) (string, string) {
				v = strings.ToLower(strings.TrimSpace(v))
				if v == "off" || v == "0" {
					return `"0s"`, ""
				}
				d, err := config.ParseDuration(v)
				if err != nil || d < 0 || d > time.Hour {
					return "", "quit-message-min-time takes a time up to 1h, like 30s or 5m, or OFF."
				}
				return config.Quote(config.FormatDuration(d)), ""
			}},
		{name: "ban-contact", table: "messages", key: "ban_contact", help: "an email added to \"You are banned\" so people know whom to ask (OFF for none)", kind: 't', hi: 300, offOK: true, apply: ms, check: oneLine,
			get: orOff(func(c *config.Config) string { return c.Messages.BanContact })},
		{name: "quit-prefix", table: "messages", key: "quit_prefix", help: "what goes before quit reasons, in quotes to keep a space like \"Exit: \" (NONE for nothing, DEFAULT for \"Quit: \")", kind: 't', hi: 300, apply: ms,
			get: func(c *config.Config) string {
				if p := c.Messages.QuitPrefixText(); p != "" {
					return config.Quote(p)
				}
				return "none"
			},
			enc: func(_ *config.Config, v string) (string, string) {
				v = strings.TrimSpace(v)
				if len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) {
					v = v[1 : len(v)-1] // "Exit: " keeps its space
				}
				switch {
				case strings.EqualFold(v, "default"):
					return `""`, ""
				case strings.EqualFold(strings.TrimSpace(v), "none"):
					return `"none"`, ""
				case v == "" || len(v) > 300:
					return "", "quit-prefix takes a text of up to 300 characters, NONE or DEFAULT."
				}
				if p := oneLine(v); p != "" {
					return "", p
				}
				return config.Quote(v), ""
			}},
		{name: "reject-full", table: "messages", key: "reject_full", help: "the quit reason when the server is full (DEFAULT for the built-in one)", kind: 't', hi: 300, apply: ms,
			get: func(c *config.Config) string { return c.Messages.FullText() }, enc: msgText("reject-full", oneLine)},
		{name: "reject-too-many", table: "messages", key: "reject_too_many", help: "the quit reason for too many connections from one IP (DEFAULT for the built-in one)", kind: 't', hi: 300, apply: ms,
			get: func(c *config.Config) string { return c.Messages.TooManyText() }, enc: msgText("reject-too-many", oneLine)},
		{name: "reject-password", table: "messages", key: "reject_password", help: "the answer to a wrong /OPER password (DEFAULT for the built-in one)", kind: 't', hi: 300, apply: ms,
			get: func(c *config.Config) string { return c.Messages.PasswordText() }, enc: msgText("reject-password", oneLine)},
		{name: "ban-notice", table: "messages", key: "ban_notice", help: "a notice sent to people a ban disconnects (OFF for none)", kind: 't', hi: 300, offOK: true, apply: ms, check: oneLine,
			get: orOff(func(c *config.Config) string { return c.Messages.BanNotice })},
		{name: "ban-quit", table: "messages", key: "ban_quit", help: "the quit reason others see for a banned user: YES hides the reason, other text replaces it (OFF for the real one)", kind: 't', hi: 300, offOK: true, apply: ms, check: oneLine,
			get: orOff(func(c *config.Config) string {
				if strings.EqualFold(c.Messages.BanQuit, "no") {
					return ""
				}
				return c.Messages.BanQuit
			}),
			enc: func(_ *config.Config, v string) (string, string) {
				v = strings.TrimSpace(v)
				switch {
				case strings.EqualFold(v, "off"), strings.EqualFold(v, "no"):
					return `""`, ""
				case strings.EqualFold(v, "yes"):
					return `"yes"`, ""
				case v == "" || len(v) > 300:
					return "", "ban-quit takes YES, a text of up to 300 characters, or OFF."
				}
				if p := oneLine(v); p != "" {
					return "", p
				}
				return config.Quote(v), ""
			}},
		{name: "hide-killed-by", table: "messages", key: "hide_killed_by", help: "the name KILL quit reasons show instead of the oper, like OperServ (OFF for the real one)", kind: 't', hi: 300, offOK: true, apply: ms, check: oneLine,
			get: orOff(func(c *config.Config) string { return c.Messages.HideKilledBy })},
	}
}

// msgText is the enc of a [messages] text with a built-in default:
// DEFAULT puts the built-in one back.
func msgText(name string, check func(string) string) func(*config.Config, string) (string, string) {
	return func(_ *config.Config, v string) (string, string) {
		v = strings.TrimSpace(v)
		switch {
		case strings.EqualFold(v, "default"):
			return `""`, ""
		case v == "" || len(v) > 300:
			return "", name + " takes text of up to 300 characters (DEFAULT for the built-in one)."
		}
		if p := check(v); p != "" {
			return "", p
		}
		return config.Quote(v), ""
	}
}

// authSettings are the [authprompt] settings: the login prompt people a
// soft ban stops get. DEFAULT puts a text back to the built-in one.
func authSettings() []setting {
	ap := func(d, s *config.Config) { d.AuthPrompt = s.AuthPrompt }
	text := func(name string) func(*config.Config, string) (string, string) {
		return func(_ *config.Config, v string) (string, string) {
			v = strings.TrimSpace(v)
			switch {
			case strings.EqualFold(v, "default"):
				return `""`, ""
			case v == "" || len(v) > 300:
				return "", name + " takes text of up to 300 characters (DEFAULT for the built-in one)."
			}
			return config.Quote(v), ""
		}
	}
	return []setting{
		{name: "auth-prompt", table: "authprompt", key: "enabled", help: "ask people a soft ban stops to log in (OFF refuses them)", kind: 'b', apply: ap,
			get: func(c *config.Config) string { return map[bool]string{true: "on", false: "off"}[c.AuthPrompt.On()] }},
		{name: "auth-prompt-text", table: "authprompt", key: "message", help: "the first notice of the login prompt (DEFAULT for the built-in one)", kind: 't', hi: 300, apply: ap,
			get: func(c *config.Config) string { return c.AuthPrompt.Text() }, enc: text("auth-prompt-text")},
		{name: "auth-prompt-fail", table: "authprompt", key: "fail_message", help: "the notice after a wrong password (DEFAULT for the built-in one)", kind: 't', hi: 300, apply: ap,
			get: func(c *config.Config) string { return c.AuthPrompt.Fail() }, enc: text("auth-prompt-fail")},
		{name: "auth-prompt-time", table: "authprompt", key: "timeout", help: "how long they have to log in", kind: 'd', lo: 10, hi: 600, apply: ap,
			get: func(c *config.Config) string { return config.FormatDuration(c.AuthPrompt.Wait()) }},
	}
}

// joinSettings are the auto-join settings. Lists are written like
// "#chat,#help", groups like "webirc-users" and flag channels like
// "s:#services k:#kills". OFF empties one.
func joinSettings() []setting {
	server := func(d, s *config.Config) {
		d.Server.AutoJoin, d.Server.AutoJoinSkip = s.Server.AutoJoin, s.Server.AutoJoinSkip
		d.Server.OperJoin, d.Server.OperJoinFlag = s.Server.OperJoin, s.Server.OperJoinFlag
	}
	return []setting{
		{name: "auto-join", table: "server", key: "auto_join", help: "everyone joins these on connect (OFF for none)", kind: 'c', apply: server,
			get: func(c *config.Config) string { return listOrOff(c.Server.AutoJoin) },
			enc: func(_ *config.Config, v string) (string, string) { return channelList("auto-join", v) }},
		{name: "auto-join-skip", table: "server", key: "auto_join_skip", help: "people in these security groups don't auto-join (OFF for none)", kind: 'g', apply: server,
			get: func(c *config.Config) string { return listOrOff(c.Server.AutoJoinSkip) },
			enc: groupList},
		{name: "oper-join", table: "server", key: "oper_join", help: "every oper joins these at /oper (OFF for none)", kind: 'c', apply: server,
			get: func(c *config.Config) string { return listOrOff(c.Server.OperJoin) },
			enc: func(_ *config.Config, v string) (string, string) { return channelList("oper-join", v) }},
		{name: "oper-join-flag", table: "server", key: "oper_join_flag", help: "opers with a flag also join these, like s:#services (OFF for none)", kind: 'f', apply: server,
			get: flagJoins, enc: flagJoinList},
	}
}

func listOrOff(list []string) string {
	if len(list) == 0 {
		return "off"
	}
	return strings.Join(list, ",")
}

// splitList splits "a, b c" into its words.
func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
}

func tomlArray(list []string) string {
	q := make([]string, len(list))
	for i, v := range list {
		q[i] = config.Quote(v)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// joinChannels checks a channel list and keeps each channel once.
func joinChannels(name, v string) ([]string, string) {
	var out []string
	seen := map[string]bool{}
	for _, ch := range splitList(v) {
		if !config.JoinChannel(ch) {
			return nil, fmt.Sprintf("%s: %q is not a channel name. Write channels like #chat,#help, or OFF.", name, ch)
		}
		if k := irc.Fold(ch); !seen[k] {
			seen[k] = true
			out = append(out, ch)
		}
	}
	if len(out) > 20 {
		return nil, name + " takes at most 20 channels."
	}
	return out, ""
}

func channelList(name, v string) (string, string) {
	if strings.EqualFold(v, "off") {
		return "[]", ""
	}
	list, problem := joinChannels(name, v)
	if problem == "" && len(list) == 0 {
		problem = name + " takes channels like #chat,#help, or OFF."
	}
	if problem != "" {
		return "", problem
	}
	return tomlArray(list), ""
}

func groupList(c *config.Config, v string) (string, string) {
	if strings.EqualFold(v, "off") {
		return "[]", ""
	}
	var out []string
	seen := map[string]bool{}
	for _, g := range splitList(v) {
		if !c.GroupKnown(g) {
			return "", fmt.Sprintf("auto-join-skip: there is no security group %q.", g)
		}
		if k := strings.ToLower(g); !seen[k] {
			seen[k] = true
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return "", "auto-join-skip takes security group names, or OFF."
	}
	return tomlArray(out), ""
}

// flagJoins writes oper_join_flag like "s:#services k:#a,#b".
func flagJoins(c *config.Config) string {
	var parts []string
	for _, f := range config.OperFlagLetters {
		if list := c.Server.OperJoinFlag[string(f)]; len(list) > 0 {
			parts = append(parts, string(f)+":"+strings.Join(list, ","))
		}
	}
	if len(parts) == 0 {
		return "off"
	}
	return strings.Join(parts, " ")
}

func flagJoinList(_ *config.Config, v string) (string, string) {
	if strings.EqualFold(v, "off") {
		return "{}", ""
	}
	byFlag := map[string][]string{}
	for _, part := range strings.Fields(v) {
		f, chans, ok := strings.Cut(part, ":")
		if !ok || len(f) != 1 || !strings.Contains(config.OperFlagLetters, f) {
			return "", fmt.Sprintf("oper-join-flag: write it like s:#services k:#kills (flags %s), or OFF.", config.OperFlagLetters)
		}
		list, problem := joinChannels("oper-join-flag "+f, strings.Join(append(byFlag[f], splitList(chans)...), ","))
		if problem != "" {
			return "", problem
		}
		byFlag[f] = list
	}
	var parts []string
	for _, f := range config.OperFlagLetters {
		if list := byFlag[string(f)]; len(list) > 0 {
			parts = append(parts, string(f)+" = "+tomlArray(list))
		}
	}
	if len(parts) == 0 {
		return "{}", ""
	}
	return "{ " + strings.Join(parts, ", ") + " }", ""
}

func baseSettings() []setting {
	num := func(f func(*config.Config) int) func(*config.Config) string {
		return func(c *config.Config) string { return strconv.Itoa(f(c)) }
	}
	dur := func(f func(*config.Config) time.Duration) func(*config.Config) string {
		return func(c *config.Config) string { return config.FormatDuration(f(c)) }
	}
	onoff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	day := int64(24 * 3600)
	return []setting{
		{name: "description", table: "server", key: "description", help: "shown in WHOIS and LINKS", kind: 't', hi: 100,
			get: func(c *config.Config) string { return c.Server.Description }, apply: func(d, s *config.Config) { d.Server.Description = s.Server.Description }},
		{name: "max-users", table: "limits", key: "max_users", help: "people connected at once", kind: 'i', lo: 1, hi: 100000,
			get: num(func(c *config.Config) int { return c.Limits.MaxUsers }), apply: limitsApply},
		{name: "session-limit", table: "limits", key: "session_limit", help: "connections from one IP", kind: 'i', lo: 1, hi: 1000,
			get: num(func(c *config.Config) int { return c.Limits.SessionLimit }), apply: limitsApply},
		{name: "connect-rate", table: "limits", key: "connect_rate", help: "connections one IP may open, like 5:60 (OFF for no limit)", kind: 't', hi: 9,
			get: func(c *config.Config) string { return strings.ToLower(c.Limits.ConnectRate) }, apply: limitsApply,
			check: func(v string) string {
				if _, _, ok := config.ParseRate(v); !ok && !strings.EqualFold(v, "off") {
					return "connect-rate takes connections:seconds like 5:60, or OFF."
				}
				return ""
			}},
		{name: "max-unregistered", table: "limits", key: "max_unregistered", help: "connections logging in at once", kind: 'i', lo: 10, hi: 100000,
			get: num(func(c *config.Config) int { return c.Limits.MaxUnregistered }), apply: limitsApply},
		{name: "max-unregistered-per-ip", table: "limits", key: "max_unregistered_per_ip", help: "connections logging in at once from one IP", kind: 'i', lo: 1, hi: 100,
			get: num(func(c *config.Config) int { return c.Limits.MaxUnregisteredPerIP }), apply: limitsApply},
		{name: "max-channels", table: "limits", key: "max_channels", help: "channels one person can join", kind: 'i', lo: 1, hi: 500,
			get: num(func(c *config.Config) int { return c.Limits.MaxChannels }), apply: limitsApply},
		{name: "topic-length", table: "limits", key: "topic_length", help: "new connections see it in 005", kind: 'i', lo: 20, hi: 390,
			get: num(func(c *config.Config) int { return c.Limits.TopicLen }), apply: limitsApply},
		{name: "away-length", table: "limits", key: "away_length", kind: 'i', lo: 20, hi: 390,
			get: num(func(c *config.Config) int { return c.Limits.AwayLen }), apply: limitsApply},
		{name: "kick-length", table: "limits", key: "kick_length", kind: 'i', lo: 20, hi: 390,
			get: num(func(c *config.Config) int { return c.Limits.KickLen }), apply: limitsApply},
		{name: "flood-burst", table: "limits", key: "flood_burst", help: "lines at once before slowing down (new connections)", kind: 'i', lo: 1, hi: 1000,
			get: num(func(c *config.Config) int { return c.Limits.FloodBurst }), apply: limitsApply},
		{name: "flood-rate", table: "limits", key: "flood_rate", help: "lines per second after that (new connections)", kind: 'i', lo: 1, hi: 1000,
			get: num(func(c *config.Config) int { return c.Limits.FloodRate }), apply: limitsApply},
		{name: "ping-interval", table: "limits", key: "ping_interval", kind: 'd', lo: 15, hi: 1800,
			get: dur(func(c *config.Config) time.Duration { return c.Limits.PingInterval.Duration }), apply: limitsApply},
		{name: "ping-timeout", table: "limits", key: "ping_timeout", kind: 'd', lo: 15, hi: 1800,
			get: dur(func(c *config.Config) time.Duration { return c.Limits.PingTimeout.Duration }), apply: limitsApply},
		{name: "cloak", table: "cloak", key: "enabled", help: "hide hosts for new connections", kind: 'b',
			get: func(c *config.Config) string { return onoff(c.CloakEnabled()) }, apply: func(d, s *config.Config) { d.Cloak = s.Cloak }},
		{name: "resolve-hosts", table: "server", key: "resolve_hosts", help: "look up hostnames for new connections", kind: 'b',
			get: func(c *config.Config) string { return onoff(c.ResolveHosts()) }, apply: func(d, s *config.Config) { d.Server.ResolveHosts = s.Server.ResolveHosts }},
		{name: "find-place-by-ip", table: "server", key: "find_place_by_ip", help: "ask ipinfo.io once where this server's own IP is, for the network map (city level)", kind: 'b',
			get: func(c *config.Config) string { return onoff(c.FindPlaceByIP()) }, apply: func(d, s *config.Config) { d.Server.FindPlaceByIP = s.Server.FindPlaceByIP },
			after: func(s *Server, _ string) { s.startPlaceLookup(); s.announcePlace() }},
		{name: "outside-admins", table: "link", key: "outside_admins", help: "admins from other servers with network reach may run AdminServ here (network) or not (none)", kind: 't', hi: 7, owner: true,
			get:   func(c *config.Config) string { return c.Link.OutsideAdmins },
			apply: func(d, s *config.Config) { d.Link.OutsideAdmins = s.Link.OutsideAdmins },
			enc:   outsideAdminsEnc},
		{name: "ircv3-drafts", table: "server", key: "ircv3_drafts", help: "offer the IRCv3 drafts (read-marker, multiline, message-redaction, account-registration, pre-away, extended-isupport) to clients that ask", kind: 'b',
			get: func(c *config.Config) string { return onoff(c.Server.IRCv3Drafts) }, apply: func(d, s *config.Config) { d.Server.IRCv3Drafts = s.Server.IRCv3Drafts },
			after: func(s *Server, old string) { s.draftsChanged(old == "off") }},
		{name: "members", table: "web", key: "members", help: "people with a registered nick may sign in to the Hive Panel with their NickServ password, to their own pages only", kind: 'b',
			get: func(c *config.Config) string { return onoff(c.Web.Members) }, apply: func(d, s *config.Config) { d.Web.Members = s.Web.Members }},
		{name: "nick-expire", table: "services", key: "nick_expire", help: "unused accounts are dropped after", kind: 'd', lo: day, hi: 3650 * day,
			get: dur(func(c *config.Config) time.Duration { return c.Services.NickExpire.Duration }), apply: servicesApply},
		{name: "chan-expire", table: "services", key: "chan_expire", help: "unused channels are dropped after", kind: 'd', lo: day, hi: 3650 * day,
			get: dur(func(c *config.Config) time.Duration { return c.Services.ChanExpire.Duration }), apply: servicesApply},
		{name: "identify-within", table: "services", key: "identify_within", help: "time to identify before the Guest rename", kind: 'd', lo: 10, hi: 600,
			get: dur(func(c *config.Config) time.Duration { return c.Services.IdentifyWithin.Duration }), apply: servicesApply},
		{name: "kill-quick", table: "services", key: "kill_quick", help: "time NickServ SET KILL QUICK gives", kind: 'd', lo: 5, hi: 300,
			get: dur(func(c *config.Config) time.Duration { return c.Services.KillQuick.Duration }), apply: servicesApply},
		{name: "allow-kill-immed", table: "services", key: "allow_kill_immed", help: "people may choose NickServ SET KILL IMMED", kind: 'b',
			get: func(c *config.Config) string { return onoff(c.Services.AllowKillImmed) }, apply: servicesApply},
		{name: "ban-expiry", table: "services", key: "ban_expiry", help: "network bans without +expiry last", kind: 'd', lo: 60, hi: 3650 * day,
			get: dur(func(c *config.Config) time.Duration { return c.Services.BanExpiry.Duration }), apply: servicesApply},
		{name: "guest-prefix", table: "services", key: "guest_prefix", help: "start of Guest12345 nicks", kind: 't', hi: 10,
			get: func(c *config.Config) string { return c.Services.GuestPrefix }, apply: servicesApply,
			check: func(v string) string {
				if !guestRe.MatchString(v) {
					return "A guest prefix is 1 to 10 letters, digits, _ or -, starting with a letter."
				}
				return ""
			}},
		{name: "log-channel", table: "services", key: "log_channel", help: "services log every command here (OFF for none)", kind: 't', hi: 50, offOK: true,
			get: func(c *config.Config) string {
				if c.Services.LogChannel == "" {
					return "off"
				}
				return c.Services.LogChannel
			}, apply: servicesApply,
			check: func(v string) string {
				if !irc.ValidChannel(v, 50) {
					return "log-channel takes a channel like #services, or OFF."
				}
				return ""
			},
			after: func(s *Server, old string) {
				if old == "off" {
					old = ""
				}
				s.svc.SyncLogChannel(old)
			}},
		{name: "log-connects", table: "services", key: "log_connects", help: "also log connects and quits there", kind: 'b',
			get: func(c *config.Config) string { return onoff(c.Services.LogConnectsOn()) }, apply: servicesApply},
		{name: "log-events", table: "services", key: "log_events", help: "events logged there: connect, quit, nick, oper, kill, server, bans, other, umode, host, channel (* all, OFF none, DEFAULT)", kind: 'e',
			get: logEventsGet, apply: servicesApply, enc: logEventsEnc},
		{name: "registration", table: "services", key: "registration", help: "new NickServ accounts: none (ready at once), mail (confirm by email) or admin (an oper confirms)", kind: 't', hi: 5,
			get: func(c *config.Config) string { return c.Services.RegistrationMode() }, apply: servicesApply,
			check: func(v string) string {
				if v != "none" && v != "mail" && v != "admin" {
					return "registration is none, mail or admin."
				}
				return ""
			}},
		{name: "default-language", table: "services", key: "default_language", help: "the language services answer people in who didn't choose one with NickServ SET LANGUAGE: " + services.Languages(), kind: 't', hi: 10,
			get: func(c *config.Config) string {
				if services.KnownLanguage(c.Services.DefaultLanguage) {
					return strings.ToLower(c.Services.DefaultLanguage)
				}
				return "en"
			}, apply: servicesApply,
			check: func(v string) string {
				if !services.KnownLanguage(v) {
					return "default-language is one of: " + services.Languages() + "."
				}
				return ""
			}},
		{name: "unconfirmed-expire", table: "services", key: "unconfirmed_expire", help: "accounts not confirmed are dropped after", kind: 'd', lo: 3600, hi: 30 * day,
			get: dur(func(c *config.Config) time.Duration { return c.Services.UnconfirmedExpireOr() }), apply: servicesApply},
		{name: "flood-profile", table: "channels", key: "flood_profile", help: "+F profile for channels without their own (off for none)", kind: 't', hi: 20,
			get: func(c *config.Config) string { return c.Channels.FloodProfile }, apply: func(d, s *config.Config) { d.Channels = s.Channels },
			check: func(v string) string {
				if _, ok := config.FloodProfiles[strings.ToLower(v)]; !ok {
					return "flood-profile is one of " + strings.Join(config.ProfileNames(), ", ") + "."
				}
				return ""
			}},
	}
}

func findSetting(name string) (setting, bool) {
	name = strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	for _, st := range settings() {
		if st.name == name {
			return st, true
		}
	}
	return setting{}, false
}

// tomlValue checks value for st and returns it written as TOML.
func (st setting) tomlValue(value string) (string, string) {
	switch st.kind {
	case 'i':
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < st.lo || n > st.hi {
			return "", fmt.Sprintf("%s takes a number from %d to %d.", st.name, st.lo, st.hi)
		}
		return strconv.FormatInt(n, 10), ""
	case 'd':
		d, err := config.ParseDuration(strings.ToLower(value))
		lo, hi := time.Duration(st.lo)*time.Second, time.Duration(st.hi)*time.Second
		if err != nil || d < lo || d > hi {
			return "", fmt.Sprintf("%s takes a time from %s to %s, like 90s, 5m or 30d.", st.name, config.FormatDuration(lo), config.FormatDuration(hi))
		}
		return config.Quote(config.FormatDuration(d)), ""
	case 'b':
		on, ok := onOff(value)
		if !ok {
			return "", st.name + " takes ON or OFF."
		}
		return strconv.FormatBool(on), ""
	}
	if st.offOK && strings.EqualFold(value, "off") {
		return `""`, ""
	}
	if value == "" || len(value) > int(st.hi) {
		return "", fmt.Sprintf("%s takes text of up to %d characters.", st.name, st.hi)
	}
	if st.check != nil {
		if p := st.check(value); p != "" {
			return "", p
		}
	}
	return config.Quote(value), ""
}

// applySetting changes one setting, saves it and tells c (as sv).
func (s *Server) applySetting(c *Client, sv *state.User, name, value string) {
	st, ok := findSetting(name)
	if !ok {
		s.botReply(c, sv, fmt.Sprintf("There is no setting %s. See them all: /as show", name))
		return
	}
	if st.owner {
		// An admin from another server can never change it; here only the
		// network owner can (on a leaf: its own config admin).
		if !s.ours(c.uid) {
			s.botReply(c, sv, fmt.Sprintf("%s on %s is changed only by people on it, so nobody from another server can lock its admin out.", st.name, s.cfg.Server.Name))
			return
		}
		if !s.ownsServer(c) {
			s.botReply(c, sv, fmt.Sprintf("Only %s can change %s.", s.ownerOfServer(), st.name))
			return
		}
	}
	old, now, _, problem := s.setSetting(s.changedBy(c), st, value)
	if problem != "" {
		s.botReply(c, sv, problem)
		return
	}
	s.audit(c, sv, "SET %s %s (was %s)", st.name, now, old)
	s.svc.LogAdmin(c.uid, sv, fmt.Sprintf("to change the configuration value of %s:%s to %s", st.table, st.key, now)) // os_config
	s.botReply(c, sv, fmt.Sprintf("%s is now %s (was %s). Saved to %s.", st.name, now, old, filepath.Base(s.cfg.Path)))
}

// setSetting checks value for st, saves it to beeircd.conf, applies it and
// records it for HISTORY as made by who. problem says (in words for the
// person) why nothing changed; id is the HISTORY entry.
func (s *Server) setSetting(who string, st setting, value string) (old, now string, id int64, problem string) {
	var lit string
	if st.enc != nil {
		lit, problem = st.enc(s.cfg, value)
	} else {
		lit, problem = st.tomlValue(value)
	}
	if problem != "" {
		return "", "", 0, problem
	}
	old = st.get(s.cfg)
	if s.cfg.Path == "" {
		return "", "", 0, "This server wasn't started from a config file, so settings can't be saved."
	}
	fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		if lit == "" {
			d.Unset(st.table, st.key)
		} else {
			d.Set(st.table, st.key, lit)
		}
		return nil
	})
	if err != nil {
		s.log.Printf("AdminServ: %v", err)
		return "", "", 0, "Not saved: " + err.Error()
	}
	st.apply(s.cfg, fresh)
	if st.after != nil {
		st.after(s, old)
	}
	now = st.get(s.cfg)
	id = s.recordBy(who, "set", st.name, old, now)
	return old, now, id, ""
}

func asShow(s *Server, c *Client, args []string) {
	all := settings()
	if len(args) > 0 {
		st, ok := findSetting(args[0])
		if !ok {
			s.as(c, "There is no setting %s. See them all: /as show", args[0])
			return
		}
		all = []setting{st}
	}
	s.as(c, "Settings of %s:", s.cfg.Server.Name)
	for _, st := range all {
		line := fmt.Sprintf("  %-16s %-12s", st.name, st.get(s.cfg))
		if st.help != "" {
			line += " " + st.help
		}
		s.as(c, "%s", strings.TrimRight(line, " "))
	}
	if len(args) == 0 {
		s.as(c, "Change one: /as set <setting> <value>. Ports: /as port list. MOTD: /as motd show")
	}
}

func asSet(s *Server, c *Client, args []string) {
	if len(args) < 2 {
		s.as(c, "Syntax: SET <setting> <value>. See them all: /as show")
		return
	}
	s.applySetting(c, s.adminServ, args[0], strings.Join(args[1:], " "))
}

// MOTD

func asMotd(s *Server, c *Client, args []string) {
	sub := strings.ToUpper(argAt(args, 0))
	lines := append([]string(nil), s.cfg.MOTDLines()...)
	before := strings.Join(lines, "\n")
	text := strings.Join(args[min(1, len(args)):], " ")
	switch sub {
	case "SHOW", "":
		if len(lines) == 0 {
			s.as(c, "The MOTD is empty.")
			return
		}
		for i, l := range lines {
			s.as(c, "  %-3d %s", i+1, l)
		}
		s.as(c, "%s.", plural(len(lines), "line"))
		return
	case "SET":
		if text == "" {
			s.as(c, "Syntax: MOTD SET <text>")
			return
		}
		lines = []string{text}
	case "ADD":
		if text == "" {
			s.as(c, "Syntax: MOTD ADD <text>")
			return
		}
		if len(lines) >= 100 {
			s.as(c, "The MOTD has 100 lines, the most.")
			return
		}
		lines = append(lines, text)
	case "DEL":
		n, err := strconv.Atoi(argAt(args, 1))
		if err != nil || n < 1 || n > len(lines) {
			s.as(c, "Syntax: MOTD DEL <number> (see /as motd show)")
			return
		}
		lines = append(lines[:n-1], lines[n:]...)
	case "CLEAR":
		lines = nil
	default:
		s.as(c, "Syntax: MOTD SHOW|SET|ADD|DEL|CLEAR [text]")
		return
	}
	if err := s.writeMotd(lines); err != nil {
		s.log.Printf("AdminServ: %v", err)
		s.as(c, "Not saved: %v", err)
		return
	}
	s.audit(c, s.adminServ, "MOTD %s", strings.TrimSpace(sub+" "+text))
	s.record(c, "motd", "motd", before, strings.Join(lines, "\n"))
	s.svc.LogAdmin(c.uid, s.adminServ, strings.TrimSpace(sub+" "+text))
	s.as(c, "The MOTD has %s now. See it: /motd", plural(len(lines), "line"))
}

// writeMotd saves the MOTD file, creating motd.txt next to the config when
// there is no file yet.
func (s *Server) writeMotd(lines []string) error {
	path := s.cfg.MOTD.File
	if path == "" {
		if s.cfg.Path == "" {
			return fmt.Errorf("no config file to save next to")
		}
		path = filepath.Join(filepath.Dir(s.cfg.Path), "motd.txt")
	}
	body := strings.Join(lines, "\n")
	if body != "" {
		body += "\n"
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(body), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if s.cfg.MOTD.File == "" {
		if _, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
			d.Set("motd", "file", config.Quote("motd.txt"))
			return nil
		}); err != nil {
			return err
		}
		s.cfg.MOTD.File = path
	}
	return nil
}

// Ports

// portAddress turns "6697" into an address on the first port's host.
func (s *Server) portAddress(arg string) (string, bool) {
	if _, err := strconv.Atoi(arg); err == nil {
		host := ""
		s.lmu.Lock()
		if len(s.listeners) > 0 {
			host, _, _ = net.SplitHostPort(s.listeners[0].addr)
		}
		s.lmu.Unlock()
		return net.JoinHostPort(host, arg), true
	}
	if _, port, err := net.SplitHostPort(arg); err == nil {
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
			return arg, true
		}
	}
	return "", false
}

func samePort(l listener, addr string) bool {
	if l.addr == addr {
		return true
	}
	_, p1, _ := net.SplitHostPort(l.addr)
	_, p2, _ := net.SplitHostPort(addr)
	h2, _, _ := net.SplitHostPort(addr)
	return h2 == "" && p1 == p2
}

func asPort(s *Server, c *Client, args []string) {
	sub := strings.ToUpper(argAt(args, 0))
	switch sub {
	case "LIST", "":
		s.lmu.Lock()
		ls := append([]listener(nil), s.listeners...)
		s.lmu.Unlock()
		s.as(c, "Open ports:")
		for _, l := range ls {
			kind := "plain"
			if l.tls {
				kind = "TLS"
			}
			s.as(c, "  %-28s %s", l.addr, kind)
		}
		s.as(c, "%s.", plural(len(ls), "port"))
	case "ADD":
		addr, ok := s.portAddress(argAt(args, 1))
		useTLS := strings.EqualFold(argAt(args, 2), "TLS")
		if !ok || argAt(args, 2) != "" && !useTLS {
			s.as(c, "Syntax: PORT ADD <port|address:port> [TLS]")
			return
		}
		s.lmu.Lock()
		for _, l := range s.listeners {
			if l.addr == addr {
				s.lmu.Unlock()
				s.as(c, "%s is open already.", addr)
				return
			}
		}
		s.lmu.Unlock()
		if useTLS && s.tlsConf == nil {
			if s.cfg.TLS.Cert == "" || s.cfg.TLS.Key == "" {
				s.as(c, "A TLS port needs a certificate. Set [tls] cert and key in beeircd.conf first.")
				return
			}
			certs, err := tlsutil.NewReloader(s.cfg.TLS.Cert, s.cfg.TLS.Key, s.cfg.TLS.SelfSigned, s.cfg.Server.Name)
			if err != nil {
				s.as(c, "The certificate didn't load: %v", err)
				return
			}
			s.certs, s.certChecked, s.tlsConf = certs, time.Now(), certs.Config()
			s.certFiles = &gate.TLSFiles{Cert: s.cfg.TLS.Cert, Key: s.cfg.TLS.Key, SelfSigned: s.cfg.TLS.SelfSigned, Host: s.cfg.Server.Name}
		}
		l, err := s.openPort(config.Listen{Address: addr, TLS: useTLS})
		if err != nil {
			s.as(c, "Can't open %s: %v", addr, err)
			return
		}
		fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
			d.AddListen(addr, useTLS)
			return nil
		})
		if err != nil {
			l.Close()
			s.syncGate() // behind the gate: close it there
			s.as(c, "Not saved, so the port stays closed: %v", err)
			return
		}
		s.lmu.Lock()
		s.listeners = append(s.listeners, l)
		s.lmu.Unlock()
		s.cfg.Listen = fresh.Listen
		if s.gate == nil {
			s.wg.Add(1)
			go s.acceptLoop(l)
		}
		kind := "plain"
		if useTLS {
			kind = "TLS"
		}
		s.audit(c, s.adminServ, "PORT ADD %s %s", addr, kind)
		s.record(c, "port", "ADD "+addr+" "+kind, "", addr+" "+kind)
		s.svc.LogAdmin(c.uid, s.adminServ, "ADD "+addr+" "+kind)
		s.as(c, "%s is open (%s) and saved.", addr, kind)
	case "DEL":
		arg := argAt(args, 1)
		addr, ok := s.portAddress(arg)
		if !ok {
			s.as(c, "Syntax: PORT DEL <port|address:port>")
			return
		}
		if _, err := strconv.Atoi(arg); err == nil {
			addr = ":" + arg // any host with this port
		}
		s.lmu.Lock()
		at := -1
		for i, l := range s.listeners {
			if samePort(l, addr) {
				at = i
				break
			}
		}
		if at < 0 || len(s.listeners) == 1 {
			s.lmu.Unlock()
			if at < 0 {
				s.as(c, "No open port %s. See them: /as port list", arg)
			} else {
				s.as(c, "That is the last open port. Add another one first.")
			}
			return
		}
		l := s.listeners[at]
		s.lmu.Unlock()
		fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
			if !d.DelListen(l.addr) {
				return fmt.Errorf("%s isn't in the config file", l.addr)
			}
			return nil
		})
		if err != nil {
			s.as(c, "Not saved, so the port stays open: %v", err)
			return
		}
		s.lmu.Lock()
		s.listeners = append(s.listeners[:at:at], s.listeners[at+1:]...)
		s.lmu.Unlock()
		l.Close()
		s.syncGate() // behind the gate: close it there
		s.cfg.Listen = fresh.Listen
		s.audit(c, s.adminServ, "PORT DEL %s", l.addr)
		s.record(c, "port", "DEL "+l.addr, l.addr, "")
		s.svc.LogAdmin(c.uid, s.adminServ, "DEL "+l.addr)
		s.as(c, "%s is closed and saved. People connected through it stay.", l.addr)
	default:
		s.as(c, "Syntax: PORT ADD|DEL|LIST [port] [TLS]")
	}
}

// Opers

// operMask turns "host" into "*@host" and checks the form.
func operMask(m string) (string, bool) {
	m = strings.ToLower(strings.TrimSpace(m))
	if m == "" || strings.ContainsAny(m, "! ") {
		return "", false
	}
	if !strings.Contains(m, "@") {
		m = "*@" + m
	}
	user, host, _ := strings.Cut(m, "@")
	return m, user != "" && host != "" && !strings.Contains(host, "@")
}

func operMasks(args []string) ([]string, bool) {
	var out []string
	for _, a := range args {
		for _, p := range strings.Split(a, ",") {
			if p == "" {
				continue
			}
			m, ok := operMask(p)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
	}
	return out, len(out) > 0 && len(out) <= 20
}

func asOper(s *Server, c *Client, args []string) {
	if len(args) == 0 || strings.EqualFold(args[0], "LIST") {
		asOperList(s, c)
		return
	}
	if len(args) < 2 {
		s.as(c, "Syntax: OPER LIST | OPER <nick> ADD|SET|DEL ... (/as help oper)")
		return
	}
	a, err := s.store.AccountByNick(args[0])
	if err != nil {
		s.dbErr(c, s.adminServ, err)
		return
	}
	if a == nil {
		s.as(c, "%s isn't a registered nick. They register first: /ns register <password>", args[0])
		return
	}
	if s.isAdminAccount(a) {
		what := strings.ToUpper(argAt(args, 2))
		ownLook := strings.EqualFold(args[1], "SET") && (what == "TITLE" || what == "SWHOIS" || what == "VHOST")
		self := s.accountID(c) == a.ID || c.operAccount == a.ID
		// The lock-out guard: from another server only their own look,
		// by themselves.
		if !(ownLook && self) && s.lockedForOutside(c, "The config admin's oper entry") {
			return
		}
		if strings.EqualFold(args[1], "SET") && what == "PASSWORD" && c.operAccount == a.ID {
			pw := argAt(args, 3)
			if len(pw) < minOperPassword {
				s.as(c, "Syntax: OPER %s SET PASSWORD <password> (at least %d characters)", a.Name, minOperPassword)
				return
			}
			s.hashPassword(c, pw, func(hash string) {
				if err := s.saveAdminPassword(hash); err != nil {
					s.as(c, "Not saved: %v", err)
					return
				}
				s.audit(c, s.adminServ, "OPER %s SET PASSWORD", a.Name)
				s.svc.LogAdmin(c.uid, s.adminServ, "to change the oper password of "+a.Name)
				s.as(c, "Your oper password is changed and saved to beeircd.conf.")
			})
			return
		}
		if ownLook {
			if !self {
				s.as(c, "Only %s can change their own title, WHOIS lines and vhost.", a.Name)
				return
			}
			s.ownerLook(c, a, what, args[min(3, len(args)):])
			return
		}
		s.as(c, "%s is the server admin from beeircd.conf; change it there.", a.Name)
		return
	}
	cur, err := s.store.OperByAccount(a.ID)
	if err != nil {
		s.dbErr(c, s.adminServ, err)
		return
	}
	before := encodeOper(cur)
	// flagsOK checks that c only gives flags it has itself.
	flagsOK := func(raw string) (string, bool) {
		if strings.EqualFold(raw, "OFF") || raw == "-" {
			return "", true
		}
		flags, bad := cleanFlags(strings.TrimPrefix(raw, "+"))
		switch {
		case bad != 0:
			s.as(c, "%c isn't an oper flag. Flags: a admin, b bots, c links, g global, h hosts, k kill, s services.", bad)
			return "", false
		case flags == "":
			s.as(c, "Give at least one flag, like ghks.")
			return "", false
		}
		for i := 0; i < len(flags); i++ {
			if !c.can(flags[i]) {
				s.as(c, "You can't give flag %c: you don't have it yourself.", flags[i])
				return "", false
			}
		}
		return flags, true
	}
	// classOK checks a class exists and c has all of its flags.
	classOK := func(name string) (string, bool) {
		oc, ok := s.cfg.Class(name)
		if !ok {
			s.as(c, "There is no class %s. See them: /as class list", name)
			return "", false
		}
		for i := 0; i < len(oc.Flags); i++ {
			if !c.can(oc.Flags[i]) {
				s.as(c, "You can't give class %s: it has flag %c and you don't.", oc.Name, oc.Flags[i])
				return "", false
			}
		}
		return oc.Name, true
	}
	// An entry with flags c lacks is out of c's reach: changing its
	// password or host would let c /oper as it and get those flags.
	if cur != nil && !strings.EqualFold(args[1], "ADD") {
		if !s.coversOper(c, cur) {
			return
		}
	}
	switch strings.ToUpper(args[1]) {
	case "DISABLE", "ENABLE":
		if cur == nil {
			s.as(c, "%s isn't an oper.", a.Name)
			return
		}
		if strings.EqualFold(args[1], "DISABLE") {
			cur.Disabled = irc.Truncate(strings.Join(args[2:], " "), 100)
			if cur.Disabled == "" {
				cur.Disabled = "disabled by " + c.user.Nick
			}
			cur.DisabledBy = c.user.Nick
		} else {
			if cur.Disabled == "" {
				s.as(c, "%s isn't disabled.", a.Name)
				return
			}
			cur.Disabled, cur.DisabledBy = "", ""
		}
		if err := s.store.SaveOper(cur); err != nil {
			s.dbErr(c, s.adminServ, err)
			return
		}
		verb := strings.ToUpper(args[1])
		s.record(c, "oper", a.Name, before, encodeOper(cur))
		s.audit(c, s.adminServ, "OPER %s %s", a.Name, verb)
		s.svc.LogAdmin(c.uid, s.adminServ, strings.ToLower(verb)+" "+a.Name)
		s.recheckOpers(a.ID)
		if cur.Disabled != "" {
			s.as(c, "%s may not /oper now (%s). Undo: /as oper %s enable", a.Name, cur.Disabled, a.Name)
		} else {
			s.as(c, "%s may /oper again.", a.Name)
		}
	case "ADD":
		if cur != nil {
			s.as(c, "%s is an oper already (%s). Change it: /as oper %s set flags <letters>", a.Name, cur.Flags, a.Name)
			return
		}
		var flagArg, classArg, title, pass string
		var hostArgs []string
		for i := 2; i < len(args); i++ {
			switch strings.ToUpper(args[i]) {
			case "CLASS":
				if i+1 < len(args) {
					classArg = args[i+1]
					i++
				}
			case "FLAGS":
				if i+1 < len(args) {
					flagArg = args[i+1]
					i++
				}
			case "PASSWORD":
				if i+1 < len(args) {
					pass = args[i+1]
					i++
				}
			case "HOST":
				for i+1 < len(args) && !strings.EqualFold(args[i+1], "TITLE") && !strings.EqualFold(args[i+1], "FLAGS") && !strings.EqualFold(args[i+1], "PASSWORD") && !strings.EqualFold(args[i+1], "CLASS") {
					hostArgs = append(hostArgs, args[i+1])
					i++
				}
			case "TITLE":
				title = strings.Join(args[i+1:], " ")
				i = len(args)
			}
		}
		if flagArg == "" && classArg == "" || len(hostArgs) == 0 {
			s.as(c, "Syntax: OPER <nick> ADD CLASS <class>|FLAGS <letters> HOST <mask> [PASSWORD <password>] [TITLE <text>]")
			return
		}
		class := ""
		if classArg != "" {
			var ok bool
			if class, ok = classOK(classArg); !ok {
				return
			}
		}
		if pass != "" && len(pass) < minOperPassword {
			s.as(c, "An oper password needs at least %d characters.", minOperPassword)
			return
		}
		flags := ""
		if flagArg != "" {
			var ok bool
			if flags, ok = flagsOK(flagArg); !ok {
				return
			}
		}
		hosts, ok := operMasks(hostArgs)
		if !ok {
			s.as(c, "A host mask looks like *@192.168.50.* or ~ember@*.example.net (up to 20).")
			return
		}
		o := &store.Oper{AccountID: a.ID, Account: a.Name, Class: class, Flags: flags, Title: irc.Truncate(title, 50), Hosts: hosts, AddedBy: c.user.Nick, AddedAt: time.Now()}
		finish := func() {
			if err := s.store.SaveOper(o); err != nil {
				s.dbErr(c, s.adminServ, err)
				return
			}
			audited := ""
			if class != "" {
				audited += "class " + class + " "
			}
			if flags != "" {
				audited += "flags " + flags + " "
			}
			s.audit(c, s.adminServ, "OPER %s ADD %shosts %s", a.Name, audited, strings.Join(hosts, " "))
			s.record(c, "oper", a.Name, "", encodeOper(o))
			s.svc.LogAdmin(c.uid, s.adminServ, "ADD "+a.Name+" with flags "+flags) // os_oper
			what := describeFlags(s.viewOf(o).flags)
			if class != "" {
				what = "class " + class + ", " + what
			}
			if o.PassHash == "" {
				s.as(c, "%s is an oper now: %s, from %s. Set their oper password: /as oper %s set password <password>", a.Name, what, strings.Join(hosts, " "), a.Name)
			} else {
				s.as(c, "%s is an oper now: %s, from %s. They oper up with /oper %s <password>", a.Name, what, strings.Join(hosts, " "), a.Name)
			}
		}
		if pass == "" {
			finish()
			return
		}
		s.hashPassword(c, pass, func(hash string) {
			o.PassHash = hash
			finish()
		})
	case "SET":
		if cur == nil {
			s.as(c, "%s isn't an oper. Add them: /as oper %s add class <class> host <mask>", a.Name, a.Name)
			return
		}
		what, rest := strings.ToUpper(argAt(args, 2)), args[min(3, len(args)):]
		if len(rest) == 0 {
			s.as(c, "Syntax: OPER <nick> SET CLASS|FLAGS|HOST|PASSWORD|CERT|TITLE|VHOST|SWHOIS|REACH <value>")
			return
		}
		if what == "PASSWORD" && strings.EqualFold(rest[0], "OFF") {
			// Only for an entry a certificate opens: then the certificate alone opers.
			if len(cur.CertFPs) == 0 {
				s.as(c, "Give %s a certificate first (/as oper %s set cert <fingerprint>); without one an oper needs a password.", a.Name, a.Name)
				return
			}
			cur.PassHash = ""
			if err := s.store.SaveOper(cur); err != nil {
				s.dbErr(c, s.adminServ, err)
				return
			}
			s.record(c, "oper", a.Name, "password", "no password")
			s.audit(c, s.adminServ, "OPER %s SET PASSWORD OFF", a.Name)
			s.svc.LogAdmin(c.uid, s.adminServ, "to remove the oper password of "+a.Name)
			s.as(c, "%s now opers with their certificate alone.", a.Name)
			return
		}
		if what == "PASSWORD" {
			if len(rest[0]) < minOperPassword {
				s.as(c, "An oper password needs at least %d characters.", minOperPassword)
				return
			}
			s.hashPassword(c, rest[0], func(hash string) {
				fresh, err := s.store.OperByAccount(a.ID)
				if err != nil || fresh == nil {
					s.as(c, "%s isn't an oper any more.", a.Name)
					return
				}
				fresh.PassHash = hash
				if err := s.store.SaveOper(fresh); err != nil {
					s.dbErr(c, s.adminServ, err)
					return
				}
				s.svc.ClearLockout(operLockKey(a.ID))
				s.record(c, "oper", a.Name, "password", "password")
				s.audit(c, s.adminServ, "OPER %s SET PASSWORD", a.Name)
				s.svc.LogAdmin(c.uid, s.adminServ, "to change the oper password of "+a.Name)
				s.as(c, "%s has a new oper password.", a.Name)
			})
			return
		}
		val := strings.Join(rest, " ")
		switch what {
		case "CLASS":
			if strings.EqualFold(val, "OFF") {
				if cur.Flags == "" {
					s.as(c, "Give %s flags first (/as oper %s set flags <letters>), or another class.", a.Name, a.Name)
					return
				}
				cur.Class = ""
			} else {
				class, ok := classOK(val)
				if !ok {
					return
				}
				cur.Class = class
			}
		case "VHOST":
			if strings.EqualFold(val, "OFF") {
				cur.Vhost = ""
			} else if !s.validOperVhost(val) {
				s.as(c, "A vhost is a hostname like staff.example.org.")
				return
			} else {
				cur.Vhost = val
			}
		case "SWHOIS":
			if strings.EqualFold(val, "OFF") {
				cur.Swhois = nil
			} else if lines, ok := splitSwhois(val); ok {
				cur.Swhois = lines
			} else {
				s.as(c, "Up to 5 swhois lines of 100 characters, split with |.")
				return
			}
		case "FLAGS":
			flags, ok := flagsOK(rest[0])
			if !ok {
				return
			}
			if flags == "" && cur.Class == "" {
				s.as(c, "Without a class, %s needs flags.", a.Name)
				return
			}
			for i := 0; i < len(cur.Flags); i++ {
				if !c.can(cur.Flags[i]) && strings.IndexByte(flags, cur.Flags[i]) < 0 {
					s.as(c, "You can't take flag %c away: you don't have it yourself.", cur.Flags[i])
					return
				}
			}
			cur.Flags = flags
		case "HOST":
			hosts, ok := operMasks(rest)
			if !ok {
				s.as(c, "A host mask looks like *@192.168.50.* or ~ember@*.example.net (up to 20).")
				return
			}
			cur.Hosts = hosts
		case "TITLE":
			cur.Title = irc.Truncate(strings.Join(rest, " "), 50)
			if strings.EqualFold(cur.Title, "OFF") {
				cur.Title = ""
			}
		case "CERT":
			if strings.EqualFold(val, "OFF") {
				if cur.PassHash == "" {
					s.as(c, "%s has no oper password: set one first (/as oper %s set password <password>).", a.Name, a.Name)
					return
				}
				cur.CertFPs = nil
				break
			}
			fps, ok := certFPs(rest)
			if !ok {
				s.as(c, "A certificate fingerprint is its SHA-256 in hex (64 characters, colons are fine); up to 5. WHOIS shows it.")
				return
			}
			cur.CertFPs = fps
		case "REACH":
			if !s.isOwner(c) {
				s.as(c, "Only %s gives or takes whole-network admin reach.", s.ownerWhere())
				return
			}
			switch strings.ToLower(val) {
			case store.ReachHome:
				cur.Reach = ""
			case store.ReachNetwork:
				cur.Reach = store.ReachNetwork
			default:
				s.as(c, "Syntax: OPER %s SET REACH HOME|NETWORK (home: AdminServ on their own server only; network: on every server that takes outside admins)", a.Name)
				return
			}
		default:
			s.as(c, "Syntax: OPER <nick> SET CLASS|FLAGS|HOST|PASSWORD|CERT|TITLE|VHOST|SWHOIS|REACH <value>")
			return
		}
		if err := s.store.SaveOper(cur); err != nil {
			s.dbErr(c, s.adminServ, err)
			return
		}
		s.audit(c, s.adminServ, "OPER %s SET %s %s", a.Name, what, strings.Join(rest, " "))
		s.record(c, "oper", a.Name, before, encodeOper(cur))
		s.svc.LogAdmin(c.uid, s.adminServ, "to change the "+strings.ToLower(what)+" of "+a.Name+" to "+strings.Join(rest, " "))
		s.recheckOpers(a.ID)
		v := s.viewOf(cur)
		reply := a.Name + ": "
		if cur.Class != "" {
			reply += "class " + cur.Class + ", "
		}
		reply += "flags " + orNone(v.flags) + ", hosts " + strings.Join(cur.Hosts, " ") + ", title " + orNone(v.title)
		if v.vhost != "" {
			reply += ", vhost " + v.vhost
		}
		if len(cur.CertFPs) > 0 { // shown in full, so a paste error stands out
			reply += ", certificate " + strings.Join(cur.CertFPs, " ")
		}
		if cur.Network() {
			reply += ", reach network"
		}
		s.as(c, "%s.", reply)
	case "DEL":
		if cur == nil {
			s.as(c, "%s isn't an oper.", a.Name)
			return
		}
		if _, err := s.store.DeleteOper(a.ID); err != nil {
			s.dbErr(c, s.adminServ, err)
			return
		}
		s.audit(c, s.adminServ, "OPER %s DEL", a.Name)
		s.record(c, "oper", a.Name, before, "")
		s.svc.LogAdmin(c.uid, s.adminServ, "DEL "+a.Name) // os_oper
		s.recheckOpers(a.ID)
		s.as(c, "%s is no longer an oper.", a.Name)
	default:
		s.as(c, "Syntax: OPER LIST | OPER <nick> ADD|SET|DEL|DISABLE|ENABLE ... (/as help oper)")
	}
}

// ownerLook sets the title, WHOIS lines or vhost of a, the admin from
// beeircd.conf, on their own entry; the first SET makes the entry. Their
// flags, hosts and password stay in beeircd.conf (see operEntry).
func (s *Server) ownerLook(c *Client, a *store.Account, what string, rest []string) {
	if len(rest) == 0 {
		s.as(c, "Syntax: OPER %s SET TITLE|SWHOIS|VHOST <value> (OFF clears it)", a.Name)
		return
	}
	cur, err := s.store.OperByAccount(a.ID)
	if err != nil {
		s.dbErr(c, s.adminServ, err)
		return
	}
	before := encodeOper(cur)
	if cur == nil {
		cur = &store.Oper{AccountID: a.ID, Account: a.Name, AddedBy: c.user.Nick, AddedAt: time.Now()}
	}
	val := strings.Join(rest, " ")
	off := strings.EqualFold(val, "OFF")
	var said string
	switch what {
	case "TITLE":
		cur.Title = irc.Truncate(val, 50)
		if off {
			cur.Title = ""
		}
		said = "title is now " + orNone(cur.Title)
	case "SWHOIS":
		if off {
			cur.Swhois = nil
		} else if lines, ok := splitSwhois(val); ok {
			cur.Swhois = lines
		} else {
			s.as(c, "Up to 5 swhois lines of 100 characters, split with |.")
			return
		}
		said = "WHOIS lines are now " + orNone(strings.Join(cur.Swhois, " | "))
	case "VHOST":
		if off {
			cur.Vhost = ""
		} else if !s.validOperVhost(val) {
			s.as(c, "A vhost is a hostname like staff.example.org.")
			return
		} else {
			cur.Vhost = val
		}
		said = "vhost is now " + orNone(cur.Vhost)
		if s.cfg.Services.AdminVhost != "" {
			said += " (admin_vhost in beeircd.conf, " + s.cfg.Services.AdminVhost + ", still comes first)"
		}
	}
	if err := s.store.SaveOper(cur); err != nil {
		s.dbErr(c, s.adminServ, err)
		return
	}
	s.audit(c, s.adminServ, "OPER %s SET %s %s", a.Name, what, val)
	s.record(c, "oper", a.Name, before, encodeOper(cur))
	s.svc.LogAdmin(c.uid, s.adminServ, "to change the "+strings.ToLower(what)+" of "+a.Name+" to "+val)
	s.recheckOpers(a.ID)
	s.as(c, "%s: %s.", a.Name, said)
}

// withoutOwner leaves out the entry of the admin from beeircd.conf: it
// only holds their look, and lists show them on their own line.
func (s *Server) withoutOwner(list []store.Oper) []store.Oper {
	out := list[:0]
	for _, o := range list {
		if !s.isAdminAccount(&store.Account{ID: o.AccountID, Name: o.Account}) {
			out = append(out, o)
		}
	}
	return out
}

func orNone(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

func asOperList(s *Server, c *Client) {
	list, err := s.store.Opers()
	if err != nil {
		s.dbErr(c, s.adminServ, err)
		return
	}
	list = s.withoutOwner(list)
	online := map[int64]bool{}
	for _, oc := range s.clients {
		if oc.isOper() {
			online[oc.operAccount] = true
		}
	}
	width := 6
	for _, o := range list {
		width = max(width, len(o.Account))
	}
	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	s.as(c, "  %-*s  %-10s  %-6s  %-6s  %-8s  %s", width, "Nick", "Class", "Flags", "Online", "Password", "Hosts")
	if admin := s.cfg.Services.Admin; admin != "" {
		a, _ := s.store.AccountByNick(admin)
		where := "any (server admin from beeircd.conf)"
		if len(s.cfg.Services.AdminHosts) > 0 {
			where = strings.Join(s.adminHosts(), " ") + " (server admin from beeircd.conf)"
		}
		if !s.svc.Off() {
			where += "  reach: network (network owner)"
		}
		s.as(c, "  %-*s  %-10s  %-6s  %-6s  %-8s  %s", width, admin, "netadmin", allFlags, yesNo(a != nil && online[a.ID]), yesNo(s.cfg.Services.AdminPassword != ""), where)
	}
	for _, o := range list {
		hosts := strings.Join(o.Hosts, " ")
		if o.Disabled != "" {
			hosts += "  DISABLED: " + o.Disabled
		}
		if o.Network() {
			hosts += "  reach: network"
		}
		s.as(c, "  %-*s  %-10s  %-6s  %-6s  %-8s  %s", width, o.Account, describeClass(o), orNone(s.viewOf(&o).flags), yesNo(online[o.AccountID]), yesNo(o.PassHash != ""), hosts)
	}
	n := len(list)
	if s.cfg.Services.Admin != "" {
		n++
	}
	s.as(c, "%s.", plural(n, "oper"))
}

func asServer(s *Server, c *Client, args []string) {
	switch strings.ToUpper(argAt(args, 0)) {
	case "", "LIST", "LINK", "UNLINK":
	case "ADD", "SET", "DEL":
		if s.lockedForOutside(c, "The link blocks") {
			return
		}
	default:
		if !s.needFlag(c, s.adminServ, 'a') {
			return
		}
		s.asServerOn(c, args[0], args[1:])
		return
	}
	s.serverCmd(c, s.adminServ, args)
}

// RESTART and DIE

func asStop(action int) func(*Server, *Client, []string) {
	word := "RESTART"
	if action == stopDie {
		word = "DIE"
	}
	return func(s *Server, c *Client, args []string) {
		key := strings.ToLower(word) + ":"
		code, reason := "", ""
		if len(args) > 0 && c.confirm == key+args[0] && time.Now().Before(c.confirmTill) {
			code, reason = args[0], strings.Join(args[1:], " ")
		}
		if code == "" {
			fresh := randomCode()
			c.confirm, c.confirmTill = key+fresh, time.Now().Add(confirmFor)
			people := s.localUsers()
			what := "restarts the server"
			if action == stopDie {
				what = "stops the server"
			}
			if action == stopRestart && s.gate != nil {
				s.as(c, "This restarts the server without disconnecting anyone: the door keeper hands the %s here to the new server process.", plural(people, "person"))
			} else {
				s.as(c, "This %s and disconnects %s.", what, plural(people, "person"))
			}
			s.as(c, "To go ahead within 2 minutes: /as %s %s [reason]", strings.ToLower(word), fresh)
			return
		}
		c.confirm = ""
		s.audit(c, s.adminServ, "%s %s", word, reason)
		s.svc.LogAdmin(c.uid, s.adminServ, "") // os_shutdown
		if action == stopDie {
			s.sno('a', "DIE command from %s, shutting down server.", snoWho(c.user))
		} else {
			s.sno('a', "RESTART command from %s, restarting server.", snoWho(c.user))
		}
		s.as(c, "Going now.")
		reason = irc.Truncate(reason, 200)
		if action == stopRestart && s.gate != nil {
			s.restartByHandover(c, reason)
			return
		}
		s.stopAfter, s.stopReason = action, reason
	}
}

// restartByHandover is RESTART behind the door keeper: the next server
// process takes everyone over. When the hand-over can't start, it is the
// usual restart after all (everyone reconnects).
func (s *Server) restartByHandover(c *Client, reason string) {
	go func() {
		err := s.RequestHandover()
		if err == nil {
			return
		}
		s.onLoop(func() {
			s.log.Printf("RESTART: the hand-over didn't start (%v); restarting the usual way", err)
			s.as(c, "The hand-over didn't start (%v); restarting the usual way: everyone reconnects.", err)
			s.stopAfter, s.stopReason = stopRestart, reason
		})
	}()
}

package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
)

// AdminServ CLASS, and HISTORY / DIFF / UNDO of every change
// AdminServ makes.

// record notes a change for HISTORY. Old and New are as UNDO reads them
// for kind (see undo).
func (s *Server) record(c *Client, kind, key, old, new string) {
	s.recordBy(s.changedBy(c), kind, key, old, new)
}

// changedBy names c for HISTORY: their nick, with their server when they
// are an admin on another server.
func (s *Server) changedBy(c *Client) string {
	if !s.ours(c.uid) && c.user.Server != "" {
		return c.user.Nick + " on " + c.user.Server
	}
	return c.user.Nick
}

// recordBy is record for a change made by who (a nick, or an oper in the
// Hive Panel). It returns the change's id (0 when it wasn't recorded).
func (s *Server) recordBy(who, kind, key, old, new string) int64 {
	id, err := s.store.AddChange(store.Change{At: time.Now(), By: who, Kind: kind, Key: key, Old: old, New: new})
	if err != nil {
		s.log.Printf("AdminServ history: %v", err)
		return 0
	}
	return id
}

// operRecord is an oper entry as HISTORY keeps it (never the password).
type operRecord struct {
	Class    string   `json:"class,omitempty"`
	Flags    string   `json:"flags,omitempty"`
	Title    string   `json:"title,omitempty"`
	Vhost    string   `json:"vhost,omitempty"`
	Swhois   []string `json:"swhois,omitempty"`
	Hosts    []string `json:"hosts,omitempty"`
	Disabled string   `json:"disabled,omitempty"`
	CertFPs  []string `json:"certfps,omitempty"`
	Reach    string   `json:"reach,omitempty"`
}

func encodeOper(o *store.Oper) string {
	if o == nil {
		return ""
	}
	b, _ := json.Marshal(operRecord{o.Class, o.Flags, o.Title, o.Vhost, o.Swhois, o.Hosts, o.Disabled, o.CertFPs, o.Reach})
	return string(b)
}

func encodeClass(oc *config.OperClass) string {
	if oc == nil {
		return ""
	}
	b, _ := json.Marshal(oc)
	return string(b)
}

// describeRecord turns a stored value into words for DIFF.
func describeRecord(kind, v string) string {
	switch {
	case v == "":
		return "(none)"
	case kind == "motd":
		return strconv.Itoa(len(strings.Split(v, "\n"))) + " line(s): " + strings.ReplaceAll(v, "\n", " / ")
	case kind == "oper":
		var r operRecord
		if json.Unmarshal([]byte(v), &r) != nil {
			return v
		}
		out := "class " + orNone(r.Class) + ", flags " + orNone(r.Flags) + ", hosts " + strings.Join(r.Hosts, " ")
		if r.Title != "" {
			out += ", title " + r.Title
		}
		if r.Vhost != "" {
			out += ", vhost " + r.Vhost
		}
		if len(r.Swhois) > 0 {
			out += ", swhois " + strings.Join(r.Swhois, " | ")
		}
		if r.Disabled != "" {
			out += ", DISABLED (" + r.Disabled + ")"
		}
		return out
	case kind == "class":
		var oc config.OperClass
		if json.Unmarshal([]byte(v), &oc) != nil {
			return v
		}
		out := "flags " + oc.Flags
		if oc.Title != "" {
			out += ", title " + oc.Title
		}
		if oc.Vhost != "" {
			out += ", vhost " + oc.Vhost
		}
		if len(oc.Swhois) > 0 {
			out += ", swhois " + strings.Join(oc.Swhois, " | ")
		}
		return out
	}
	return v
}

// validOperVhost checks a vhost for an oper class or entry (the HostServ
// rules: letters, digits, dots and dashes, at least one dot, not starting
// or ending with . or -).
func (s *Server) validOperVhost(h string) bool {
	hs := s.cfg.HostServ
	if h == "" || len(h) > hs.HostLen || strings.ContainsAny(h[:1], hs.StartOrEnd()) || strings.ContainsAny(h[len(h)-1:], hs.StartOrEnd()) {
		return false
	}
	for i := 0; i < len(h); i++ {
		if strings.IndexByte(hs.VhostChars, h[i]) < 0 {
			return false
		}
	}
	return strings.Contains(h, ".") || hs.AllowUndotted
}

// splitSwhois reads "line one | line two" (up to 5 lines of 100 chars).
func splitSwhois(text string) ([]string, bool) {
	var out []string
	for _, p := range strings.Split(text, "|") {
		if p = strings.TrimSpace(p); p != "" {
			if len(p) > 100 {
				return nil, false
			}
			out = append(out, p)
		}
	}
	return out, len(out) > 0 && len(out) <= 5
}

// --- CLASS ---

func (s *Server) classUsers(name string) []string {
	var out []string
	list, _ := s.store.Opers()
	for _, o := range list {
		if strings.EqualFold(o.Class, name) {
			out = append(out, o.Account)
		}
	}
	return out
}

// saveClass writes (oc != nil) or removes a class block, records it and
// re-applies the class to whoever is opered with it.
func (s *Server) saveClass(c *Client, name string, oc *config.OperClass, verb string) bool {
	old, _ := s.cfg.Class(name)
	var oldText string
	for _, b := range s.cfg.OperClasses {
		if strings.EqualFold(b.Name, name) {
			oldText = encodeClass(&old)
		}
	}
	if s.cfg.Path == "" {
		s.as(c, "This server wasn't started from a config file, so classes can't be saved.")
		return false
	}
	fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		if oc == nil {
			d.DelBlock("operclass", "name", name)
			return nil
		}
		kv := []config.KV{{Key: "name", Value: config.Quote(oc.Name)}, {Key: "flags", Value: config.Quote(oc.Flags)}}
		if oc.Title != "" {
			kv = append(kv, config.KV{Key: "title", Value: config.Quote(oc.Title)})
		}
		if oc.Vhost != "" {
			kv = append(kv, config.KV{Key: "vhost", Value: config.Quote(oc.Vhost)})
		}
		if len(oc.Swhois) > 0 {
			kv = append(kv, config.KV{Key: "swhois", Value: config.QuoteList(oc.Swhois)})
		}
		d.SetBlock("operclass", kv)
		return nil
	})
	if err != nil {
		s.log.Printf("AdminServ: %v", err)
		s.as(c, "Not saved: %v", err)
		return false
	}
	s.cfg.OperClasses = fresh.OperClasses
	s.record(c, "class", strings.ToLower(name), oldText, encodeClass(oc))
	s.audit(c, s.adminServ, "CLASS %s %s", name, verb)
	s.svc.LogAdmin(c.uid, s.adminServ, "to "+verb+" oper class "+name)
	for oc2 := range s.opers {
		if strings.EqualFold(oc2.operClass, name) {
			s.recheckOpers(oc2.operAccount)
		}
	}
	s.recheckRemoteOpers(0, name)
	return true
}

func asClass(s *Server, c *Client, args []string) {
	if len(args) == 0 || strings.EqualFold(args[0], "LIST") {
		s.as(c, "  %-12s %-7s %-28s %s", "Class", "Flags", "Title", "Vhost")
		for _, oc := range s.cfg.Classes() {
			name := oc.Name
			if config.Builtin(oc.Name) {
				name += "*"
			}
			s.as(c, "  %-12s %-7s %-28s %s", name, oc.Flags, orNone(oc.Title), orNone(oc.Vhost))
		}
		n := len(s.cfg.Classes())
		word := "classes"
		if n == 1 {
			word = "class"
		}
		s.as(c, "%d %s (* = built in; SET changes it, DEL puts it back).", n, word)
		return
	}
	name, sub := args[0], strings.ToUpper(argAt(args, 1))
	if !config.ValidClassName(name) {
		s.as(c, "A class name is a word of up to 30 letters, digits, _ or -.")
		return
	}
	cur, exists := s.cfg.Class(name)
	rest := args[min(2, len(args)):]
	switch sub {
	case "ADD", "SET":
		if sub == "ADD" && exists {
			s.as(c, "Class %s exists. Change it: /as class %s set flags|title|vhost|swhois <value>", cur.Name, cur.Name)
			return
		}
		if sub == "SET" && !exists {
			s.as(c, "There is no class %s. See them: /as class list", name)
			return
		}
		oc := cur
		if !exists {
			oc = config.OperClass{Name: name}
		}
		what := strings.ToUpper(argAt(rest, 0))
		val := strings.Join(rest[min(1, len(rest)):], " ")
		if sub == "ADD" && what != "FLAGS" {
			s.as(c, "Syntax: CLASS <name> ADD FLAGS <letters>")
			return
		}
		switch what {
		case "FLAGS":
			flags, bad := cleanFlags(val)
			if bad != 0 || flags == "" {
				s.as(c, "Flags: a admin, b bots, c links, g global, h hosts, k kill, s services.")
				return
			}
			for i := 0; i < len(flags); i++ {
				if !c.can(flags[i]) {
					s.as(c, "You can't give flag %c: you don't have it yourself.", flags[i])
					return
				}
			}
			oc.Flags = flags
		case "TITLE":
			if strings.EqualFold(val, "OFF") {
				val = ""
			}
			oc.Title = irc.Truncate(val, 50)
		case "VHOST":
			if strings.EqualFold(val, "OFF") {
				val = ""
			} else if !s.validOperVhost(val) {
				s.as(c, "A vhost is a hostname like staff.example.org.")
				return
			}
			oc.Vhost = val
		case "SWHOIS":
			if strings.EqualFold(val, "OFF") {
				oc.Swhois = nil
			} else if lines, ok := splitSwhois(val); ok {
				oc.Swhois = lines
			} else {
				s.as(c, "Up to 5 swhois lines of 100 characters, split with |.")
				return
			}
		default:
			s.as(c, "Syntax: CLASS <name> SET FLAGS|TITLE|VHOST|SWHOIS <value>")
			return
		}
		if s.saveClass(c, oc.Name, &oc, strings.ToLower(sub)) {
			s.as(c, "Class %s: flags %s, title %s, vhost %s.", oc.Name, oc.Flags, orNone(oc.Title), orNone(oc.Vhost))
		}
	case "DEL":
		if !exists {
			s.as(c, "There is no class %s.", name)
			return
		}
		inBlock := false
		for _, b := range s.cfg.OperClasses {
			if strings.EqualFold(b.Name, name) {
				inBlock = true
			}
		}
		if !inBlock {
			s.as(c, "%s is built in and not changed; there is nothing to delete.", cur.Name)
			return
		}
		if users := s.classUsers(name); len(users) > 0 && !config.Builtin(name) {
			s.as(c, "%s is in use by %s. Move them to another class first.", cur.Name, strings.Join(users, ", "))
			return
		}
		if s.saveClass(c, cur.Name, nil, "delete") {
			if config.Builtin(name) {
				s.as(c, "Class %s is back to the built-in one.", cur.Name)
			} else {
				s.as(c, "Class %s is deleted.", cur.Name)
			}
		}
	default:
		s.as(c, "Syntax: CLASS LIST | CLASS <name> ADD|SET|DEL ...")
	}
}

// --- HISTORY / DIFF / UNDO ---

func asHistory(s *Server, c *Client, args []string) {
	n := 20
	if v, err := strconv.Atoi(argAt(args, 0)); err == nil && v > 0 {
		n = min(v, store.HistoryKeep)
	}
	list, err := s.store.Changes(n)
	if err != nil {
		s.dbErr(c, s.adminServ, err)
		return
	}
	if len(list) == 0 {
		s.as(c, "No changes yet.")
		return
	}
	for _, ch := range list {
		s.as(c, "  #%-4d %s  %-10s %-6s %s", ch.ID, ch.At.UTC().Format("2 Jan 15:04"), ch.By, strings.ToUpper(ch.Kind), ch.Key)
	}
	s.as(c, "%s. Details: /as diff <number>  Undo: /as undo <number>", plural(len(list), "change"))
}

func (s *Server) changeArg(c *Client, args []string, cmd string) (store.Change, bool) {
	id, err := strconv.ParseInt(strings.TrimPrefix(argAt(args, 0), "#"), 10, 64)
	if err != nil {
		s.as(c, "Syntax: %s <number> (see /as history)", cmd)
		return store.Change{}, false
	}
	ch, ok, err := s.store.ChangeByID(id)
	if err != nil {
		s.dbErr(c, s.adminServ, err)
		return store.Change{}, false
	}
	if !ok {
		s.as(c, "There is no change #%d (the last %d are kept).", id, store.HistoryKeep)
	}
	return ch, ok
}

func asDiff(s *Server, c *Client, args []string) {
	ch, ok := s.changeArg(c, args, "DIFF")
	if !ok {
		return
	}
	s.as(c, "Change #%d by %s, %s: %s %s", ch.ID, ch.By, ch.At.UTC().Format("2 Jan 2006 15:04 UTC"), strings.ToUpper(ch.Kind), ch.Key)
	s.as(c, "  before: %s", describeRecord(ch.Kind, ch.Old))
	s.as(c, "  after:  %s", describeRecord(ch.Kind, ch.New))
}

func asUndo(s *Server, c *Client, args []string) {
	ch, ok := s.changeArg(c, args, "UNDO")
	if !ok {
		return
	}
	switch ch.Kind {
	case "set":
		s.applySetting(c, s.adminServ, ch.Key, ch.Old)
	case "motd":
		var lines []string
		if ch.Old != "" {
			lines = strings.Split(ch.Old, "\n")
		}
		now := strings.Join(s.cfg.MOTDLines(), "\n")
		if err := s.writeMotd(lines); err != nil {
			s.as(c, "Not saved: %v", err)
			return
		}
		s.record(c, "motd", "motd", now, ch.Old)
		s.audit(c, s.adminServ, "UNDO #%d (MOTD)", ch.ID)
		s.as(c, "The MOTD is back to how it was before #%d.", ch.ID)
	case "class":
		if ch.Old == "" {
			if s.saveClass(c, ch.Key, nil, "undo") {
				s.as(c, "Class %s is gone again (undo #%d).", ch.Key, ch.ID)
			}
			return
		}
		var oc config.OperClass
		if json.Unmarshal([]byte(ch.Old), &oc) != nil {
			s.as(c, "Change #%d can't be read.", ch.ID)
			return
		}
		if s.saveClass(c, oc.Name, &oc, "undo") {
			s.as(c, "Class %s is back to how it was before #%d.", oc.Name, ch.ID)
		}
	case "oper":
		if ch.Old == "password" || ch.New == "password" {
			s.as(c, "Password changes can't be undone. Set a new one: /as oper %s set password <password>", ch.Key)
			return
		}
		a, err := s.store.AccountByNick(ch.Key)
		if err != nil || a == nil {
			s.as(c, "%s isn't a registered nick any more.", ch.Key)
			return
		}
		if s.isAdminAccount(a) && s.lockedForOutside(c, "The config admin's oper entry") {
			return
		}
		cur, _ := s.store.OperByAccount(a.ID)
		if cur != nil && !s.coversOper(c, cur) {
			return
		}
		if ch.Old == "" {
			if cur != nil {
				if _, err := s.store.DeleteOper(a.ID); err != nil {
					s.dbErr(c, s.adminServ, err)
					return
				}
			}
		} else {
			var r operRecord
			if json.Unmarshal([]byte(ch.Old), &r) != nil {
				s.as(c, "Change #%d can't be read.", ch.ID)
				return
			}
			o := &store.Oper{AccountID: a.ID, Account: a.Name, Class: r.Class, Flags: r.Flags, Title: r.Title, Vhost: r.Vhost,
				Swhois: r.Swhois, Hosts: r.Hosts, Disabled: r.Disabled, CertFPs: r.CertFPs, Reach: cleanReach(r.Reach), AddedBy: c.user.Nick, AddedAt: time.Now()}
			if cur != nil {
				o.PassHash, o.DisabledBy = cur.PassHash, cur.DisabledBy
			}
			if !s.coversOper(c, o) {
				return
			}
			wasReach := ""
			if cur != nil {
				wasReach = cur.Reach
			}
			if o.Reach != wasReach && !s.isOwner(c) {
				s.as(c, "Change #%d also changes the admin reach of %s, and only %s gives or takes that.", ch.ID, a.Name, s.ownerWhere())
				return
			}
			if err := s.store.SaveOper(o); err != nil {
				s.dbErr(c, s.adminServ, err)
				return
			}
		}
		after, _ := s.store.OperByAccount(a.ID)
		s.record(c, "oper", a.Name, encodeOper(cur), encodeOper(after))
		s.audit(c, s.adminServ, "UNDO #%d (OPER %s)", ch.ID, a.Name)
		s.recheckOpers(a.ID)
		s.as(c, "The oper entry of %s is back to how it was before #%d.", a.Name, ch.ID)
	case "port":
		s.as(c, "Port changes are undone with PORT ADD or PORT DEL (#%d: %s).", ch.ID, ch.Key)
	case "spamreport":
		s.as(c, "Spam report places are changed back with SPAMREPORT KEY or STAGING (#%d: %s).", ch.ID, ch.Key)
	default:
		s.as(c, "Change #%d can't be undone.", ch.ID)
	}
}

// describeClass is one line about an oper's class for OPER LIST.
func describeClass(o store.Oper) string {
	if o.Class == "" {
		return "-"
	}
	return o.Class
}

package server

import (
	"strings"
	"time"
	"unicode"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// More protection against spam, each off until switched on:
// [antirandom] (random-looking nick, username and real name),
// [antimixedutf8] (alphabets mixed inside words), [targetfloodprot] (too
// many messages to one channel or person) from UnrealIRCd, and
// [blockamsg] (one text to many channels) from InspIRCd.

// ---- antirandom ----

// rarePairs are letter pairs that hardly ever occur in names and words.
var rarePairs = func() map[[2]byte]bool {
	m := map[[2]byte]bool{}
	for _, p := range strings.Fields("bx cj cv cx dx fq fx gq gx hx jc jf jg jq js jv jw jx jz kq kx mx px pz " +
		"qb qc qd qf qg qh qj qk ql qm qn qp qr qs qt qv qw qx qy qz sx vb vf vh vj vm vp vq vt vw vx wx xj xx zj zq zx") {
		m[[2]byte{p[0], p[1]}] = true
	}
	return m
}()

// randomScore says how random text looks: long runs of digits, vowels or
// consonants and letter pairs that don't occur in real names add up.
func randomScore(text string) int {
	score := 0
	digits, vowels, cons := 0, 0, 0
	maxD, maxV, maxC := 0, 0, 0
	prev := byte(0)
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		letter := ch >= 'a' && ch <= 'z'
		switch {
		case ch >= '0' && ch <= '9':
			digits, vowels, cons = digits+1, 0, 0
		case strings.IndexByte("aeiouy", ch) >= 0:
			digits, vowels, cons = 0, vowels+1, 0
		case letter:
			digits, vowels, cons = 0, 0, cons+1
		default:
			digits, vowels, cons = 0, 0, 0
		}
		maxD, maxV, maxC = max(maxD, digits), max(maxV, vowels), max(maxC, cons)
		if letter && rarePairs[[2]byte{prev, ch}] {
			score++
		}
		prev = ch
	}
	if maxD >= 5 {
		score += 5 + maxD - 5
	}
	if maxV >= 4 {
		score += 4 + maxV - 4
	}
	if maxC >= 5 {
		score += 4 + maxC - 5
	}
	return score
}

// antiRandom checks someone who is about to finish connecting; the
// answer is why they are refused, "" when they may come in.
func (s *Server) antiRandom(u *state.User, now time.Time) string {
	a := s.cfg.AntiRandom
	if !a.Enabled || s.inAnyGroup(u, a.ExceptGroups(), now) {
		return ""
	}
	score := randomScore(u.Nick) + randomScore(strings.TrimPrefix(u.TrueIdent(), "~")) + randomScore(u.Realname)
	if score < a.Limit() {
		return ""
	}
	if a.Warn() {
		s.sno('a', "[antirandom] would have refused %s (%s@%s) [%s], real name '%s': score %d", u.Nick, u.TrueIdent(), u.RealHost, u.IP, u.Realname, score)
		return ""
	}
	s.sno('a', "[antirandom] refused %s (%s@%s) [%s], real name '%s': score %d", u.Nick, u.TrueIdent(), u.RealHost, u.IP, u.Realname, score)
	return a.Message()
}

// ---- antimixedutf8 ----

// scriptOf is the alphabet r belongs to, 0 for digits, spaces, signs and
// emoji. Chinese, Japanese and Korean writing count as one: they mix.
func scriptOf(r rune) int {
	switch {
	case r < 0x80:
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return 1
		}
		return 0
	case unicode.Is(unicode.Latin, r):
		return 1
	case unicode.Is(unicode.Cyrillic, r):
		return 2
	case unicode.Is(unicode.Greek, r):
		return 3
	case unicode.Is(unicode.Arabic, r):
		return 4
	case unicode.Is(unicode.Hebrew, r):
		return 5
	case unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul):
		return 6
	case unicode.Is(unicode.Thai, r):
		return 7
	case unicode.Is(unicode.Devanagari, r):
		return 8
	case unicode.IsLetter(r):
		return 9
	}
	return 0
}

// mixedScore counts changes of alphabet in text: 1 each, and 1 more when
// it happens inside a word.
func mixedScore(text string) int {
	score, last, inWord := 0, 0, false
	for _, r := range text {
		sc := scriptOf(r)
		if sc == 0 {
			inWord = false
			continue
		}
		if last != 0 && sc != last {
			score++
			if inWord {
				score++
			}
		}
		last, inWord = sc, true
	}
	return score
}

// ---- targetfloodprot ----

// targetWin counts the messages to one target in the running period.
type targetWin struct {
	start time.Time
	n     int
}

// targetFlooded counts one more message to key and reports whether that
// is over the limit for its kind.
func (s *Server) targetFlooded(key string, toChannel bool, verb string, now time.Time) bool {
	limit, per := s.cfg.TargetFlood.Limit(toChannel, verb)
	if limit == 0 {
		return false
	}
	if s.targetFlood == nil {
		s.targetFlood = map[string]*[3]targetWin{}
	}
	w := s.targetFlood[key]
	if w == nil {
		w = &[3]targetWin{}
		s.targetFlood[key] = w
	}
	i := 2
	switch verb {
	case "PRIVMSG":
		i = 0
	case "NOTICE":
		i = 1
	}
	if now.Sub(w[i].start) >= per {
		w[i] = targetWin{start: now}
	}
	w[i].n++
	return w[i].n > limit
}

// antiSpamTick forgets targets nobody wrote to for a while.
func (s *Server) antiSpamTick(now time.Time) {
	if len(s.targetFlood) == 0 || now.Sub(s.targetSwept) < time.Minute {
		return
	}
	s.targetSwept = now
	for key, w := range s.targetFlood {
		if now.Sub(w[0].start) > time.Hour && now.Sub(w[1].start) > time.Hour && now.Sub(w[2].start) > time.Hour {
			delete(s.targetFlood, key)
		}
	}
}

// ---- all of them, for one message ----

// antiSpam says why c's message to the channel ch (or, when ch is nil, to
// the person t) is not delivered, "" when it is fine. Opers and messages
// to services are never stopped.
func (s *Server) antiSpam(c *Client, ch *state.Channel, t *state.User, verb, text string) string {
	if c.isOper() || t != nil && (t.Service || t == c.user) {
		return ""
	}
	now := time.Now()
	hasText := verb != "TAGMSG"
	if b := s.cfg.BlockAmsg; b.Enabled && ch != nil && hasText {
		key := irc.Fold(ch.Name)
		amsg := c.amsgText == text && c.amsgTarget != key && now.Sub(c.amsgAt) < b.Within()
		c.amsgText, c.amsgTarget, c.amsgAt = text, key, now
		if amsg {
			return "Cannot send to channel (the same message to several channels at once, like /amsg, is not allowed)"
		}
	}
	if m := s.cfg.AntiMixedUTF8; m.Enabled && hasText && !s.inAnyGroup(c.user, m.Except, now) {
		if score := mixedScore(text); score >= m.Limit() {
			u := c.user
			s.sno('a', "[antimixedutf8] stopped a message of %s (%s@%s): alphabets mixed, score %d", u.Nick, u.TrueIdent(), u.RealHost, score)
			return m.Message()
		}
	}
	if s.cfg.TargetFlood.On() {
		if ch != nil && s.targetFlooded(irc.Fold(ch.Name), true, verb, now) {
			return "Channel is being flooded. Message not delivered."
		}
		if ch == nil && s.targetFlooded(t.UID, false, verb, now) {
			return "User is being flooded. Message not delivered."
		}
	}
	return ""
}

package server

import (
	"encoding/base64"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
)

// Soft bans and the login prompt, like UnrealIRCd's soft bans and its
// authprompt module. An AKILL or K-line written with a % before the mask
// (or a DNSBL with action "soft-reject") stops only people who aren't
// logged in. Someone it stops is held at connect, asked to log in with
// SASL or /AUTH nick:password, and let in once they do; after
// [authprompt] timeout they get the ban message.

// authHowTo is the second notice of the prompt.
const authHowTo = "Turn on SASL in your client, or type now: /AUTH nick:password"

// authPrompt holds c (stopped by a soft ban with this reason) for a login,
// or refuses it when the prompt is off.
func (s *Server) authPrompt(c *Client, reason string) {
	ap := s.cfg.AuthPrompt
	if !ap.On() {
		s.reply(c, irc.ErrYoureBannedCreep, s.cfg.Messages.BanText("You are banned from this network: "+reason+" (log in with SASL to connect)"))
		s.banQuit(c, "Banned", reason)
		return
	}
	c.authHeld = true
	c.authReason = reason
	c.authUntil = time.Now().Add(ap.Wait())
	s.notice(c, "*** "+ap.Text())
	s.notice(c, "*** "+authHowTo)
}

// authExpired ends a hold that ran out (from checkTimeouts).
func (s *Server) authExpired(c *Client) {
	c.authHeld = false
	s.reply(c, irc.ErrYoureBannedCreep, s.cfg.Messages.BanText("You are banned from this network: "+c.authReason))
	s.banQuit(c, "Banned", c.authReason)
}

// cmdAuth is /AUTH nick:password (or /AUTH nick password) from someone
// held by a soft ban.
func (s *Server) cmdAuth(c *Client, m irc.Message) {
	if c.registered {
		s.notice(c, "*** You are already connected. To log in, use /msg NickServ IDENTIFY.")
		return
	}
	if !c.authHeld {
		s.notice(c, "*** /AUTH is for logging in when the server asks for it.")
		return
	}
	if c.saslBusy || c.saslMech != "" {
		return // the last try is still being checked
	}
	nick, pw, ok := strings.Cut(m.Params[0], ":")
	if !ok && len(m.Params) > 1 {
		nick, pw, ok = m.Params[0], m.Params[1], true
	}
	if !ok || nick == "" || pw == "" {
		s.notice(c, "*** Type /AUTH nick:password")
		return
	}
	fail := func(why string) {
		if strings.Contains(why, "too many wrong passwords") || strings.Contains(why, "suspended") || strings.Contains(why, "maximum number") {
			s.notice(c, "*** "+strings.TrimPrefix(why, "SASL authentication failed: "))
			return
		}
		s.notice(c, "*** "+s.cfg.AuthPrompt.Fail())
	}
	if s.svc.Off() {
		// Services run on another server: send it as SASL PLAIN.
		payload := base64.StdEncoding.EncodeToString([]byte("\x00" + nick + "\x00" + pw))
		if len(payload) >= saslChunk {
			fail("")
			return
		}
		c.authCmd = true
		s.saslRelay(c, "PLAIN")
		if c.saslMech == "" {
			c.authCmd = false
			s.notice(c, "*** Logging in isn't possible right now: services are unavailable. Try again in a minute.")
			return
		}
		c.authRelay = payload
		return
	}
	c.authCmd = true
	s.plainLogin(c, nick, pw, func(why string) {
		c.authCmd = false
		if why != "" {
			fail(why)
			return
		}
		s.tryRegister(c)
	})
}

// authRelayAnswer is the services server's answer to a relayed /AUTH; it
// reports whether it was one.
func (s *Server) authRelayAnswer(c *Client, mode, data string) bool {
	if !c.authCmd {
		return false
	}
	switch mode {
	case "C":
		if p := c.authRelay; p != "" && data == "+" {
			c.authRelay = ""
			s.saslRelay(c, p)
		}
	case "D":
		c.resetSASL()
		c.authCmd = false
		if data == "S" && c.saslAccount != nil {
			c.authHeld = false
			s.tryRegister(c)
			return true
		}
		if c.authHeld {
			s.notice(c, "*** "+s.cfg.AuthPrompt.Fail())
		}
	}
	return true
}

package server

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/irc"
)

// censor replaces every word of text that matches one of words (whole
// words, any case, * for any letters) with replace. Words are runs of
// letters and digits, so "darn's" is "darn" and "'s"; everything between
// them, colour codes included, stays as it is.
func censor(text string, words []string, replace string) string {
	if len(words) == 0 || !utf8.ValidString(text) {
		return text // never rewrite bytes that aren't UTF-8
	}
	var b strings.Builder
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		w := text[start:end]
		if censored(w, words) {
			b.WriteString(replace)
		} else {
			b.WriteString(w)
		}
		start = -1
	}
	for i, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
		b.WriteRune(r)
	}
	flush(len(text))
	return b.String()
}

func censored(word string, words []string) bool {
	low := strings.ToLower(word)
	for _, w := range words {
		if irc.Match(strings.ToLower(w), low) {
			return true
		}
	}
	return false
}

package server

// Channel modes. Letters follow UnrealIRCd
// 6 where it and InspIRCd 4 disagree; +E +B +J come from InspIRCd.

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// Flag modes (no argument) and who may set them. O and P are for opers,
// r for ChanServ, Z for the server itself.
const (
	halfopFlagModes = "imnt"
	opFlagModes     = "psRMcCSTNKVQzDGUu"
)

// Channel mode letters for 004 and 005, without the rank letters.
const (
	chanModesList  = "beI"
	chanModesKey   = "k"
	chanModesParam = "BEFHJLWfl"
	chanModesFlags = "CDGKMNOPQRSTUVZcimnprstuz"
)

// maxLinkHops is how many +L channels one JOIN may be sent through.
const maxLinkHops = 3

// floodBootDelay: right after a start everybody reconnects at once, so
// join floods aren't counted (UnrealIRCd boot-delay, 75 s).
const floodBootDelay = 75 * time.Second

// checkParamMode checks the argument of parameter mode m on channel name
// and returns it the way it is stored, or why it can't be used.
func (s *Server) checkParamMode(name string, m byte, arg string) (string, string) {
	switch m {
	case 'f':
		fs, err := parseFlood(arg, false)
		if err != "" {
			return "", err
		}
		return fs.String(), ""
	case 'F':
		p := strings.ToLower(arg)
		if _, ok := config.FloodProfiles[p]; !ok {
			return "", "Unknown flood profile (use " + strings.Join(config.ProfileNames(), ", ") + ")"
		}
		return p, ""
	case 'L':
		if !irc.ValidChannel(arg, s.cfg.Limits.ChannelLen) {
			return "", "Invalid channel name for +L"
		}
		if irc.EqualFold(arg, name) {
			return "", "A channel can't link to itself"
		}
		return arg, ""
	case 'E':
		a, b, ok := twoNumbers(arg)
		if !ok || a < 2 || a > 50 || b < 1 || b > 3600 {
			return "", "Use +E <lines>:<seconds>, like +E 3:60 (lines 2-50)"
		}
		return strconv.Itoa(a) + ":" + strconv.Itoa(b), ""
	case 'B':
		a, b, ok := twoNumbers(arg)
		if !ok || a < 1 || a > 512 || b < 1 || b > 100 {
			return "", "Use +B <min length>:<percent>, like +B 10:70"
		}
		return strconv.Itoa(a) + ":" + strconv.Itoa(b), ""
	case 'H':
		return s.checkHistoryMode(name, arg)
	case 'J':
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > 3600 {
			return "", "Use +J <seconds> (1-3600)"
		}
		return strconv.Itoa(n), ""
	case 'W':
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > 3600 {
			return "", "Use +W <seconds> (1-3600)"
		}
		return strconv.Itoa(n), ""
	}
	return "", "Unknown mode"
}

func twoNumbers(arg string) (int, int, bool) {
	x, y, found := strings.Cut(arg, ":")
	if !found {
		return 0, 0, false
	}
	a, err1 := strconv.Atoi(x)
	b, err2 := strconv.Atoi(y)
	return a, b, err1 == nil && err2 == nil
}

// msgExempt reports whether u in ch skips the content modes (+c +S +C +T
// +E +B) and the message parts of +f: halfop and up, opers with flag g,
// and services.
func (s *Server) msgExempt(c *Client, ch *state.Channel, u *state.User) bool {
	if u.Service || (c != nil && c.can('g')) {
		return true
	}
	mem := ch.Member(u)
	return mem != nil && mem.AtLeast(state.RankHalfop)
}

// channelText checks a PRIVMSG or NOTICE to ch against the content modes
// and the flood guard. It returns the text to send (+S strips colours),
// why it is refused ("" = not refused), and whether to drop it quietly
// (a flood kick already dealt with the sender).
func (s *Server) channelText(c *Client, ch *state.Channel, verb, text string) (string, string, bool) {
	u := c.user
	if s.msgExempt(c, ch, u) {
		return text, "", false
	}
	ctcp := len(text) > 1 && text[0] == '\x01'
	action := ctcp && strings.HasPrefix(text, "\x01ACTION")
	colourOK := ch.Bypasses(u, "color")
	switch {
	case verb == "NOTICE" && ch.HasMode('T') && !ch.Bypasses(u, "notice"):
		return "", "NOTICEs are not permitted in this channel", false
	case verb == "NOTICE" && ch.Stops(u, state.StopNotice):
		return "", "You may not send NOTICEs to this channel (you're banned from it)", false
	case ctcp && !action && ch.HasMode('C'):
		return "", "CTCPs are not permitted in this channel", false
	case ctcp && !action && ch.Stops(u, state.StopCTCP):
		return "", "You may not send CTCPs to this channel (you're banned from it)", false
	case ch.HasMode('c') && hasColour(text) && !colourOK:
		return "", "Color is not permitted in this channel", false
	case hasColour(text) && ch.Stops(u, state.StopColor):
		return "", "You may not send colours to this channel (you're banned from it)", false
	}
	if (ch.HasMode('S') && !colourOK) || ch.Stops(u, state.StripColor) {
		text = stripColour(text)
	}
	if ch.HasMode('G') && !ch.Bypasses(u, "censor") {
		text = censor(text, s.cfg.Censor.Words, s.cfg.CensorReplace())
	}
	out, blocked := ch.TextBan(text, s.cfg.CensorReplace())
	if blocked {
		return "", "Message blocked by a text ban (~T) of this channel", false
	}
	text = out
	if p := ch.Param('B'); p != "" {
		minLen, pct, _ := twoNumbers(p)
		if capsOver(text, minLen, pct) {
			return "", fmt.Sprintf("Your message cannot be %d%% or more capital letters if it's %d or more letters long (+B)", pct, minLen), false
		}
	}
	now := time.Now()
	fl := s.chanFlood(ch, true)
	uf := fl.user(u.UID)
	if p := ch.Param('E'); p != "" {
		lines, secs, _ := twoNumbers(p)
		if uf.repeat(&uf.eLine, &uf.eCount, &uf.eStart, text, secs, now) >= lines {
			return "", "Your message repeats what you sent before (+E)", false
		}
	}
	if ch.FloodExempt(u) {
		return text, "", false // +e ~F: the +f limits don't count them
	}
	rules := s.floodRules(ch)
	if ctcp && !action {
		s.floodCount(ch, fl, 'c', rules, now)
	}
	s.floodCount(ch, fl, 'm', rules, now)
	if r, ok := rules['t']; ok {
		if uf.text.hit(r, now) {
			s.floodKick(ch, u, r, "Flooding (limit is "+strconv.Itoa(r.limit)+" lines per "+strconv.Itoa(r.secs)+" seconds)")
			return "", "", true
		}
	}
	if r, ok := rules['r']; ok {
		if uf.repeat(&uf.rLine, &uf.rCount, &uf.rStart, text, r.secs, now) > r.limit {
			s.floodKick(ch, u, r, "Flooding (Your last message is too similar to previous ones)")
			return "", "", true
		}
	}
	return text, "", false
}

// hasColour reports mIRC colour codes (^C or the hex ^D).
func hasColour(text string) bool { return strings.ContainsAny(text, "\x03\x04") }

// stripColour removes colour codes and their numbers, like UnrealIRCd +S.
func stripColour(text string) string {
	if !hasColour(text) {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\x03':
			i = skipColour(text, i+1, isDigit, 2)
		case '\x04':
			i = skipColour(text, i+1, isHex, 6)
		default:
			b.WriteByte(text[i])
		}
	}
	return b.String()
}

// skipColour skips "fg[,bg]" after a colour code at i and returns the index
// of the last byte it ate.
func skipColour(t string, i int, ok func(byte) bool, n int) int {
	j := i
	for j < len(t) && j-i < n && ok(t[j]) {
		j++
	}
	if j > i && j+1 < len(t) && t[j] == ',' && ok(t[j+1]) {
		k := j + 1
		for k < len(t) && k-(j+1) < n && ok(t[k]) {
			k++
		}
		j = k
	}
	return j - 1
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isHex(b byte) bool   { return isDigit(b) || (b|0x20 >= 'a' && b|0x20 <= 'f') }

// capsOver reports whether text has at least minLen letters and pct% or
// more of them are capitals (InspIRCd anticaps).
func capsOver(text string, minLen, pct int) bool {
	letters, caps := 0, 0
	for _, r := range text {
		switch {
		case r >= 'A' && r <= 'Z':
			letters++
			caps++
		case r >= 'a' && r <= 'z':
			letters++
		}
	}
	return letters >= minLen && letters > 0 && caps*100 >= pct*letters
}

// ---- joins ----

// joinRefusal is why u can't join ch, as numeric and text, or "" when it
// may, checked in the order BeeIRCd always used. link reports whether +L
// may send u on instead (UnrealIRCd: +z, +R, bans, +i, +l and a wrong +k).
func (s *Server) joinRefusal(c *Client, ch *state.Channel, key string, uop bool) (code, text string, link bool) {
	u := c.user
	invited := ch.Invited[u.UID]
	switch {
	case ch.HasMode('O') && !c.isOper():
		return irc.ErrOperOnly, "Cannot join channel (+O)", false
	case ch.HasMode('z') && !u.TLS && !c.isOper():
		return irc.ErrSecureOnlyChan, "Cannot join channel (Secure connection is required)", true
	case ch.HasMode('i') && !invited && !uop && !ch.Matches('I', u):
		return irc.ErrInviteOnlyChan, "Cannot join channel (+i)", true
	case ch.HasMode('k') && key != ch.Key && !invited && !uop:
		return irc.ErrBadChannelKey, "Cannot join channel (+k)", true
	case ch.HasMode('l') && len(ch.Members) >= ch.Limit && !invited:
		return irc.ErrChannelIsFull, "Cannot join channel (+l)", true
	case ch.IsBanned(u) && !invited:
		return irc.ErrBannedFromChan, "Cannot join channel (+b)", true
	case ch.HasMode('R') && u.Account == "":
		return irc.ErrNeedReggedNick, "You need to identify to a registered nick to join that channel", true
	}
	if until, ok := s.rejoinBlock[rejoinKey(ch.Name, u.UID)]; ok && !invited && !uop {
		if left := time.Until(until); left > 0 {
			secs := int((left + time.Second - 1) / time.Second)
			return irc.ErrDelayRejoin, fmt.Sprintf("You must wait %d seconds after being kicked to rejoin (+J)", secs), false
		}
	}
	return "", "", false
}

// linkReason is the [Link] text for a refusal code.
func linkReason(code string) string {
	switch code {
	case irc.ErrChannelIsFull:
		return "has become full"
	case irc.ErrInviteOnlyChan:
		return "is invite only"
	case irc.ErrBannedFromChan:
		return "has you banned"
	case irc.ErrBadChannelKey:
		return "needs the right key"
	case irc.ErrNeedReggedNick:
		return "is for registered users"
	case irc.ErrSecureOnlyChan:
		return "is for secure (TLS) connections"
	}
	return "can't be joined"
}

func rejoinKey(channel, uid string) string { return irc.Fold(channel) + " " + uid }

// ---- delay join (+D) ----

// revealForModes shows hidden members who are about to get a status mode.
func (s *Server) revealForModes(e *state.ChannelMode) {
	ch := s.net.Channel(e.Channel)
	if ch == nil {
		return
	}
	for _, m := range e.Changes {
		if m.Add && state.RankForMode(m.Mode) != 0 && m.UID != "" {
			if mem := ch.Members[m.UID]; mem != nil && mem.Hidden {
				s.emit(&state.Reveal{UID: m.UID, Channel: ch.Name})
			}
		}
	}
}

// revealAll shows every hidden member (the channel lost +D).
func (s *Server) revealAll(name string) {
	ch := s.net.Channel(name)
	if ch == nil {
		return
	}
	var hidden []string
	for uid, m := range ch.Members {
		if m.Hidden {
			hidden = append(hidden, uid)
		}
	}
	for _, uid := range hidden {
		s.emit(&state.Reveal{UID: uid, Channel: ch.Name})
	}
}

// reveal shows u in ch when it is hidden there (it talks or sets a topic).
func (s *Server) reveal(u *state.User, ch *state.Channel) {
	if mem := ch.Member(u); mem != nil && mem.Hidden {
		s.emit(&state.Reveal{UID: u.UID, Channel: ch.Name})
	}
}

// seers are the members of ch who may see u there: everyone, unless +D or
// +u (auditorium) hides u.
func seers(ch *state.Channel, u *state.User) []*state.User {
	mem := ch.Member(u)
	if mem == nil {
		return members(ch)
	}
	out := make([]*state.User, 0, len(ch.Members))
	for _, m := range ch.Members {
		if ch.Sees(m.User, mem) {
			out = append(out, m.User)
		}
	}
	return out
}

// ---- auditorium (+u) ----

// auditoriumBefore runs before a mode change: someone about to be opped
// in a +u channel joins, as far as the audience can tell.
func (s *Server) auditoriumBefore(e *state.ChannelMode) {
	ch := s.net.Channel(e.Channel)
	if ch == nil || !ch.HasMode('u') {
		return
	}
	for _, m := range e.Changes {
		mem := ch.Members[m.UID]
		if !m.Add || m.Mode != 'o' || mem == nil || mem.Hidden || mem.AtLeast(state.RankOp) {
			continue
		}
		join := s.out(mem.User, "JOIN", ch.Name)
		join.extParams = []string{ch.Name, accountOrStar(mem.User), mem.User.Realname}
		for _, other := range ch.Members {
			if other != mem && !other.AtLeast(state.RankOp) {
				s.deliverTo(other.User, join)
			}
		}
	}
}

// auditoriumAfter runs after a mode change. Whoever became or stopped
// being an op gets the list of names again, because what they may see
// changed; an op who stepped down leaves, as far as the audience can
// tell. Setting or taking +u gives everyone a new list.
func (s *Server) auditoriumAfter(e *state.ChannelMode) {
	ch := s.net.Channel(e.Channel)
	if ch == nil {
		return
	}
	names := func(u *state.User) {
		if c := s.clients[u.UID]; c != nil {
			s.sendNames(c, ch)
		}
	}
	for _, m := range e.Changes {
		if m.Mode == 'u' {
			for _, mem := range ch.Members {
				if !mem.AtLeast(state.RankOp) {
					names(mem.User)
				}
			}
			return
		}
	}
	if !ch.HasMode('u') {
		return
	}
	for _, m := range e.Changes {
		mem := ch.Members[m.UID]
		if m.Mode != 'o' || mem == nil || mem.Hidden {
			continue
		}
		if !m.Add && !mem.AtLeast(state.RankOp) {
			part := s.out(mem.User, "PART", ch.Name)
			for _, other := range ch.Members {
				if other != mem && !other.AtLeast(state.RankOp) {
					s.deliverTo(other.User, part)
				}
			}
		}
		names(mem.User)
	}
}

// ---- secure channel (+Z) ----

// syncSecure sets +Z on a +z channel when everyone in it is on TLS, and
// takes it off when not (UnrealIRCd issecure).
func (s *Server) syncSecure(name string) {
	ch := s.net.Channel(name)
	if ch == nil {
		return
	}
	want := ch.HasMode('z')
	if want {
		for _, m := range ch.Members {
			if !m.User.TLS && !m.User.Service {
				want = false
				break
			}
		}
	}
	if want != ch.HasMode('Z') {
		s.emit(&state.ChannelMode{Channel: ch.Name, By: s.cfg.Server.Name, At: time.Now(),
			Changes: []state.ModeChange{{Add: want, Mode: 'Z'}}})
	}
}

// ---- flood guard (+f / +F) ----

// floodRule is one part of +f: more than limit events in secs seconds
// sets mode action (or kicks, for t and r) for mins minutes (0 = stays).
type floodRule struct {
	limit, secs int
	action      byte
	mins        int
}

// floodSet is a parsed +f value.
type floodSet struct {
	rules map[byte]floodRule
	secs  int
}

// floodTypes are the +f kinds in the order they are shown, with the
// default action and the other actions allowed (UnrealIRCd 6 floodtypes;
// 0 = kick).
var floodTypes = []struct {
	t       byte
	name    string
	def     byte
	allowed string
}{
	{'c', "CTCPflood", 'C', "CmM"},
	{'j', "joinflood", 'i', "iR"},
	{'k', "knockflood", 'K', "K"},
	{'m', "msg/noticeflood", 'm', "mM"},
	{'n', "nickflood", 'N', "N"},
	{'t', "msg/noticeflood", 0, "b"},
	{'r', "repeating", 0, "b"},
}

func floodType(t byte) int {
	for i, ft := range floodTypes {
		if ft.t == t {
			return i
		}
	}
	return -1
}

// parseFlood reads "[5j#R10,10m]:15". profile is true for the built-in +F
// profiles (they may not hold t or r, like UnrealIRCd).
func parseFlood(arg string, profile bool) (floodSet, string) {
	const usage = "Use +f [<number><type>{#<action>{<minutes>}},...]:<seconds>, like +f [10j#R10,40m]:15 (types c j k m n t r)"
	fs := floodSet{rules: map[byte]floodRule{}}
	if !strings.HasPrefix(arg, "[") {
		return fs, usage
	}
	body, secStr, found := strings.Cut(arg[1:], "]:")
	if !found {
		return fs, usage
	}
	secs, err := strconv.Atoi(secStr)
	if err != nil || secs < 1 || secs > 999 {
		return fs, "The seconds after ]: must be 1-999"
	}
	fs.secs = secs
	for _, part := range strings.Split(body, ",") {
		i := 0
		for i < len(part) && isDigit(part[i]) {
			i++
		}
		if i == 0 || i == len(part) {
			return fs, usage
		}
		limit, _ := strconv.Atoi(part[:i])
		t := part[i]
		ti := floodType(t)
		if ti < 0 || limit < 1 || limit > 999 {
			return fs, usage
		}
		if profile && (t == 't' || t == 'r') {
			return fs, "Flood profiles can't hold t or r"
		}
		r := floodRule{limit: limit, secs: secs, action: floodTypes[ti].def}
		rest := part[i+1:]
		if rest != "" {
			if rest[0] != '#' || len(rest) < 2 || strings.IndexByte(floodTypes[ti].allowed, rest[1]) < 0 {
				return fs, fmt.Sprintf("Type %c can take the actions: %s", t, floodTypes[ti].allowed)
			}
			r.action = rest[1]
			if len(rest) > 2 {
				mins, err := strconv.Atoi(rest[2:])
				if err != nil || mins < 0 || mins > 60 {
					return fs, "The minutes after an action must be 0-60"
				}
				r.mins = mins
			}
		}
		fs.rules[t] = r
	}
	if len(fs.rules) == 0 {
		return fs, usage
	}
	return fs, ""
}

// String writes fs back in a fixed order.
func (fs floodSet) String() string {
	var parts []string
	for _, ft := range floodTypes {
		r, ok := fs.rules[ft.t]
		if !ok {
			continue
		}
		p := strconv.Itoa(r.limit) + string(ft.t)
		if r.action != ft.def {
			p += "#" + string(r.action)
		}
		if r.mins > 0 {
			if r.action == ft.def {
				p += "#" + string(r.action)
			}
			p += strconv.Itoa(r.mins)
		}
		parts = append(parts, p)
	}
	return "[" + strings.Join(parts, ",") + "]:" + strconv.Itoa(fs.secs)
}

// floodSetFor parses (and caches) a +f value or a profile.
func (s *Server) floodSetFor(val string, profile bool) floodSet {
	if fs, ok := s.floodCache[val]; ok {
		return fs
	}
	fs, _ := parseFlood(val, profile)
	if len(s.floodCache) > 1000 {
		clear(s.floodCache)
	}
	s.floodCache[val] = fs
	return fs
}

// floodRules is what guards ch: its +F profile (or the server default)
// with +f on top, kind by kind.
func (s *Server) floodRules(ch *state.Channel) map[byte]floodRule {
	prof := ch.Param('F')
	if prof == "" {
		prof = s.cfg.Channels.FloodProfile
	}
	f := ch.Param('f')
	if f == "" {
		if v := config.FloodProfiles[prof]; v != "" {
			return s.floodSetFor(v, true).rules
		}
		return nil
	}
	own := s.floodSetFor(f, false).rules
	v := config.FloodProfiles[prof]
	if v == "" {
		return own
	}
	key := "merged " + f + " " + prof // the merged set is cached too
	if fs, ok := s.floodCache[key]; ok {
		return fs.rules
	}
	out := map[byte]floodRule{}
	for t, r := range s.floodSetFor(v, true).rules {
		out[t] = r
	}
	for t, r := range own {
		out[t] = r
	}
	s.floodCache[key] = floodSet{rules: out}
	return out
}

// counter counts events in a window.
type counter struct {
	n     int
	start time.Time
}

// hit counts one event and reports whether it went over r's limit (the
// count starts again then).
func (k *counter) hit(r floodRule, now time.Time) bool {
	if now.Sub(k.start) > time.Duration(r.secs)*time.Second {
		k.n, k.start = 0, now
	}
	k.n++
	if k.n > r.limit {
		k.n, k.start = 0, now
		return true
	}
	return false
}

// chanFloodState is one channel's flood counters. It only exists while
// something is being counted there.
type chanFloodState struct {
	kinds [7]counter // by floodType index
	users map[string]*userFlood
	last  time.Time
}

type userFlood struct {
	text   counter
	rLine  string
	rCount int
	rStart time.Time
	eLine  string
	eCount int
	eStart time.Time
	last   time.Time
}

func (f *chanFloodState) user(uid string) *userFlood {
	uf := f.users[uid]
	if uf == nil {
		if f.users == nil {
			f.users = make(map[string]*userFlood)
		}
		uf = &userFlood{}
		f.users[uid] = uf
	}
	uf.last = time.Now()
	return uf
}

// repeat counts how often text came in a row within secs and returns it.
func (uf *userFlood) repeat(line *string, n *int, start *time.Time, text string, secs int, now time.Time) int {
	if text != *line || now.Sub(*start) > time.Duration(secs)*time.Second {
		*line, *n, *start = text, 0, now
	}
	*n++
	return *n
}

func (s *Server) chanFlood(ch *state.Channel, make_ bool) *chanFloodState {
	key := irc.Fold(ch.Name)
	f := s.floods[key]
	if f == nil && make_ {
		f = &chanFloodState{}
		s.floods[key] = f
	}
	if f != nil {
		f.last = time.Now()
	}
	return f
}

// floodCount counts one event of kind t in ch and acts when it floods.
func (s *Server) floodCount(ch *state.Channel, f *chanFloodState, t byte, rules map[byte]floodRule, now time.Time) {
	r, ok := rules[t]
	if !ok {
		return
	}
	if f == nil {
		f = s.chanFlood(ch, true)
	}
	i := floodType(t)
	if !f.kinds[i].hit(r, now) {
		return
	}
	if ch.HasMode(r.action) {
		return
	}
	s.noticeOps(ch, fmt.Sprintf("*** Channel %s detected (limit is %d per %d seconds), setting mode +%c", floodTypes[i].name, r.limit, r.secs, r.action))
	s.emit(&state.ChannelMode{Channel: ch.Name, By: s.cfg.Server.Name, At: now,
		Changes: []state.ModeChange{{Add: true, Mode: r.action}}})
	if r.mins > 0 {
		s.floodUnsets = append(s.floodUnsets, floodUnset{ch.Name, r.action, now.Add(time.Duration(r.mins) * time.Minute)})
	}
}

// floodEvent counts a join, nick change or knock by c's user in ch.
func (s *Server) floodEvent(c *Client, ch *state.Channel, t byte) {
	if c == nil || c.user.Service || c.can('g') {
		return
	}
	if t == 'j' && time.Since(s.created) < s.floodBoot {
		return
	}
	if t == 'n' {
		if mem := ch.Member(c.user); mem != nil && mem.AtLeast(state.RankHalfop) {
			return
		}
	}
	rules := s.floodRules(ch)
	if _, ok := rules[t]; !ok {
		return
	}
	s.floodCount(ch, nil, t, rules, time.Now())
}

// floodKick kicks u from ch for a t or r flood, banning it too with #b.
func (s *Server) floodKick(ch *state.Channel, u *state.User, r floodRule, reason string) {
	now := time.Now()
	if r.action == 'b' {
		mask := "*!*@" + u.Host
		if r.mins > 0 {
			mask = "~t:" + strconv.Itoa(r.mins) + ":" + mask
		}
		s.emit(&state.ChannelMode{Channel: ch.Name, By: s.cfg.Server.Name, At: now,
			Changes: []state.ModeChange{{Add: true, Mode: 'b', Arg: mask}}})
	}
	s.emit(&state.Kick{UID: u.UID, Channel: ch.Name, Reason: reason})
}

// floodUnset is a mode the flood guard set that lifts at until.
type floodUnset struct {
	channel string
	mode    byte
	until   time.Time
}

// floodTick lifts flood modes whose time is up and forgets idle counters.
func (s *Server) floodTick(now time.Time) {
	keep := s.floodUnsets[:0]
	var due []floodUnset
	for _, f := range s.floodUnsets {
		if now.Before(f.until) {
			keep = append(keep, f)
		} else {
			due = append(due, f)
		}
	}
	s.floodUnsets = keep
	for _, f := range due {
		if ch := s.net.Channel(f.channel); ch != nil && ch.HasMode(f.mode) {
			s.emit(&state.ChannelMode{Channel: ch.Name, By: s.cfg.Server.Name, At: now,
				Changes: []state.ModeChange{{Add: false, Mode: f.mode}}})
		}
	}
	if now.Sub(s.floodSwept) < time.Minute {
		return
	}
	s.floodSwept = now
	for key, f := range s.floods {
		if now.Sub(f.last) > 20*time.Minute || s.net.Channel(key) == nil {
			delete(s.floods, key)
			continue
		}
		for uid, uf := range f.users {
			if now.Sub(uf.last) > 20*time.Minute || s.net.UserByUID(uid) == nil {
				delete(f.users, uid)
			}
		}
	}
	for k, until := range s.rejoinBlock {
		if now.After(until) {
			delete(s.rejoinBlock, k)
		}
	}
}

// noticeOps sends a server notice to the halfops and up of ch.
func (s *Server) noticeOps(ch *state.Channel, text string) {
	o := s.outFrom("", "NOTICE", "@"+ch.Name, text).text()
	for _, m := range ch.Members {
		if m.AtLeast(state.RankHalfop) {
			s.deliverTo(m.User, o)
		}
	}
}

// ---- emit hooks ----

// beforeModeEvent runs before ev is applied: reveals for +D, and which
// +z channels to look at afterwards.
func (s *Server) beforeModeEvent(ev state.Event) (secure []string) {
	switch e := ev.(type) {
	case *state.ChannelMode:
		s.revealForModes(e)
		s.auditoriumBefore(e)
		for _, m := range e.Changes {
			if m.Mode == 'z' {
				return []string{e.Channel}
			}
		}
	case *state.UserQuit:
		if u := s.net.UserByUID(e.UID); u != nil {
			for _, ch := range u.Channels {
				if ch.HasMode('z') {
					secure = append(secure, ch.Name)
				}
			}
		}
	case *state.Join:
		return []string{e.Channel}
	case *state.Part:
		return []string{e.Channel}
	case *state.Kick:
		return []string{e.Channel}
	}
	return secure
}

// afterModeEvent runs after ev was applied and delivered.
func (s *Server) afterModeEvent(ev state.Event, secure []string) {
	switch e := ev.(type) {
	case *state.ChannelMode:
		for _, m := range e.Changes {
			if m.Mode == 'D' && !m.Add {
				s.revealAll(e.Channel)
			}
		}
		s.auditoriumAfter(e)
	case *state.Kick:
		if ch := s.net.Channel(e.Channel); ch != nil {
			if n, err := strconv.Atoi(ch.Param('J')); err == nil && n > 0 {
				s.rejoinBlock[rejoinKey(ch.Name, e.UID)] = time.Now().Add(time.Duration(n) * time.Second)
			}
		}
	}
	for _, name := range secure {
		if ch := s.net.Channel(name); ch != nil && (ch.HasMode('z') || ch.HasMode('Z')) {
			s.syncSecure(name)
		}
	}
}

// ---- HELPOP CHMODES ----

// chmodesHelp is the channel mode table, like UnrealIRCd's
// /helpop chmodes. %s lines with ranks only show on ~&@%+ servers.
var chmodesHelp = []string{
	"***** Channel modes *****",
	"Status (who may set them in brackets):",
	"~q owner (~)       &a admin (~)        @o op (@)",
	"%h halfop (@)      +v voice (%)",
	"Lists:",
	" b <mask>   ban (and extbans: HELP EXTBANS)  e <mask>   ban exception",
	" I <mask>   invite exception",
	"With a value (ops):",
	" k <key>    key needed to join                l <n>      at most n people",
	" f [..]:<s> flood guard, like +f [10j#R10,40m#M10,5n#N15]:15",
	"            j joins, m messages, c CTCPs, n nick changes, k knocks:",
	"            sets #<mode><minutes>; t lines and r repeats per person: kick",
	"            (#b kick + ban)",
	" F <name>   flood profile: very-strict strict normal relaxed very-relaxed off",
	" L <#chan>  send people who can't get in (+l +i +k +b +R +z) to #chan",
	" E <n>:<s>  block the same line sent n times in s seconds",
	" B <len>:<pct> block lines of len+ letters with pct% capitals",
	" J <s>      no rejoin for s seconds after a kick",
	" W <s>      newcomers wait s seconds before they can talk",
	" H <n>:<t>  keep history: the last n lines, up to t old (+H 50:1d)",
	"On or off (ops; i m n t for halfops too):",
	" i invite only     m moderated        n no outside messages",
	" t topic by ops    p private          s secret",
	" R registered only M registered to talk c no colours",
	" S strip colours   C no CTCPs         T no NOTICEs",
	" N no nick changes K no KNOCK         V no INVITE",
	" Q no KICK         z TLS only         D delay join (hidden until they talk)",
	" G hide the words in [censor] of beeircd.conf (they become <censored>)",
	" U what +m or a ban stops is shown to the ops instead of refused",
	" u auditorium: only the ops are seen in the list of names, and only the ops see who joins and leaves",
	"Set by others:",
	" O opers only, P permanent (opers)    r registered (ChanServ)",
	" Z everyone is on TLS (the server, with +z)",
	"Halfops and up, and opers with flag g, skip c S G C T E B and the message",
	"parts of +f. Channels without +F use the server's flood profile.",
}

var extbansHelp = []string{
	"***** Extbans (in +b, +e, +I) *****",
	"Written ~x:value. UnrealIRCd names (~account:) and InspIRCd names",
	"(~mute:, ~nonick:...) work too and become the short form.",
	"Who (in +b, +e or +I, alone or inside the ones below):",
	" ~a:<account>   logged in to account (~a:0 = not logged in)",
	" ~c:[+%@&~]#ch  is in #ch (with at least that status)",
	" ~r:<realname>  real name    ~S:<fingerprint>  TLS client certificate",
	" ~O:<class>     oper class   ~oper:<name>      oper login",
	" ~unauthed:<mask> not logged in   ~bot:<mask>  bot (+B)",
	" ~gateway:<name> web gateway  ~server:<name>   their server",
	" ~realmask:<nick!user@host+realname>",
	" ~C:<country>   country, like NL   ~A:<number>  network (ASN)",
	"What they may not do (in +b; in +e only that is allowed again):",
	" ~q:<mask> or ~m:<mask> talk         ~j:<mask> join (+b only)",
	" ~n:<mask> change nick               ~p:<mask> show a part message",
	" ~noctcp ~nonotice ~blockcolor ~stripcolor ~nokick ~blockinvite :<mask>",
	"Special:",
	" ~t:<minutes>:<ban>  lifts itself    ~f:#ch:<mask> send them to #ch (+b)",
	" ~T:block:<text> / ~T:censor:<word>  messages matching text (+b)",
	" ~m:<type>:<mask> skip external, censor, moderated, color or notice (+e)",
	" ~F:<mask> skip the +f flood guard (+e)",
	" ~i:#ch  use #ch's bans (+b) or invite exceptions (+I)",
	"A plain ban also stops talking and nick changes; voice skips both.",
	"Examples: +b ~q:~a:0   +e ~m:moderated:~a:Bee   +b ~T:block:*http*",
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

const (
	maxTargets     = 4
	maxModeParams  = 4
	maxListEntries = 100
)

func (s *Server) cmdJoin(c *Client, m irc.Message) {
	u := c.user
	if m.Params[0] == "0" {
		for _, ch := range s.net.Channels() {
			if ch.Member(u) != nil {
				s.partOne(u, ch, "Left all channels")
			}
		}
		return
	}
	names := strings.Split(m.Params[0], ",")
	keys := strings.Split(m.Param(1), ",")
	for i, name := range names {
		key := ""
		if i < len(keys) {
			key = keys[i]
		}
		s.joinOne(c, name, key)
	}
}

func (s *Server) joinOne(c *Client, name, key string) { s.joinVia(c, name, key, 0) }

// joinVia joins c to name; hops counts the +L channels it came through.
func (s *Server) joinVia(c *Client, name, key string, hops int) {
	u := c.user
	if !irc.ValidChannel(name, s.cfg.Limits.ChannelLen) {
		s.reply(c, irc.ErrBadChanName, name, "Illegal channel name")
		return
	}
	if f, ok := s.svc.Forbidden(store.ForbidChan, name); ok && !c.isOper() {
		s.reply(c, irc.ErrBadChanName, name, "Cannot join channel (forbidden by the network: "+f.Reason+")")
		return
	}
	ch := s.net.Channel(name)
	if ch != nil && ch.Member(u) != nil {
		return
	}
	if len(u.Channels) >= s.cfg.Limits.MaxChannels {
		s.reply(c, irc.ErrTooManyChannels, name, "You have joined too many channels")
		return
	}
	if ch != nil {
		uop := s.svc.JoinLevel(c.uid, ch.Name) >= store.LevelUOP // ChanServ UOP and up get past +i and +k
		if code, text, link := s.joinRefusal(c, ch, key, uop); code != "" {
			if to := ch.BanForward(u); code == irc.ErrBannedFromChan && to != "" && hops < maxLinkHops && irc.Fold(to) != irc.Fold(ch.Name) {
				s.reply(c, irc.ErrLinkChannel, ch.Name, to, "[Link] "+ch.Name+" has you banned, so you are automatically being transferred to "+to)
				s.joinVia(c, to, "", hops+1)
				return
			}
			if to := ch.Param('L'); link && to != "" && hops < maxLinkHops {
				s.reply(c, irc.ErrLinkChannel, ch.Name, to, "[Link] "+ch.Name+" "+linkReason(code)+", so you are automatically being transferred to the linked channel "+to)
				s.joinVia(c, to, "", hops+1)
				return
			}
			s.reply(c, code, ch.Name, text)
			return
		}
	}
	if ch == nil {
		if why := s.restrictedCreate(c); why != "" {
			s.reply(c, irc.ErrCannotDoCommand, "JOIN", why)
			return
		}
		if why := s.createRefused(c); why != "" {
			s.reply(c, irc.ErrCannotDoCommand, "JOIN", why)
			return
		}
	}
	ev := &state.Join{UID: u.UID, Channel: name, TS: time.Now().Unix()}
	if s.emit(ev) != nil {
		return
	}
	ch = s.net.Channel(name)
	if !ev.Created {
		s.floodEvent(c, ch, 'j')
		if ch = s.net.Channel(name); ch == nil || ch.Member(u) == nil {
			return
		}
	}
	if ch.Topic != "" {
		s.sendTopic(c, ch)
	}
	s.joinNames(c, ch)
	s.joinPlayback(c, ch)
}

func (s *Server) cmdPart(c *Client, m irc.Message) {
	reason := irc.Truncate(m.Param(1), s.cfg.Limits.KickLen)
	for _, name := range strings.Split(m.Params[0], ",") {
		ch := s.net.Channel(name)
		switch {
		case ch == nil:
			s.reply(c, irc.ErrNoSuchChannel, name, "No such channel")
		case ch.Member(c.user) == nil:
			s.reply(c, irc.ErrNotOnChannel, ch.Name, "You're not on that channel")
		default:
			r := s.partReason(c, ch, reason)
			if r != "" || reason == "" {
				r = s.staticPart(c, r) // a muted reason stays dropped
			}
			s.partOne(c.user, ch, r)
		}
	}
}

// staticPart is [messages] static_part: opers keep their own reason.
func (s *Server) staticPart(c *Client, reason string) string {
	if c.isOper() {
		return reason
	}
	return s.cfg.Messages.PartText(reason)
}

// partReason drops the part message of someone a ban keeps quiet (a ban,
// ~q, ~p), like UnrealIRCd: a part message is a way to talk.
func (s *Server) partReason(c *Client, ch *state.Channel, reason string) string {
	u := c.user
	if reason == "" || c.isOper() {
		return reason
	}
	if mem := ch.Member(u); mem != nil && mem.AtLeast(state.RankVoice) {
		return reason
	}
	if ch.IsMuted(u) || ch.Stops(u, state.StopPartMsg) {
		return ""
	}
	return reason
}

func (s *Server) partOne(u *state.User, ch *state.Channel, reason string) {
	s.emit(&state.Part{UID: u.UID, Channel: ch.Name, Reason: reason})
}

func (s *Server) cmdTopic(c *Client, m irc.Message) {
	u := c.user
	ch := s.net.Channel(m.Params[0])
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, m.Params[0], "No such channel")
		return
	}
	mem := ch.Member(u)
	if len(m.Params) < 2 {
		if mem == nil && ch.HasMode('s') {
			s.reply(c, irc.ErrNotOnChannel, ch.Name, "You're not on that channel")
			return
		}
		if ch.Topic == "" {
			s.reply(c, irc.RplNoTopic, ch.Name, "No topic is set")
			return
		}
		s.sendTopic(c, ch)
		return
	}
	switch {
	case mem == nil:
		s.reply(c, irc.ErrNotOnChannel, ch.Name, "You're not on that channel")
		return
	case ch.HasMode('t') && !mem.AtLeast(state.RankHalfop):
		s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You're not channel operator")
		return
	case s.svc.TopicLocked(c.uid, ch):
		s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "The topic is locked by ChanServ")
		return
	}
	topic := irc.Truncate(m.Params[1], s.cfg.Limits.TopicLen)
	if topic == ch.Topic {
		return
	}
	s.reveal(u, ch)
	s.emit(&state.Topic{Source: u.UID, Channel: ch.Name, Text: topic, By: u.Nick, At: time.Now()})
}

func (s *Server) sendTopic(c *Client, ch *state.Channel) {
	s.reply(c, irc.RplTopic, ch.Name, ch.Topic)
	s.replyBare(c, irc.RplTopicWhoTime, ch.Name, ch.TopicBy, strconv.FormatInt(ch.TopicAt.Unix(), 10))
}

func (s *Server) cmdNames(c *Client, m irc.Message) {
	if len(m.Params) == 0 {
		s.reply(c, irc.RplEndOfNames, "*", "End of /NAMES list.")
		return
	}
	for _, name := range strings.Split(m.Params[0], ",") {
		ch := s.net.Channel(name)
		if ch == nil || (ch.Member(c.user) == nil && (ch.HasMode('s') || ch.HasMode('p'))) {
			s.reply(c, irc.RplEndOfNames, name, "End of /NAMES list.")
			continue
		}
		s.sendNames(c, ch)
	}
}

// joinNames sends the names list a JOIN brings, unless the client asked
// for draft/no-implicit-names (it sends NAMES itself when it wants them).
func (s *Server) joinNames(c *Client, ch *state.Channel) {
	s.joinMark(c, ch.Name)
	if c.caps["draft/no-implicit-names"] {
		return
	}
	s.sendNames(c, ch)
}

// sendNames lists ch's members, as many per line as fit.
func (s *Server) sendNames(c *Client, ch *state.Channel) {
	kind := "="
	switch {
	case ch.HasMode('s'):
		kind = "@"
	case ch.HasMode('p'):
		kind = "*"
	}
	inside := ch.Member(c.user) != nil
	head := len(s.cfg.Server.Name) + len(c.target()) + len(ch.Name) + 16
	var names []string
	size := head
	flush := func() {
		if len(names) > 0 {
			s.reply(c, irc.RplNamReply, kind, ch.Name, strings.Join(names, " "))
			names, size = nil, head
		}
	}
	for _, mem := range ch.Members { // unsorted, like InspIRCd: sorting cost a lot on every JOIN
		if (!inside && mem.User.HasMode('i')) || !ch.Sees(c.user, mem) {
			continue
		}
		n := memberPrefix(c, mem) + mem.User.Nick
		if c.caps["userhost-in-names"] {
			n = memberPrefix(c, mem) + mem.User.Prefix()
		}
		if size+len(n)+1 > irc.MaxLine {
			flush()
		}
		names = append(names, n)
		size += len(n) + 1
	}
	flush()
	s.reply(c, irc.RplEndOfNames, ch.Name, "End of /NAMES list.")
}

func (s *Server) cmdList(c *Client, m irc.Message) {
	var chans []*state.Channel
	if len(m.Params) > 0 && m.Params[0] != "" {
		for _, name := range strings.Split(m.Params[0], ",") {
			if ch := s.net.Channel(name); ch != nil {
				chans = append(chans, ch)
			}
		}
	} else {
		chans = s.net.Channels()
	}
	s.reply(c, irc.RplListStart, "Channel", "Users  Name")
	for _, ch := range chans {
		if (ch.HasMode('s') || ch.HasMode('p')) && ch.Member(c.user) == nil && !c.can('h') {
			continue
		}
		modes, _ := ch.ModeString(false)
		s.reply(c, irc.RplList, ch.Name, strconv.Itoa(len(ch.Members)), "["+modes+"] "+ch.Topic)
	}
	s.reply(c, irc.RplListEnd, "End of /LIST")
}

// cmdKick takes "KICK #chan nick[,nick]" or RFC 2812 pairs
// "KICK #a,#b nick1,nick2" (one channel per nick).
func (s *Server) cmdKick(c *Client, m irc.Message) {
	chans := strings.Split(m.Params[0], ",")
	nicks := strings.Split(m.Params[1], ",")
	if len(nicks) > maxTargets {
		nicks = nicks[:maxTargets]
	}
	if len(chans) > 1 && len(chans) != len(nicks) {
		s.reply(c, irc.ErrNeedMoreParams, "KICK", "Not enough parameters")
		return
	}
	reason := irc.Truncate(m.Param(2), s.cfg.Limits.KickLen)
	if reason == "" {
		reason = c.user.Nick
	}
	if len(chans) == 1 {
		s.kick(c, chans[0], nicks, reason)
		return
	}
	for i, name := range chans {
		s.kick(c, name, nicks[i:i+1], reason)
	}
}

// kick removes nicks from the channel name on behalf of c.
func (s *Server) kick(c *Client, name string, nicks []string, reason string) {
	ch, mem := s.kickFrom(c, name, "KICK")
	if ch == nil {
		return
	}
	for _, nick := range nicks {
		t := s.kickTarget(c, ch, mem, nick, "KICK", "kick")
		if t == nil {
			continue
		}
		s.emit(&state.Kick{Source: c.user.UID, UID: t.UID, Channel: ch.Name, Reason: reason})
		if s.net.Channel(ch.Name) == nil {
			return // the last one left: the channel is gone
		}
	}
}

// kickFrom checks that c may kick people from the channel name (KICK and
// REMOVE); nil when not, with the reason sent.
func (s *Server) kickFrom(c *Client, name, cmd string) (*state.Channel, *state.Member) {
	u := c.user
	ch := s.net.Channel(name)
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, name, "No such channel")
		return nil, nil
	}
	mem := ch.Member(u)
	switch {
	case mem == nil:
		s.reply(c, irc.ErrNotOnChannel, ch.Name, "You're not on that channel")
	case !mem.AtLeast(state.RankHalfop):
		s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You're not channel operator")
	case ch.HasMode('Q') && !c.isOper():
		s.reply(c, irc.ErrCannotDoCommand, cmd, "channel is +Q")
	case !c.isOper() && ch.Stops(u, state.StopKick):
		s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You may not kick people in this channel (you're banned from it)")
	default:
		return ch, mem
	}
	return nil, nil
}

// kickTarget finds nick in ch and checks that c (member mem) may kick
// them; verb is "kick" or "remove" for the answers.
func (s *Server) kickTarget(c *Client, ch *state.Channel, mem *state.Member, nick, cmd, verb string) *state.User {
	u := c.user
	t := s.userByUIDOrNick(nick)
	if t == nil {
		s.reply(c, irc.ErrNoSuchNick, nick, "No such nick/channel")
		return nil
	}
	tm := ch.Member(t)
	switch {
	case tm == nil:
		s.reply(c, irc.ErrUserNotInChannel, t.Nick, ch.Name, "They aren't on that channel")
	case t.Service:
		s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You can't "+verb+" "+t.Nick+": it is a network service")
	case t.HasMode('q') && t != u && !c.can('a'):
		s.reply(c, irc.ErrCannotDoCommand, cmd, "user is unkickable (user mode +q)")
	case t != u && !canKick(mem, tm):
		s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You can't "+verb+" "+t.Nick+": their channel status protects them")
	default:
		return t
	}
	return nil
}

func (s *Server) cmdInvite(c *Client, m irc.Message) {
	u := c.user
	t := s.net.UserByNick(m.Params[0])
	if t == nil {
		s.reply(c, irc.ErrNoSuchNick, m.Params[0], "No such nick/channel")
		return
	}
	name := m.Params[1]
	if !irc.ValidChannel(name, s.cfg.Limits.ChannelLen) {
		s.reply(c, irc.ErrNoSuchChannel, name, "No such channel")
		return
	}
	if ch := s.net.Channel(name); ch != nil {
		mem := ch.Member(u)
		switch {
		case mem == nil:
			s.reply(c, irc.ErrNotOnChannel, ch.Name, "You're not on that channel")
			return
		case ch.HasMode('V') && !c.isOper():
			s.reply(c, irc.ErrNoInvite, "Cannot invite (+V) at channel "+ch.Name)
			return
		case !c.isOper() && ch.Stops(u, state.StopInvite):
			s.reply(c, irc.ErrNoInvite, "Cannot invite at channel "+ch.Name+" (you're banned from inviting)")
			return
		case ch.HasMode('i') && !mem.AtLeast(state.RankHalfop):
			s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You're not channel operator")
			return
		case ch.Member(t) != nil:
			s.reply(c, irc.ErrUserOnChannel, t.Nick, ch.Name, "is already on channel")
			return
		}
		name = ch.Name
	}
	s.replyBare(c, irc.RplInviting, t.Nick, name)
	if t.Away != "" {
		s.reply(c, irc.RplAway, t.Nick, t.Away)
	}
	if s.silenced(t, u) {
		return // SILENCE: the invite is dropped quietly
	}
	s.emit(&state.Invite{Source: u.UID, UID: t.UID, Channel: name})
}

// canKick follows UnrealIRCd: halfops kick only people below halfop, ops
// kick anyone below admin, and only owners kick admins and owners.
func canKick(kicker, target *state.Member) bool {
	switch {
	case target.AtLeast(state.RankAdmin):
		return kicker.AtLeast(state.RankOwner)
	case kicker.AtLeast(state.RankOp):
		return true
	case kicker.AtLeast(state.RankHalfop):
		return !target.AtLeast(state.RankHalfop)
	}
	return false
}

// memberPrefix is "@+" for multi-prefix clients, else the highest only.
func memberPrefix(c *Client, m *state.Member) string {
	if c.caps["multi-prefix"] {
		return m.AllPrefixes()
	}
	return m.Prefix()
}

func accountOrStar(u *state.User) string {
	if u.Account == "" {
		return "*"
	}
	return u.Account
}

package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/store"
)

// Hive Chat h2: the Chat tab of the Hive Panel shows BeeRoom ([web]
// chat_url), signed in as the person. The panel asks for a one-time key;
// BeeRoom sends it as the SASL PLAIN password. A key works once, for its
// own account, within chatKeyLife. Only the server loop touches the keys.

const (
	chatKeyLife   = time.Minute
	chatKeyPrefix = "hive-"
	chatKeysMax   = 1000 // keys waiting at once; the oldest go first
)

type chatKey struct {
	account int64
	until   time.Time
}

// newChatKey makes a one-time key for account a.
func (s *Server) newChatKey(a *store.Account, now time.Time) string {
	if s.chatKeys == nil {
		s.chatKeys = map[string]chatKey{}
	}
	for k, v := range s.chatKeys {
		if now.After(v.until) {
			delete(s.chatKeys, k)
		}
	}
	for len(s.chatKeys) >= chatKeysMax {
		var oldest string
		var at time.Time
		for k, v := range s.chatKeys {
			if oldest == "" || v.until.Before(at) {
				oldest, at = k, v.until
			}
		}
		delete(s.chatKeys, oldest)
	}
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	key := chatKeyPrefix + hex.EncodeToString(raw[:])
	s.chatKeys[key] = chatKey{account: a.ID, until: now.Add(chatKeyLife)}
	return key
}

// useChatKey reports whether pw is a live one-time key for account a, and
// spends it. A key that doesn't fit a is spent too: it was shown to the
// wrong account, so it is never tried again.
func (s *Server) useChatKey(a *store.Account, pw string, now time.Time) bool {
	if !strings.HasPrefix(pw, chatKeyPrefix) || s.chatKeys == nil {
		return false
	}
	var found string
	for k := range s.chatKeys {
		if subtle.ConstantTimeCompare([]byte(k), []byte(pw)) == 1 {
			found = k
		}
	}
	if found == "" {
		return false
	}
	ck := s.chatKeys[found]
	delete(s.chatKeys, found)
	return ck.account == a.ID && !now.After(ck.until)
}

// panelChatKey is the Chat tab's sign-in for po (members and opers).
func (s *Server) panelChatKey(po *control.PanelOper) *control.Response {
	if s.cfg.Web.ChatURL == "" {
		return &control.Response{Error: "The Chat tab is off ([web] chat_url is empty)."}
	}
	a, err := s.store.AccountByNick(po.Account)
	if err != nil || a == nil {
		return &control.Response{Error: "Your account no longer exists.", Denied: "signin"}
	}
	key := s.newChatKey(a, time.Now())
	if key == "" {
		return &control.Response{Error: "Could not make a sign-in key. Please try again."}
	}
	return &control.Response{Chat: &control.ChatKey{URL: s.cfg.Web.ChatURL, Account: a.Name, Key: key}}
}

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fhazal/beeircd/internal/gate"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// maxInput is the longest line we read: 8191 bytes of tags plus 512.
const maxInput = 8191 + 512

var errTooLong = errors.New("line too long")

// Client is one connection. Fields without a comment belong to the loop.
type Client struct {
	s     *Server
	conn  net.Conn
	uid   string
	dirty bool        // has queued lines its writer hasn't been woken for (see Server.flushWrites)
	user  *state.User // set once registered

	nick, ident, realname string // before registration
	host, ip              string
	tls                   bool
	registered            bool
	unregCounted          bool        // counted in Server.throttle as logging in
	noLag                 atomic.Bool // opers: readLoop skips flood slowdown
	capBusy               bool        // CAP negotiation not finished
	hostDone              bool
	dnsblBusy             bool         // a DNSBL lookup is running
	dnsblListed           *dnsblResult // a DNSBL hit, acted on once NICK and USER are in
	lookupGen             int          // bumped by WEBIRC: DNS/DNSBL answers for the old IP are dropped
	websocket             bool         // came in on a WebSocket port
	port                  int          // the port of ours they connected to
	webirc                string       // the [[webirc]] gateway this person came through, "" = none
	webircBusy            bool         // a hashed WEBIRC password is being checked
	tempShun              bool         // a spam filter shunned this connection (until it reconnects)
	shunLogged            bool         // a SHUN hit went to the services log once
	closed                bool
	caps                  map[string]bool      // IRCv3 capabilities this client asked for
	preAway               string               // AWAY sent before registration (draft/pre-away)
	mlIn                  *mlIn                // the draft/multiline batch being sent
	marks                 map[string]time.Time // read markers without an account (draft/read-marker)
	capture               *[]string            // lines held back for labeled-response

	// SASL and oper state (services keep their own record per user).
	pwBusy      bool     // a SASL or /oper password check is running
	heldLines   []string // lines that came in while a password check ran (O1)
	saslMech    string   // SASL mechanism in progress
	saslBuf     strings.Builder
	saslBusy    bool
	saslSeq     int            // counts relayed logins, so an old timeout is ignored
	adminFrom   string         // stand-in running AdminServ for an admin on that server
	operRelay   *operRelay     // a /oper sent to the services server, waiting (link_oper.go)
	operVia     *linkConn      // opered by the services server behind this link (its changes apply)
	operLookVia *linkConn      // leaf admin: asked this link for their WHOIS look
	saslAccount *store.Account // SASL done before registration finished

	// Soft bans and the login prompt (authprompt.go).
	authHeld    bool              // held at connect until /AUTH (or SASL) logs them in
	authUntil   time.Time         // when the hold runs out
	authReason  string            // the soft ban's reason, shown when it runs out
	authRelay   string            // leaf: the /AUTH login waiting for the services server
	authCmd     bool              // the login running is /AUTH (no SASL 903 for it)
	softReason  string            // a soft-reject DNSBL hit: only logged-in people pass
	certfp      string            // SHA-256 of the TLS client certificate, "" = none
	sessionLate bool              // over its IP's session limit at connect: check again with the hostname
	monitor     map[string]string // MONITOR list: folded nick -> nick as given
	watch       map[string]string // WATCH list, like monitor (watch.go)
	accept      map[string]bool   // ACCEPT list for user mode +g: UIDs (callerid.go)
	// greetWait holds the connect notices until the first line came, so a
	// web browser gets a clean HTTP answer ([server] web_redirect).
	greetWait   bool
	greetHeld   []string
	calleridAt  map[string]time.Time
	dccAllow    map[string]bool // DCCALLOW list: UIDs (dcc.go)
	dccWarned   bool            // told once what DCCALLOW is for
	amsgText    string          // [blockamsg]: the last channel text, where it went and when
	amsgTarget  string
	amsgAt      time.Time
	nickLocked  bool        // NICKLOCK: may not change nick
	identBusy   bool        // an ident lookup is running (ident.go)
	identAnswer string      // the username their identd gave
	silence     []string    // SILENCE masks (nick!ident@host)
	knocks      []time.Time // recent KNOCKs, for the knock flood limit
	operFlags   string      // oper flags like "abcghks", "" when not an oper
	operTitle   string
	operClass   string    // oper class in use ("" = flags only)
	operSwhois  []string  // extra WHOIS lines (320) while opered
	operVhost   string    // host shown because of the oper entry
	operAccount int64     // the oper entry (account ID) c opered with
	operReach   string    // store.ReachNetwork when c's admin powers count on other servers too
	snomask     string    // server notice letters (snomask.go), "" = none set
	confirm     string    // confirms AdminServ RESTART and DIE
	confirmTill time.Time // confirm is valid until then

	floodBurst, floodRate int // read by readLoop, fixed at connect

	connectedAt time.Time
	lastRecv    time.Time
	lastMsg     time.Time // last PRIVMSG/NOTICE, for WHOIS idle
	pingSent    time.Time
	cookie      string // the word of the first PING ([server] ping_cookie)
	cookieOK    bool   // they answered it

	// The send queue is shared with the writer goroutine.
	mu      sync.Mutex
	queue   []string
	queued  int
	closing bool
	notify  chan struct{}
	over    bool
	// Hand-over to the next server process (handover.go). handoff stops
	// the writer where it is: it leaves the queue alone and puts what a
	// started write didn't get out in outRest. A writer that ended on a
	// write error sets writeErr.
	handoff  bool
	outRest  []byte
	writeErr bool

	// frozen stops the reader between two lines. What it had read from
	// the connection but not handed to the loop is in inRest once
	// readDone is closed (inSkip: that is the rest of a line that was too
	// long, to be dropped); inFrozen tells that stop from one for an
	// error. floodAhead is how far the flood clock ran ahead.
	frozen     atomic.Bool
	readDone   chan struct{} // closed when readLoop returned
	writeDone  chan struct{} // closed when writeLoop returned
	inRest     []byte
	inSkip     bool
	inFrozen   bool
	floodAhead time.Duration
	// What the last server process left for this reader to start with.
	in0    []byte
	ahead0 time.Duration
}

func (s *Server) newClient(conn net.Conn, isTLS bool) {
	now := time.Now()
	ip := remoteIP(conn)
	_, ws := conn.(*wsConn)
	certfp := ""
	if gc, ok := conn.(*gate.Conn); ok { // TLS and WebSocket were done in the gate
		ws, certfp = gc.Info.WebSocket, gc.Info.CertFP
	}
	port := 0
	if a, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		port = a.Port
	}
	c := &Client{
		websocket:   ws,
		port:        port,
		s:           s,
		conn:        conn,
		uid:         s.net.NextUID(),
		ip:          ip,
		host:        irc.DisplayIP(ip),
		tls:         isTLS,
		certfp:      certfp,
		connectedAt: now,
		lastRecv:    now,
		lastMsg:     now,
		notify:      make(chan struct{}, 1),
		readDone:    make(chan struct{}),
		writeDone:   make(chan struct{}),
		caps:        make(map[string]bool),
		floodBurst:  s.cfg.Limits.FloodBurst,
		floodRate:   s.cfg.Limits.FloodRate,
		greetWait:   s.cfg.Server.WebRedirect != "" && !ws,
	}
	if s.hand.started {
		// Too late for this server: it is handing its clients over (only
		// without the gate, which holds new clients back itself).
		conn.Close()
		return
	}
	s.clients[c.uid] = c
	s.perIP[c.ip]++
	s.wg.Add(1)
	go c.writeLoop()
	go c.readLoop()
	if z := s.svc.ZlineFor(ip); z != nil {
		s.svc.LogBanHit(z.Kind, z.Mask, ip, z.SetBy, z.Reason)
		s.sno('x', "Z-line %s stopped a connection from %s", z.Mask, ip)
		s.gateLearn(ip)
		s.quit(c, "Z-lined: "+z.Reason)
		return
	}
	if why := s.admitConn(c, now); why != "" {
		s.quit(c, why)
		return
	}
	if n, max := s.sessions(ip), s.svc.SessionLimit(ip); n > max && !s.webircGateway(ip) {
		if s.cfg.ResolveHosts() && s.svc.HostExcepts() {
			c.sessionLate = true // an exception on its hostname may still let it in
		} else {
			s.svc.LogSessionLimit(ip, max, c.logMask(c.nick))
			s.sno('a', "Client %s with IP %s rejected: maxperip limit exceeded (%d local, max %d)", orStr(c.nick, "[Unknown user]"), ip, n, max)
			s.quit(c, s.cfg.Messages.TooManyText())
			return
		}
	}
	s.dnsblStart(c)
	if c.closed {
		return
	}
	s.identStart(c)

	if !s.cfg.ResolveHosts() {
		c.hostDone = true
		return
	}
	s.notice(c, "*** Looking up your hostname...")
	gen := c.lookupGen
	go func() {
		name, ok := s.resolve(context.Background(), ip)
		s.post(func() {
			if c.closed || c.lookupGen != gen {
				return
			}
			if ok {
				c.host = name
				s.notice(c, "*** Found your hostname")
			} else {
				s.notice(c, "*** Couldn't look up your hostname")
			}
			c.hostDone = true
			s.tryRegister(c)
		})
	}()
}

func remoteIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

// target is the nick to address replies to, "*" before one is chosen.
func (c *Client) target() string {
	switch {
	case c.user != nil:
		return c.user.Nick
	case c.nick != "":
		return c.nick
	}
	return "*"
}

// send queues one line. The part after the tags is cut to 510 bytes.
// Called from the loop only.
func (c *Client) send(line string) {
	line = irc.CleanFraming(line)
	if c.capture != nil {
		*c.capture = append(*c.capture, line)
		return
	}
	c.queueLine(clip(line) + crlf)
}

// crlf ends every line sent.
const crlf = "\r\n"

// queueLine queues a line that is already clipped and ends in CRLF.
func (c *Client) queueLine(line string) {
	if c.capture != nil {
		*c.capture = append(*c.capture, strings.TrimSuffix(line, crlf))
		return
	}
	c.mu.Lock()
	if c.closing || c.over {
		c.mu.Unlock()
		return
	}
	if c.queued+len(line) > c.s.cfg.Limits.SendQ {
		c.over = true
		c.mu.Unlock()
		c.s.toKill = append(c.s.toKill, c)
		return
	}
	c.queue = append(c.queue, line)
	c.queued += len(line)
	c.mu.Unlock()
	// The writer is woken once the loop finishes its batch of work, so
	// many lines go out in one write (InspIRCd's model) instead of one
	// write per line.
	if !c.dirty {
		c.dirty = true
		c.s.dirty = append(c.s.dirty, c)
	}
}

// close asks the writer to flush what is queued and then hang up.
func (c *Client) close() {
	c.mu.Lock()
	c.closing = true
	c.mu.Unlock()
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

// clip cuts a line to the IRC limits: 510 bytes after the tags, and tags
// that are too long are dropped.
func clip(line string) string {
	if strings.HasPrefix(line, "@") {
		if sp := strings.IndexByte(line, ' '); sp > 0 {
			tags, rest := line[:sp+1], line[sp+1:]
			if len(tags) > 8191 {
				tags = ""
			}
			return tags + irc.Truncate(rest, irc.MaxLine)
		}
	}
	return irc.Truncate(line, irc.MaxLine)
}

func (c *Client) writeLoop() {
	defer c.s.wg.Done()
	defer close(c.writeDone)
	for {
		c.mu.Lock()
		for len(c.queue) == 0 && !c.closing && !c.handoff {
			c.mu.Unlock()
			<-c.notify
			c.mu.Lock()
		}
		if c.handoff {
			c.mu.Unlock()
			return // the queue goes to the next server process
		}
		q := c.queue
		c.queue, c.queued = nil, 0
		closing := c.closing
		c.mu.Unlock()

		// One write per batch, from a buffer borrowed for just this write:
		// idle connections hold no write buffer.
		bp := writeBufs.Get().(*[]byte)
		buf := (*bp)[:0]
		for _, l := range q {
			buf = append(buf, l...)
		}
		c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		n, err := c.conn.Write(buf)
		handed := false
		if err != nil {
			c.mu.Lock()
			if c.handoff && errors.Is(err, os.ErrDeadlineExceeded) {
				// Cut short by the hand-over: the rest of this write
				// goes out from the next server process.
				c.outRest, handed = append([]byte(nil), buf[n:]...), true
			} else {
				c.writeErr = true
			}
			c.mu.Unlock()
		}
		if cap(buf) <= maxPooledWrite {
			*bp = buf
			writeBufs.Put(bp)
		}
		if handed {
			return
		}
		if err != nil {
			c.conn.Close()
			return
		}
		if closing {
			c.mu.Lock()
			empty := len(c.queue) == 0
			c.mu.Unlock()
			if empty {
				c.conn.Close()
				return
			}
		}
	}
}

func (c *Client) readLoop() {
	defer close(c.readDone)
	// A TLS client certificate is fingerprinted before any line is read,
	// so the loop knows it when NICK and USER arrive.
	if tc, ok := c.conn.(*tls.Conn); ok && tc.Handshake() == nil {
		if fp := certFP(tc.ConnectionState()); fp != "" {
			c.s.post(func() { c.certfp = fp })
		}
	}
	var src io.Reader = c.conn
	if len(c.in0) > 0 {
		// Taken over from the last server process: what it had read
		// already comes first.
		src = io.MultiReader(bytes.NewReader(c.in0), c.conn)
		c.in0 = nil
	}
	lr := lineReader{r: bufio.NewReaderSize(src, readBufSize)}
	gap := time.Second / time.Duration(c.floodRate)
	allow := time.Duration(c.floodBurst) * gap
	var clock time.Time
	if c.ahead0 > 0 {
		clock = time.Now().Add(c.ahead0)
	}
	var batch mlRead
	for {
		// A hand-over stops the reader here, between two lines: either
		// right after one was handed in, or woken from a read that had no
		// full line yet (the loop sets a read deadline in the past).
		if c.frozen.Load() {
			c.freeze(&lr, clock)
			return
		}
		line, err := lr.read()
		if err != nil && c.frozen.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
			c.freeze(&lr, clock)
			return
		}
		var lines []string
		if err == nil {
			lines = irc.SplitFraming(line)
		}
		// Flood control: every line moves this connection's clock forward.
		// Once it runs more than the burst ahead, reading pauses, so a
		// flooder is slowed down instead of filling the server's memory.
		if err == nil {
			now := time.Now()
			if clock.Before(now) {
				clock = now
			}
			cost := 0
			for _, l := range lines {
				if !batch.free(l) {
					cost++
				}
			}
			if len(lines) == 0 {
				cost = 1
			}
			clock = clock.Add(gap * time.Duration(cost))
			if c.noLag.Load() {
				clock = now // opers aren't slowed down (UnrealIRCd, InspIRCd)
			} else if ahead := clock.Sub(now); ahead > allow {
				c.s.floodSleep(ahead - allow)
			}
		}
		switch {
		case errors.Is(err, errTooLong):
			c.s.post(func() { c.s.reply(c, irc.ErrInputTooLong, "Input line was too long") })
			continue
		case err != nil:
			reason := "Connection closed"
			if !errors.Is(err, io.EOF) {
				reason = "Read error"
			}
			c.s.post(func() { c.s.quit(c, reason) })
			return
		}
		for _, l := range lines {
			if inputTooLong(l) {
				c.s.post(func() { c.s.reply(c, irc.ErrInputTooLong, "Input line was too long") })
				continue
			}
			c.s.post(func() { c.s.handleLineSafe(c, l) })
		}
	}
}

// Client input limits (IRCv3 message-tags): the tag section, '@' and the
// space after it included, holds at most 4096 bytes; the rest of the line
// at most 510 (512 with CRLF). Longer lines are refused with 417, not cut.
const (
	maxInputTags = 4096
	maxInputBody = irc.MaxLine
)

// inputTooLong reports whether line (without CRLF) breaks those limits.
func inputTooLong(line string) bool {
	if strings.HasPrefix(line, "@") {
		sp := strings.IndexByte(line, ' ')
		if sp < 0 {
			return len(line) > maxInputTags
		}
		if sp+1 > maxInputTags {
			return true
		}
		line = line[sp+1:]
	}
	return len(line) > maxInputBody
}

func readLine(r *bufio.Reader) (string, error) {
	lr := lineReader{r: r}
	return lr.read()
}

// lineReader reads a connection line by line. Between two calls of read
// it can say what it took from the connection but hasn't returned as a
// line yet (rest), so another reader can go on from there.
type lineReader struct {
	r       *bufio.Reader
	long    []byte // the line being read, as far as it left the read buffer
	tooLong bool   // that line is over the limit: the rest of it is dropped
}

func (lr *lineReader) read() (string, error) {
	for {
		b, err := lr.r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !lr.tooLong {
				if lr.long = append(lr.long, b...); len(lr.long) > maxInput {
					lr.long, lr.tooLong = nil, true
				}
			}
			continue
		}
		if err != nil {
			// ReadSlice gave the start of a line with the error and took
			// it out of its buffer: keep it for rest.
			if !lr.tooLong && len(b) > 0 {
				lr.long = append(lr.long, b...)
			}
			return "", err
		}
		long, tooLong := lr.long, lr.tooLong
		lr.long, lr.tooLong = nil, false
		if tooLong || len(long)+len(b) > maxInput {
			return "", errTooLong
		}
		if long != nil {
			return strings.TrimRight(string(append(long, b...)), "\r\n"), nil
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

// rest returns a copy of the bytes read from the connection that no line
// returned by read covers: the start of a line and whole lines behind it.
// skip: they begin inside a line that was too long.
func (lr *lineReader) rest() (b []byte, skip bool) {
	b = append(b, lr.long...)
	if n := lr.r.Buffered(); n > 0 {
		p, _ := lr.r.Peek(n)
		b = append(b, p...)
	}
	return b, lr.tooLong
}

// freeze ends readLoop for a hand-over: it notes what the next server
// process's reader starts with.
func (c *Client) freeze(lr *lineReader, clock time.Time) {
	c.inRest, c.inSkip = lr.rest()
	if ahead := time.Until(clock); ahead > 0 {
		c.floodAhead = ahead
	}
	c.inFrozen = true
}

// readBufSize is each connection's read buffer: normal lines fit, longer
// ones (IRCv3 tags, up to maxInput) are put together on the side.
const readBufSize = 1024

// maxPooledWrite is the largest write buffer kept for reuse.
const maxPooledWrite = 64 << 10

// writeBufs are write buffers shared by all connections.
var writeBufs = sync.Pool{New: func() any { b := make([]byte, 0, 4096); return &b }}

// quit takes c off the server, tells its channels and hangs up.
func (s *Server) quit(c *Client, reason string) {
	s.quitAs(c, reason, reason)
}

// quitAs is quit where others see reason but c itself (and the server
// log and quit notice) the real one, own.
func (s *Server) quitAs(c *Client, reason, own string) {
	if c.closed {
		return
	}
	c.closed = true
	c.capture = nil
	c.heldLines = nil
	delete(s.held, c)
	delete(s.clients, c.uid)
	s.monitorDrop(c)
	if s.perIP[c.ip]--; s.perIP[c.ip] <= 0 {
		delete(s.perIP, c.ip)
	}
	s.doneUnregistered(c)
	if c.registered {
		s.local--
	}
	delete(s.opers, c)
	if c.user != nil {
		u := c.user
		s.emit(&state.UserQuit{UID: u.UID, Reason: reason})
		s.log.Printf("quit %s (%s): %s", u.Nick, c.ip, own)
		s.snoOnly('q', "Client exiting: "+snoMaskIP(u)+" ["+own+"]")
		s.svc.LogUserQuit(u, own)
	}
	c.send("ERROR :Closing Link: " + c.host + " (" + own + ")")
	c.close()
}

// banQuit disconnects c for a ban: what is "Banned" or "K-Lined". It sends
// [messages] ban_notice first; others see the ban_quit wording, c itself
// the real reason.
func (s *Server) banQuit(c *Client, what, reason string) {
	m := &s.cfg.Messages
	if m.BanNotice != "" && !c.closed {
		c.send(irc.Message{Source: s.cfg.Server.Name, Command: "NOTICE", Params: []string{c.target(), m.BanNotice}, Trailing: true}.String())
	}
	s.quitAs(c, m.BanQuitText(what, reason), what+": "+reason)
}

// killedBy is who a KILL by by is shown as: [messages] hide_killed_by
// when set, else by itself. Kills this server makes keep its name.
func (s *Server) killedBy(by string) string {
	if h := s.cfg.Messages.HideKilledBy; h != "" && by != s.cfg.Server.Name {
		return h
	}
	return by
}

// reply sends a numeric whose last parameter is text.
func (s *Server) reply(c *Client, code string, params ...string) {
	p := append([]string{c.target()}, params...)
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: code, Params: p, Trailing: true}.String())
}

// replyBare sends a numeric whose parameters are all words (modes, times).
func (s *Server) replyBare(c *Client, code string, params ...string) {
	p := append([]string{c.target()}, params...)
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: code, Params: p}.String())
}

// notice sends a server notice to c.
func (s *Server) notice(c *Client, text string) {
	if c.greetWait {
		c.greetHeld = append(c.greetHeld, text)
		return
	}
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "NOTICE", Params: []string{c.target(), text}, Trailing: true}.String())
}

// stdReply sends an IRCv3 standard reply (kind FAIL, WARN or NOTE) to a
// client that asked for standard-replies, and a server notice to everyone
// else: legacy, or "*** "+text when legacy is empty.
func (s *Server) stdReply(c *Client, kind, cmd, code, text, legacy string, context ...string) {
	if c.caps["standard-replies"] {
		p := append(append([]string{cmd, code}, context...), text)
		c.send(irc.Message{Source: s.cfg.Server.Name, Command: kind, Params: p, Trailing: true}.String())
		return
	}
	if legacy == "" {
		legacy = "*** " + text
	}
	s.notice(c, legacy)
}

// clientOf returns the connection of a local user.
func (s *Server) clientOf(u *state.User) *Client { return s.clients[u.UID] }

package server

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/irc"
)

type handler func(s *Server, c *Client, m irc.Message)

type command struct {
	min    int  // parameters needed
	preReg bool // allowed before registration
	run    handler
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"CAP":          {1, true, (*Server).cmdCap},
		"NICK":         {0, true, (*Server).cmdNick},
		"USER":         {4, true, (*Server).cmdUser},
		"PASS":         {1, true, (*Server).cmdPass},
		"WEBIRC":       {4, true, (*Server).cmdWebirc},
		"PING":         {0, true, (*Server).cmdPing},
		"PONG":         {0, true, (*Server).cmdPong},
		"QUIT":         {0, true, (*Server).cmdQuit},
		"JOIN":         {1, false, (*Server).cmdJoin},
		"PART":         {1, false, (*Server).cmdPart},
		"PRIVMSG":      {0, false, (*Server).cmdPrivmsg},
		"NOTICE":       {0, false, (*Server).cmdNotice},
		"TOPIC":        {1, false, (*Server).cmdTopic},
		"NAMES":        {0, false, (*Server).cmdNames},
		"LIST":         {0, false, (*Server).cmdList},
		"MODE":         {1, false, (*Server).cmdMode},
		"KICK":         {2, false, (*Server).cmdKick},
		"INVITE":       {2, false, (*Server).cmdInvite},
		"WHO":          {0, false, (*Server).cmdWho},
		"WHOIS":        {1, false, (*Server).cmdWhois},
		"WHOWAS":       {1, false, (*Server).cmdWhowas},
		"AWAY":         {0, true, (*Server).cmdAway},
		"ISON":         {1, false, (*Server).cmdIson},
		"USERHOST":     {1, false, (*Server).cmdUserhost},
		"MOTD":         {0, false, (*Server).cmdMotd},
		"LUSERS":       {0, false, (*Server).cmdLusers},
		"VERSION":      {0, false, (*Server).cmdVersion},
		"TIME":         {0, false, (*Server).cmdTime},
		"LINKS":        {0, false, (*Server).cmdLinks},
		"MAP":          {0, false, (*Server).cmdMap},
		"CONNECT":      {1, false, (*Server).cmdConnect},
		"SQUIT":        {1, false, (*Server).cmdSquit},
		"STATS":        {0, false, (*Server).cmdStats},
		"REPUTATION":   {0, false, (*Server).cmdReputation},
		"THROTTLE":     {0, false, (*Server).cmdThrottle},
		"ADMIN":        {0, false, (*Server).cmdAdmin},
		"KLINE":        {1, false, (*Server).cmdKline},
		"UNKLINE":      {1, false, (*Server).cmdUnkline},
		"TAGMSG":       {1, false, (*Server).cmdTagmsg},
		"CHATHISTORY":  {1, false, (*Server).cmdChathistory},
		"MARKREAD":     {0, false, (*Server).cmdMarkread},
		"ISUPPORT":     {0, true, (*Server).cmdISupport},
		"BATCH":        {1, false, (*Server).cmdBatch},
		"REDACT":       {0, false, (*Server).cmdRedact},
		"REGISTER":     {0, true, (*Server).cmdRegister},
		"VERIFY":       {0, true, (*Server).cmdVerify},
		"AUTHENTICATE": {1, true, (*Server).cmdAuthenticate},
		"AUTH":         {1, true, (*Server).cmdAuth},
		"NS":           {1, false, (*Server).cmdNS},
		"NICKSERV":     {1, false, (*Server).cmdNS},
		"MS":           {1, false, (*Server).cmdMS},
		"MEMOSERV":     {1, false, (*Server).cmdMS},
		"CS":           {1, false, (*Server).cmdCS},
		"CHANSERV":     {1, false, (*Server).cmdCS},
		"OS":           {1, false, (*Server).cmdOS},
		"OPERSERV":     {1, false, (*Server).cmdOS},
		"AS":           {1, false, (*Server).cmdAS},
		"HS":           {1, false, (*Server).cmdHS},
		"HOSTSERV":     {1, false, (*Server).cmdHS},
		"BS":           {1, false, (*Server).cmdBS},
		"BOTSERV":      {1, false, (*Server).cmdBS},
		"ADMINSERV":    {1, false, (*Server).cmdAS},
		"HE":           {1, false, (*Server).cmdHE},
		"HELPSERV":     {1, false, (*Server).cmdHE},
		"OPER":         {2, false, (*Server).cmdOper},
		"KILL":         {1, false, (*Server).cmdKill},
		"SPAMREPORT":   {1, false, (*Server).cmdSpamReport},
		"HELPOP":       {0, false, (*Server).cmdHelp},
		"HELP":         {0, false, (*Server).cmdHelp},
		"INFO":         {0, false, (*Server).cmdInfo},
		"WALLOPS":      {1, false, (*Server).cmdWallops},
		"GLOBOPS":      {1, false, (*Server).cmdGlobops},
		"SILENCE":      {0, false, (*Server).cmdSilence},
		"KNOCK":        {1, false, (*Server).cmdKnock},
		"SETNAME":      {1, false, (*Server).cmdSetname},
		"CHGNAME":      {2, false, (*Server).cmdChgname},
		"SETHOST":      {1, false, (*Server).cmdSethost},
		"SETIDENT":     {1, false, (*Server).cmdSetident},
		"CHGHOST":      {2, false, (*Server).cmdChghost},
		"CHGIDENT":     {2, false, (*Server).cmdChgident},
		"SAJOIN":       {2, false, (*Server).cmdSajoin},
		"REHASH":       {0, false, (*Server).cmdRehash},
		"SAPART":       {2, false, (*Server).cmdSapart},
		"SANICK":       {2, false, (*Server).cmdSanick},
		"SAMODE":       {2, false, (*Server).cmdSamode},
		"SATOPIC":      {2, false, (*Server).cmdSatopic},
	}
}

// handleLine runs one line from c.
func (s *Server) handleLine(c *Client, line string) {
	if c.closed {
		return
	}
	c.lastRecv = time.Now()
	c.pingSent = time.Time{}
	// A client's commands run in the order it sent them: while one of its
	// passwords is being checked (off the loop), what follows waits (O1).
	if len(c.heldLines) > 0 || s.passwordBusy(c) {
		if len(c.heldLines) >= maxHeldLines {
			s.quit(c, "Excess flood")
			return
		}
		c.heldLines = append(c.heldLines, line)
		s.held[c] = struct{}{}
		return
	}
	s.runLine(c, line)
}

// maxHeldLines is how many lines one client may send while its password is
// checked; normal flood control slows a sender long before this.
const maxHeldLines = 512

// passwordBusy reports whether a password check or hash runs for c, here
// (SASL, /oper) or in services (IDENTIFY, REGISTER, ...).
func (s *Server) passwordBusy(c *Client) bool {
	return c.pwBusy || (c.user != nil && s.svc.PasswordBusy(c.uid))
}

// releaseHeld runs the held lines of every client whose check finished,
// in order, until one of them starts another check.
func (s *Server) releaseHeld() {
	for c := range s.held {
		for len(c.heldLines) > 0 && !c.closed && !s.passwordBusy(c) {
			line := c.heldLines[0]
			c.heldLines = c.heldLines[1:]
			s.runLine(c, line)
		}
		if c.closed || len(c.heldLines) == 0 {
			c.heldLines = nil
			delete(s.held, c)
		}
	}
}

// runLine parses and runs one line from c.
func (s *Server) runLine(c *Client, line string) {
	if c.closed {
		return
	}
	m, err := irc.Parse(line)
	if err != nil {
		return
	}
	if label := m.Tags["label"]; label != "" && c.caps["labeled-response"] {
		if m.Command == "BATCH" && strings.HasPrefix(m.Param(0), "+") && m.Param(1) == multilineCap {
			// The answer to a multiline batch comes at BATCH -: the label
			// waits for it.
			s.runCommand(c, m)
			if c.mlIn != nil {
				c.mlIn.label = label
			} else if c.capture == nil {
				s.flushLabeled(c, label, nil)
			}
			return
		}
		held := []string{}
		c.capture = &held
		s.runCommand(c, m)
		if c.capture != nil { // nil when the command closed the connection
			c.capture = nil
			s.flushLabeled(c, label, held)
		}
		return
	}
	s.runCommand(c, m)
}

func (s *Server) runCommand(c *Client, m irc.Message) {
	if c.greetWait {
		c.greetWait = false
		held := c.greetHeld
		c.greetHeld = nil
		if !c.registered && s.webRedirect(c, m) {
			return
		}
		for _, text := range held {
			s.notice(c, text)
		}
	}
	if in := c.mlIn; in != nil && c.registered && m.Command != "BATCH" {
		if id, ok := m.Tags["batch"]; ok && id == in.id {
			s.multilineLine(c, m)
			return
		}
	}
	cmd, ok := commands[m.Command]
	if !ok && c.registered {
		if f := s.showFile(m.Command); f != nil {
			if !c.tempShun && !s.svc.Shunned(c.user) && !s.restrictedCommand(c, m.Command) {
				s.runShowFile(c, f)
			}
			return
		}
		full, done := s.abbreviated(c, m.Command)
		if done {
			return
		}
		if full != "" {
			m.Command = full
			cmd, ok = commands[full]
		}
	}
	if !ok && !c.registered && s.webRedirect(c, m) {
		return
	}
	switch {
	case !ok && !c.registered:
		s.reply(c, irc.ErrNotRegistered, "You have not registered")
	case c.registered && !shunAllowed[m.Command] && (c.tempShun || s.svc.Shunned(c.user)):
		// Shunned: dropped without a word (UnrealIRCd), unknown commands
		// and missing parameters too.
		s.logShun(c)
	case !ok:
		s.reply(c, irc.ErrUnknownCommand, m.Command, "Unknown command")
	case !c.registered && !cmd.preReg:
		s.reply(c, irc.ErrNotRegistered, "You have not registered")
	case len(m.Params) < cmd.min:
		s.reply(c, irc.ErrNeedMoreParams, m.Command, "Not enough parameters")
	case c.registered && s.restrictedCommand(c, m.Command):
		// [[restrict]]: not yet for new people.
	case c.registered && !c.isOper() && s.commandOff(m.Command):
		s.reply(c, irc.ErrUnknownCommand, m.Command, "This command is switched off on this network")
	default:
		if c.registered && m.Command == "PART" && len(m.Params) > 1 && (c.tempShun || s.svc.Shunned(c.user)) {
			m.Params = m.Params[:1] // no part message either
		}
		if s.cfg.Limits.UTF8Only && !utf8Params(m) {
			c.send(irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: []string{m.Command, "INVALID_UTF8", "Message rejected, your IRC software MUST use UTF-8 encoding on this network"}, Trailing: true}.String())
			return
		}
		if c.registered && !s.spamCheck(c, &m) {
			return
		}
		cmd.run(s, c, m)
	}
}

// utf8Params reports whether every parameter of m is UTF-8.
func utf8Params(m irc.Message) bool {
	for _, p := range m.Params {
		if !utf8.ValidString(p) {
			return false
		}
	}
	return true
}

// logShun posts the SHUN that holds c to the services log, once per
// connection.
func (s *Server) logShun(c *Client) {
	if c.shunLogged {
		return
	}
	c.shunLogged = true
	if b := s.svc.ShunBan(c.user); b != nil {
		s.svc.LogBanHit(b.Kind, b.Mask, c.logMask(c.nick), b.SetBy, b.Reason)
	}
}

package server

// The control socket behind `beeircd status`, `check`, `backup`
// and `rehash`, plus REHASH itself and the safety counters for status.

import (
	"github.com/fhazal/beeircd/internal/acmecert"

	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/gate"
	"github.com/fhazal/beeircd/internal/history"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/version"
)

// safetyState counts what the connection guards did today.
type safetyState struct {
	day string
	control.Safety
}

func (s *Server) safety() *control.Safety {
	day := time.Now().Format("2006-01-02")
	if s.safe.day != day {
		s.safe = safetyState{day: day}
	}
	return &s.safe.Safety
}

// openControl opens the control socket. A socket file left behind by a
// server that died is removed; one that answers means another BeeIRCd runs.
func (s *Server) openControl() error {
	path := s.cfg.Control.Socket
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return fmt.Errorf("control socket %s: another BeeIRCd is answering there", path)
		}
		os.Remove(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("control socket %s: %w", path, err)
	}
	os.Chmod(path, 0o660) // the beeircd user and its admin group
	s.ctl = ln
	return nil
}

func (s *Server) closeControl() {
	if s.ctl != nil {
		s.ctl.Close()
		os.Remove(s.cfg.Control.Socket)
	}
}

func (s *Server) controlLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ctl.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go s.controlConn(conn)
	}
}

// onLoop runs f on the loop and waits for it; false when the server is
// stopping.
func (s *Server) onLoop(f func()) bool {
	done := make(chan struct{})
	select {
	case s.events <- func() { f(); close(done) }:
	case <-s.done:
		return false
	}
	select {
	case <-done:
		return true
	case <-s.done:
		return false
	}
}

func (s *Server) controlConn(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var req control.Request
	line, err := bufio.NewReader(io.LimitReader(conn, control.MaxRequest)).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &req) != nil {
		json.NewEncoder(conn).Encode(control.Response{Error: "bad request"})
		return
	}
	if r, ok := s.panelControl(req, func(d time.Duration) { conn.SetDeadline(time.Now().Add(d)) }); ok {
		json.NewEncoder(conn).Encode(r)
		return
	}
	var resp control.Response
	stopping := func() { resp = control.Response{Error: "the server is stopping"} }
	switch req.Cmd {
	case control.CmdStatus:
		if !s.onLoop(func() { resp.Status = s.statusInfo() }) {
			stopping()
		}
	case control.CmdCheck:
		if !s.onLoop(func() { resp.Check = s.checkInfo() }) {
			stopping()
		}
	case control.CmdQuitReason:
		reason := strings.TrimSpace(req.Path)
		if len(reason) > 200 {
			reason = reason[:200]
		}
		if !s.onLoop(func() { s.quitReason = reason }) {
			stopping()
		}
	case control.CmdHandover:
		if err := s.RequestHandover(); err != nil {
			resp.Error = err.Error()
		} else {
			resp.Done = &control.Done{Text: "handing over"}
		}
	case control.CmdRehash:
		var err error
		if !s.onLoop(func() { resp.Rehash, err = s.rehash("beeircd rehash") }) {
			stopping()
		} else if err != nil {
			resp.Error = err.Error()
		}
	case control.CmdBackup:
		conn.SetDeadline(time.Now().Add(10 * time.Minute))
		b, err := s.backup(req.Path)
		if err != nil {
			resp.Error = err.Error()
		}
		resp.Backup = b
	default:
		resp.Error = "unknown command " + req.Cmd
	}
	json.NewEncoder(conn).Encode(resp)
}

// statusInfo is the status screen's numbers (on the loop).
func (s *Server) statusInfo() *control.Status {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	total, _, opers := s.net.PeopleCounts()
	st := &control.Status{
		Version:         version.Version,
		Started:         s.created,
		PID:             os.Getpid(),
		Server:          s.cfg.Server.Name,
		Network:         s.cfg.Server.Network,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		CPUs:            runtime.NumCPU(),
		Online:          total,
		Peak:            s.maxLocal,
		Channels:        s.net.ChannelCount(),
		Opers:           opers,
		Services:        s.svc.BotNicks(),
		MemoryMB:        float64(ms.Sys-ms.HeapReleased) / (1 << 20),
		MachineMB:       machineMB(),
		LagAvgMS:        float64(s.loop.average()) / float64(time.Millisecond),
		Lag99MS:         float64(s.loop.percentile(0.99)) / float64(time.Millisecond),
		DBBytes:         fileSize(s.cfg.Services.Database) + fileSize(s.cfg.Services.Database+"-wal"),
		HistoryBytes:    s.hist.store.Bytes(),
		HistoryChannels: s.hist.store.Channels(),
		BackupDir:       s.cfg.Backup.Dir,
		Safety:          *s.safety(),
		Update:          s.upd.latest,
		Links:           s.linkStatus(),
		MaxUsers:        s.cfg.Limits.MaxUsers,
		ServicesOn:      !s.svc.Off(),
	}
	st.Gate, st.Local, st.Handover = "off", s.localUsers(), s.hand.took
	st.HandoverVersion = handoverVersion
	if s.gate != nil {
		st.Gate = gate.Proto
	}
	sum := s.store.Summary()
	st.Nicks, st.RegChans, st.Memos = sum.Nicks, sum.Channels, sum.Memos
	st.Spotlight = s.spotlight(time.Now())
	if t, ok := control.LastBackup(s.cfg.Backup.Dir); ok {
		st.LastBackup = t
	}
	for c := range s.opers {
		if c.user != nil {
			st.OperNicks = append(st.OperNicks, c.user.Nick)
		}
	}
	sort.Strings(st.OperNicks)
	s.lmu.Lock()
	for _, l := range s.listeners {
		st.Ports = append(st.Ports, control.Port{Address: l.addr, TLS: l.tls, Proxy: l.proxy, WS: l.websocket})
	}
	s.lmu.Unlock()
	if s.links.ln != nil {
		st.LinkPort = s.cfg.Link.Port
	}
	if s.certs != nil {
		leaf := s.certs.Leaf()
		src := "own files"
		if s.cfg.TLS.SelfSigned {
			src = "self-signed"
		}
		st.Cert = &control.Cert{Source: src, Names: leaf.DNSNames, NotAfter: leaf.NotAfter}
		if s.cfg.TLS.ACME {
			st.Cert.Source = "Let's Encrypt"
			if s.realCert() {
				st.Cert.RenewAt = acmecert.RenewAt(leaf)
			} else {
				st.Cert.Source = "Let's Encrypt (waiting; self-signed stand-in)"
			}
			st.Cert.RenewFailures, st.Cert.RenewError = s.acme.fails, s.acme.lastErr
		}
	}
	return st
}

func fileSize(p string) int64 {
	if fi, err := os.Stat(p); err == nil {
		return fi.Size()
	}
	return 0
}

// checkInfo checks what only the running server can: its own database.
func (s *Server) checkInfo() *control.Check {
	sum := s.store.Summary()
	ck := &control.Check{Nicks: sum.Nicks, Channels: sum.Channels, Memos: sum.Memos, HistoryChannels: s.hist.store.Channels()}
	if err := s.store.Check(); err != nil {
		ck.DBError = err.Error()
	}
	return ck
}

// backup writes one .tar.gz: beeircd.conf, a live copy of services.db,
// the channel history and the certificate. The database copy and the
// history snapshot are taken on the loop; packing runs here, off it.
func (s *Server) backup(dst string) (*control.Backup, error) {
	var (
		tmp, conf, cert, key, secret string
		linkCert, linkKey            string
		snap                         history.Snapshot
		keep                         int
		dir                          string
		dbErr                        error
	)
	if !s.onLoop(func() {
		dir, keep = s.cfg.Backup.Dir, s.cfg.Backup.Keep
		conf, cert, key, secret = s.cfg.Path, s.cfg.TLS.Cert, s.cfg.TLS.Key, s.cfg.History.Secret
		if s.cfg.Link.Linked() {
			linkCert, linkKey = s.cfg.Link.Cert, s.cfg.Link.Key
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			dbErr = err
			return
		}
		tmp, dbErr = os.MkdirTemp(dir, ".backup-")
		if dbErr != nil {
			return
		}
		dbErr = s.store.BackupTo(filepath.Join(tmp, "services.db"))
		snap = s.historySnapshot()
	}) {
		return nil, errors.New("the server is stopping")
	}
	if tmp != "" {
		defer os.RemoveAll(tmp)
	}
	if dbErr != nil {
		return nil, fmt.Errorf("copying the services database: %w", dbErr)
	}
	files := []control.File{
		{Name: "beeircd.conf", Path: conf, Part: "config"},
		{Name: "services.db", Path: filepath.Join(tmp, "services.db"), Part: "services database (live copy)"},
	}
	if snap != nil {
		hp := filepath.Join(tmp, "history.db")
		if err := history.Save(hp, secret, snap); err != nil {
			return nil, fmt.Errorf("saving channel history: %w", err)
		}
		files = append(files, control.File{Name: "history.db", Path: hp, Part: "channel history"})
	}
	if cert != "" {
		files = append(files,
			control.File{Name: "tls/" + filepath.Base(cert), Path: cert, Part: "certificate"},
			control.File{Name: "tls/" + filepath.Base(key), Path: key, Part: "certificate"})
	}
	// The link certificate is this server's identity to the others: a new
	// one means every linked server has to pin the new fingerprint.
	if linkCert != "" && fileSize(linkCert) > 0 && fileSize(linkKey) > 0 {
		files = append(files,
			control.File{Name: "link/" + filepath.Base(linkCert), Path: linkCert, Part: "link certificate"},
			control.File{Name: "link/" + filepath.Base(linkKey), Path: linkKey, Part: "link certificate"})
	}
	dated := dst == ""
	if dated {
		dst = control.FreeBackupName(dir, time.Now())
	} else {
		// Undated: the caller moves it where it wants. Never a path from
		// the request; Prune and LastBackup skip this name.
		dst = filepath.Join(dir, fmt.Sprintf(".named-%d.tar.gz", time.Now().UnixNano()))
	}
	if _, err := os.Stat(dst); err == nil {
		return nil, fmt.Errorf("%s exists already", dst)
	}
	n, parts, err := control.WriteArchive(dst, files)
	if err != nil {
		return nil, err
	}
	if dated {
		control.Prune(dir, keep)
	}
	s.post(func() { s.log.Printf("backup written to %s (%d bytes)", dst, n) })
	return &control.Backup{File: dst, Bytes: n, Parts: parts}, nil
}

// ---- REHASH ----

// restartOnly says whether a changed setting waits for a restart.
func restartOnly(ch config.Change) bool {
	switch ch.Section {
	case "":
		return ch.Key == "ports"
	case "server":
		return !serverLive[ch.Key]
	case "cloak", "tls", "control":
		return true
	case "rpc":
		return ch.Key != "user" // [[rpc.user]] blocks apply live
	case "link":
		return ch.Key != "server" // [[link.server]] blocks apply live
	case "services":
		return ch.Key == "database"
	case "history":
		return ch.Key == "file" || ch.Key == "secret"
	}
	return false
}

// serverLive are the [server] settings a rehash applies at once: they are
// read each time they are used. The rest (name, SID, cloaking...) is
// fixed while the server runs.
var serverLive = map[string]bool{
	"description": true, "resolve_hosts": true, "hide_servers": true, "connect_modes": true,
	"oper_modes": true, "oper_join": true, "oper_join_flag": true, "auto_join": true, "auto_join_skip": true, "ping_cookie": true, "web_redirect": true,
	"oper_tag": true,
}

// keepRestartOnly copies the settings that need a restart from old into
// fresh, so applying fresh changes only what is safe live.
func keepRestartOnly(fresh, old *config.Config) {
	fresh.Listen = old.Listen
	live := fresh.Server
	fresh.Server = old.Server
	fresh.Server.Description, fresh.Server.ResolveHosts = live.Description, live.ResolveHosts
	fresh.Server.HideServers, fresh.Server.ConnectModes = live.HideServers, live.ConnectModes
	fresh.Server.OperModes, fresh.Server.OperJoin = live.OperModes, live.OperJoin
	fresh.Server.PingCookie, fresh.Server.WebRedirect = live.PingCookie, live.WebRedirect
	fresh.Server.OperTag = live.OperTag
	fresh.Server.AutoJoin, fresh.Server.AutoJoinSkip, fresh.Server.OperJoinFlag = live.AutoJoin, live.AutoJoinSkip, live.OperJoinFlag
	fresh.Cloak, fresh.TLS, fresh.Control = old.Cloak, old.TLS, old.Control
	fresh.RPC.Listen, fresh.RPC.Socket = old.RPC.Listen, old.RPC.Socket
	servers := fresh.Link.Servers
	fresh.Link = old.Link
	fresh.Link.Servers = servers
	fresh.Services.Database = old.Services.Database
	fresh.History.File, fresh.History.Secret = old.History.File, old.History.Secret
}

// rehash re-reads beeircd.conf (on the loop). A file that doesn't pass the
// checks is refused and nothing changes.
func (s *Server) rehash(by string) (*control.Rehash, error) {
	if s.cfg.Path == "" {
		return nil, errors.New("this server wasn't started from a config file")
	}
	s.sno('r', "%s is rehashing beeircd.conf on %s", by, s.cfg.Server.Name)
	fresh, err := config.Load(s.cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("beeircd.conf not used: %w", err)
	}
	old := *s.cfg
	out := &control.Rehash{}
	for _, ch := range config.Diff(&old, fresh) {
		if restartOnly(ch) {
			out.NeedsRestart = append(out.NeedsRestart, ch.String())
		} else {
			out.Applied = append(out.Applied, ch.String())
		}
	}
	keepRestartOnly(fresh, &old)
	*s.cfg = *fresh // services share this Config
	if old.Server.OperTag != fresh.Server.OperTag {
		s.resendOperLooks()
	}
	if old.Services.LogChannel != fresh.Services.LogChannel {
		s.svc.SyncLogChannel(old.Services.LogChannel)
	}
	s.svc.SyncLogFile() // a new path, or try again after an error
	s.linkRehash()
	if !samePlace(old.Map.Place(old.Server.Name), fresh.Map.Place(fresh.Server.Name)) || old.FindPlaceByIP() != fresh.FindPlaceByIP() {
		s.startPlaceLookup() // the owner's place may be gone: find one from the IP
		s.announcePlace()
	}
	clear(s.floodCache)
	s.hist.store.SetMax(int64(fresh.History.MaxMemoryMB) << 20)
	s.net.NewChannelParams = nil
	if d := fresh.History.Default; d != "" {
		lines, age, _ := config.ParseHistoryMode(d)
		s.net.NewChannelParams = map[byte]string{'H': s.clampHistory(lines, age, false)}
	}
	if s.certs != nil {
		changed, err := s.certs.ReloadIfChanged()
		switch {
		case err != nil:
			out.NeedsRestart = append(out.NeedsRestart, "certificate: "+err.Error()+" (the old one stays)")
		case changed:
			out.Applied = append(out.Applied, "certificate read again")
			s.certGen++
		}
	}
	s.syncGate() // the certificate and handshake time limit, behind the gate
	s.sno('r', "Rehash done: %s", rehashSummary(out))
	return out, nil
}

func rehashSummary(r *control.Rehash) string {
	text := "nothing changed"
	if len(r.Applied) > 0 {
		text = "applied " + strings.Join(r.Applied, ", ")
	}
	if len(r.NeedsRestart) > 0 {
		text += "; waits for a restart: " + strings.Join(r.NeedsRestart, ", ")
	}
	return text
}

// Rehash re-reads the config from outside the loop (SIGHUP) and logs what
// happened.
func (s *Server) Rehash() {
	s.post(func() {
		if _, err := s.rehash("SIGHUP"); err != nil {
			s.sno('r', "SIGHUP: %v", err)
		}
	})
}

// certTick picks up a renewed certificate file once a minute.
func (s *Server) certTick(now time.Time) {
	if s.certs == nil || now.Sub(s.certChecked) < time.Minute {
		return
	}
	s.certChecked = now
	changed, err := s.certs.ReloadIfChanged()
	switch {
	case err != nil && s.certErr != err.Error():
		s.certErr = err.Error()
		s.sno('a', "The certificate file changed but doesn't load (%v); the old one stays", err)
	case changed:
		s.certErr = ""
		s.certsChanged()
		s.sno('a', "New certificate loaded, valid until %s", s.certs.Leaf().NotAfter.Format("2 Jan 2006"))
	}
}

// cmdRehash is REHASH for opers with flag a: like `beeircd rehash`.
func (s *Server) cmdRehash(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	s.reply(c, irc.RplRehashing, filepath.Base(s.cfg.Path), "Rehashing")
	r, err := s.rehash(c.user.Nick)
	if err != nil {
		s.notice(c, "*** "+err.Error())
		return
	}
	s.notice(c, "*** "+rehashSummary(r))
}

// machineMB is the machine's total memory from /proc/meminfo (Linux), or
// 0 where that file is missing.
func machineMB() float64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return memTotalMB(string(b))
}

// memTotalMB reads MemTotal (in kB) from /proc/meminfo text.
func memTotalMB(meminfo string) float64 {
	for _, line := range strings.Split(meminfo, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, err := strconv.ParseFloat(f[1], 64)
			if err != nil {
				return 0
			}
			return kb / 1024
		}
	}
	return 0
}

package server

import (
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// DCC file rules (UnrealIRCd's deny dcc / allow dcc and DCCALLOW):
// [[deny_dcc]] blocks stop DCC SEND of files by name. A soft block only
// holds until the receiver has put the sender on their DCCALLOW list.

const (
	dccAllowMax     = 10
	rplDccStatus    = "617"
	rplDccList      = "618"
	rplEndOfDccList = "619"
	rplDccInfo      = "620"
	errTooManyDcc   = "514"
)

func init() {
	commands["DCCALLOW"] = command{0, false, (*Server).cmdDccAllow}
	helpTopics["DCCALLOW"] = []string{"DCCALLOW [+nick][,-nick] | LIST | HELP",
		"Some file types are only delivered by DCC from people you trust: +nick lets someone send them to you, -nick takes that back, LIST shows your list (at most " + strconv.Itoa(dccAllowMax) + ").",
		"The list lasts until you disconnect."}
}

var dccAllowHelp = []string{
	"/DCCALLOW [<+|->nick[,<+|->nick, ...]] [list] [help]",
	"Some kinds of files are only delivered from people you have allowed.",
	"To let Bob send you such files:",
	"/DCCALLOW +Bob",
	"Bob has to send the file again if it was refused before you added them.",
	"/DCCALLOW -Bob",
	"takes Bob off your list again.",
	"/DCCALLOW list",
	"shows who is on your list.",
}

// dccFile is the file name in a "DCC SEND" request, without its path.
func dccFile(text string) (string, bool) {
	const lead = "\x01DCC SEND "
	if len(text) <= len(lead) || !strings.EqualFold(text[:len(lead)], lead) {
		return "", false
	}
	rest := strings.TrimLeft(text[len(lead):], " ")
	name := ""
	if strings.HasPrefix(rest, "\"") {
		name, _, _ = strings.Cut(rest[1:], "\"")
	} else {
		name, _, _ = strings.Cut(rest, " ")
	}
	name = strings.TrimRight(name, "\x01")
	if i := strings.LastIndexAny(name, "/\\"); i >= 0 {
		name = name[i+1:]
	}
	return name, name != ""
}

// dccDenied is the [[deny_dcc]] block (hard or soft) that stops file,
// nil when none does or an [[allow_dcc]] block lets it through.
func (s *Server) dccDenied(file string, soft bool) *config.DenyDCC {
	for _, a := range s.cfg.AllowDCC {
		if a.Soft == soft && irc.Match(a.Filename, file) {
			return nil
		}
	}
	for i, d := range s.cfg.DenyDCC {
		if d.Soft == soft && irc.Match(d.Filename, file) {
			return &s.cfg.DenyDCC[i]
		}
	}
	return nil
}

func dccReason(d *config.DenyDCC) string {
	if d.Reason == "" {
		return "this kind of file is not allowed here"
	}
	return d.Reason
}

// dccSoftBlocked reports whether a DCC SEND of file from from to t (one
// of ours) is held back: a soft block and from isn't on t's DCCALLOW
// list. Both hear about it.
func (s *Server) dccSoftBlocked(from, t *state.User, file string) bool {
	tc := s.clientOf(t)
	if tc == nil || from == nil || from == t || from.Modes['o'] || from.Service || tc.dccAllow[from.UID] {
		return false
	}
	d := s.dccDenied(file, true)
	if d == nil {
		return false
	}
	host{s}.Numeric(from.UID, irc.ErrCantSendToUser, t.Nick, "Cannot DCC SEND file "+file+" ("+dccReason(d)+"): "+t.Nick+" has not allowed files like this from you")
	s.notice(tc, "*** "+from.Nick+" ("+from.Ident+"@"+from.Host+") tried to DCC SEND you a file named '"+file+"', the request has been blocked.")
	if !tc.dccWarned {
		tc.dccWarned = true
		s.notice(tc, "*** Files like these might contain malicious content (viruses, trojans). If you trust "+from.Nick+" and want the file: /DCCALLOW +"+from.Nick+" and ask them to send it again. See /DCCALLOW HELP.")
	}
	return true
}

// cmdDccAllow is DCCALLOW +nick,-nick | LIST | HELP.
func (s *Server) cmdDccAllow(c *Client, m irc.Message) {
	if len(m.Params) == 0 || m.Params[0] == "" {
		s.notice(c, "No command specified for DCCALLOW. Type '/DCCALLOW HELP' for more information.")
		return
	}
	for _, w := range strings.FieldsFunc(m.Params[0], func(r rune) bool { return r == ',' || r == ' ' }) {
		switch {
		case strings.EqualFold(w, "LIST"):
			s.reply(c, rplDccInfo, "The following users are on your dcc allow list:")
			for uid := range c.dccAllow {
				if u := s.net.UserByUID(uid); u != nil {
					s.reply(c, rplDccList, u.Nick+" ("+u.Ident+"@"+u.Host+")")
				} else {
					delete(c.dccAllow, uid)
				}
			}
			s.reply(c, rplEndOfDccList, "End of DCCALLOW LIST")
		case strings.EqualFold(w, "HELP"):
			for _, l := range dccAllowHelp {
				s.reply(c, rplDccInfo, l)
			}
			s.reply(c, rplEndOfDccList, "End of DCCALLOW HELP")
		case w[0] == '+' || w[0] == '-':
			t := s.net.UserByNick(w[1:])
			if t == nil || t.Service {
				s.reply(c, irc.ErrNoSuchNick, w[1:], "No such nick/channel")
				continue
			}
			if t == c.user {
				continue
			}
			if w[0] == '-' {
				if c.dccAllow[t.UID] {
					delete(c.dccAllow, t.UID)
					s.reply(c, rplDccStatus, t.Nick+" has been removed from your DCC allow list")
				}
				continue
			}
			if c.dccAllow[t.UID] {
				continue
			}
			for uid := range c.dccAllow {
				if s.net.UserByUID(uid) == nil {
					delete(c.dccAllow, uid)
				}
			}
			if len(c.dccAllow) >= dccAllowMax {
				s.reply(c, errTooManyDcc, t.Nick, "Your dcc allow list is full. Maximum size is "+strconv.Itoa(dccAllowMax)+" entries")
				continue
			}
			if c.dccAllow == nil {
				c.dccAllow = make(map[string]bool)
			}
			c.dccAllow[t.UID] = true
			s.reply(c, rplDccStatus, t.Nick+" has been added to your DCC allow list")
		}
	}
}

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/store"
)

// DNSBL: new connections are looked up in the [[dnsbl]] lists of
// beeircd.conf (like UnrealIRCd's blacklist{} and Anope's
// m_dnsbl). Lookups run off the loop; registration waits for them at most
// dnsblWait, then goes on. LAN and loopback IPs are never looked up, and
// ELINEs and session exceptions skip the check.

const (
	dnsblWait     = 2 * time.Second
	dnsblHitFor   = time.Hour        // a listed IP is remembered this long
	dnsblCleanFor = 10 * time.Minute // and a clean one this long
	dnsblCacheMax = 50000
)

// dnsblResult is what the lists said about one IP.
type dnsblResult struct {
	list  string // "" = clean
	reply int
	until time.Time
}

// dnsblState is the server's DNSBL bookkeeping; it lives on the loop.
type dnsblState struct {
	cache map[string]dnsblResult
	hits  map[string]int  // by list name
	off   map[string]bool // lists switched off with AdminServ DNSBL DISABLE
}

// lookupA resolves a DNSBL query name; replaceable in tests.
func lookupA(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, name)
}

// dnsblQuery is the name to look ip up as in zone: reversed octets for
// IPv4, reversed nibbles for IPv6. "" for something that isn't an IP.
func dnsblQuery(ip, zone string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if v4 := p.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.%s", v4[3], v4[2], v4[1], v4[0], zone)
	}
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := len(p) - 1; i >= 0; i-- {
		b.WriteByte(hex[p[i]&0xf])
		b.WriteByte('.')
		b.WriteByte(hex[p[i]>>4])
		b.WriteByte('.')
	}
	return b.String() + zone
}

// dnsblSkipped reports whether ip is never looked up: LAN, loopback,
// link-local or not an IP at all.
func dnsblSkipped(ip string) bool {
	p := net.ParseIP(ip)
	return p == nil || p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast() || p.IsUnspecified()
}

// dnsblLists are the lists in use now.
func (s *Server) dnsblLists() []config.DNSBL {
	var out []config.DNSBL
	for _, d := range s.cfg.DNSBL {
		if (d.Enabled == nil || *d.Enabled) && !s.dnsbl.off[strings.ToLower(d.Name)] {
			out = append(out, d)
		}
	}
	return out
}

// dnsblAsk looks ip up in every list at once and returns the first hit
// (in the file's order), or a clean result. It runs off the loop.
func (s *Server) dnsblAsk(ctx context.Context, ip string, lists []config.DNSBL) dnsblResult {
	type answer struct {
		i     int
		reply int
	}
	ctx, cancel := context.WithTimeout(ctx, dnsblWait)
	defer cancel()
	ch := make(chan answer, len(lists))
	for i, d := range lists {
		go func(i int, d config.DNSBL) {
			ch <- answer{i, dnsblReply(ctx, s.lookupA, ip, d)}
		}(i, d)
	}
	best := -1
	replies := make([]int, len(lists))
	for range lists {
		a := <-ch
		replies[a.i] = a.reply
		if a.reply > 0 && (best < 0 || a.i < best) {
			best = a.i
		}
	}
	if best < 0 {
		return dnsblResult{until: time.Now().Add(dnsblCleanFor)}
	}
	return dnsblResult{list: lists[best].Name, reply: replies[best], until: time.Now().Add(dnsblHitFor)}
}

// dnsblReply asks one list: the answer N of 127.0.0.N when it counts, else 0.
func dnsblReply(ctx context.Context, lookup func(context.Context, string) ([]string, error), ip string, d config.DNSBL) int {
	n, _, _ := dnsblAnswers(ctx, lookup, ip, d)
	return n
}

// dnsblAnswers asks one list and returns the answer that counts (0 for
// none), every 127.0.0.N answer it gave, and whether the lookup itself
// failed (as opposed to "not listed").
func dnsblAnswers(ctx context.Context, lookup func(context.Context, string) ([]string, error), ip string, d config.DNSBL) (int, []int, error) {
	q := dnsblQuery(ip, strings.Trim(d.Name, "."))
	if q == "" {
		return 0, nil, nil
	}
	addrs, err := lookup(ctx, q)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return 0, nil, nil // not listed
		}
		return 0, nil, err
	}
	var all []int
	hit := 0
	for _, a := range addrs {
		p := net.ParseIP(a).To4()
		if p == nil || p[0] != 127 {
			continue
		}
		n := int(p[3])
		all = append(all, n)
		if hit == 0 && (len(d.Replies) == 0 || slices.Contains(d.Replies, n)) {
			hit = n
		}
	}
	return hit, all, nil
}

// dnsblStart begins the check for a new connection. c.dnsblBusy holds
// registration until the answer is in (at most dnsblWait).
func (s *Server) dnsblStart(c *Client) {
	lists := s.dnsblLists()
	if len(lists) == 0 || s.dnsblSkip(c.ip) || s.svc.DnsblExempt(c.ip) {
		return
	}
	if r, ok := s.dnsbl.cache[c.ip]; ok && time.Now().Before(r.until) {
		if r.list != "" {
			c.dnsblListed = &r
		}
		return
	}
	c.dnsblBusy = true
	ip, gen := c.ip, c.lookupGen
	go func() {
		r := s.dnsblAsk(context.Background(), ip, lists)
		s.post(func() {
			if len(s.dnsbl.cache) >= dnsblCacheMax {
				s.dnsbl.cache = make(map[string]dnsblResult)
			}
			s.dnsbl.cache[ip] = r
			if c.closed || c.lookupGen != gen {
				return
			}
			c.dnsblBusy = false
			if r.list != "" {
				c.dnsblListed = &r
			}
			s.tryRegister(c)
		})
	}()
}

// dnsblHit acts on a listed connection as its list says, once its nick
// and ident are known (from tryRegister), so the log shows who it was. It reports
// whether the connection was closed.
func (s *Server) dnsblHit(c *Client, r dnsblResult) bool {
	var d config.DNSBL
	for _, l := range s.cfg.DNSBL {
		if strings.EqualFold(l.Name, r.list) {
			d = l
		}
	}
	if d.Name == "" {
		return false
	}
	s.dnsbl.hits[strings.ToLower(d.Name)]++
	s.safety().DNSBLHits++
	reason := dnsblReason(d.Reason, c, r, s.cfg.Server.Network)
	nick := c.nick
	if nick == "" {
		nick = "*"
	}
	mask := nick + "!" + orStar(c.ident) + "@" + c.host
	s.svc.LogDNSBL(mask, c.ip, d.Name)
	s.sno('d', "%s (%s) detected as being on the '%s' DNSBL: %s (%d)", mask, c.ip, d.Name, reason, r.reply)
	switch d.Action {
	case "soft-reject":
		c.softReason = reason // in only once logged in (tryRegister)
		return false
	case "zline":
		s.svc.DnsblBan(store.BanZline, c.ip, reason, d.BanTime.Duration)
	case "akill":
		s.svc.DnsblBan(store.BanAkill, c.ip, reason, d.BanTime.Duration)
	case "shun":
		s.svc.DnsblBan(store.BanShun, c.ip, reason, d.BanTime.Duration)
		return false // they may connect, but can't say anything
	}
	s.reply(c, irc.ErrYoureBannedCreep, s.cfg.Messages.BanText("You are banned from this network: "+reason))
	s.banQuit(c, "Banned", reason)
	return true
}

func orStar(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

// dnsblReason fills in a list's reason (Anope's %-codes, plus %b for the
// list's name).
func dnsblReason(tmpl string, c *Client, r dnsblResult, network string) string {
	return strings.NewReplacer(
		"%i", c.ip, "%b", r.list, "%r", "reply "+strconv.Itoa(r.reply), "%n", c.nick,
		"%u", c.ident, "%h", c.host, "%g", c.realname, "%N", network,
	).Replace(tmpl)
}

// dnsblSummary is one line for OperServ STATS ALL.
func (s *Server) dnsblSummary() string {
	if len(s.cfg.DNSBL) == 0 {
		return ""
	}
	var parts []string
	for _, d := range s.cfg.DNSBL {
		name := strings.ToLower(d.Name)
		state := ""
		if d.Enabled != nil && !*d.Enabled || s.dnsbl.off[name] {
			state = " (off)"
		}
		parts = append(parts, fmt.Sprintf("%s %d%s", d.Name, s.dnsbl.hits[name], state))
	}
	return strings.Join(parts, ", ")
}

// asDnsbl is AdminServ DNSBL: LIST, CHECK <ip>, ENABLE|DISABLE <name>.
func asDnsbl(s *Server, c *Client, args []string) {
	if !s.needFlag(c, s.adminServ, 'a') {
		return
	}
	sub, arg := strings.ToUpper(services.ArgAt(args, 0)), services.ArgAt(args, 1)
	find := func(name string) (config.DNSBL, bool) {
		for _, d := range s.cfg.DNSBL {
			if strings.EqualFold(strings.Trim(d.Name, "."), strings.Trim(name, ".")) {
				return d, true
			}
		}
		return config.DNSBL{}, false
	}
	switch sub {
	case "LIST", "":
		if len(s.cfg.DNSBL) == 0 {
			s.as(c, "No DNSBL lists. Add [[dnsbl]] blocks to beeircd.conf.")
			return
		}
		s.as(c, "DNSBL lists:")
		for _, d := range s.cfg.DNSBL {
			name := strings.ToLower(d.Name)
			on := "on"
			if d.Enabled != nil && !*d.Enabled {
				on = "off in beeircd.conf"
			} else if s.dnsbl.off[name] {
				on = "off until restart"
			}
			replies := "every answer"
			if len(d.Replies) > 0 {
				var r []string
				for _, n := range d.Replies {
					r = append(r, strconv.Itoa(n))
				}
				replies = "answers " + strings.Join(r, ",")
			}
			act := d.Action
			if act != "reject" {
				act += " " + config.FormatDuration(d.BanTime.Duration)
			}
			s.as(c, "  %-24s %s · %s · %s · %s", d.Name, on, replies, act, services.Plural(s.dnsbl.hits[name], "hit"))
		}
	case "CHECK":
		if net.ParseIP(arg) == nil {
			s.as(c, "Syntax: DNSBL CHECK <ip>   (127.0.0.2 gets each list's test answer)")
			return
		}
		lists := s.dnsblLists()
		if len(lists) == 0 {
			s.as(c, "No DNSBL list is on.")
			return
		}
		uid := c.uid
		s.as(c, "Looking %s up in %s...", arg, services.Plural(len(lists), "list"))
		go func() {
			type line struct{ name, text string }
			out := make([]line, len(lists))
			done := make(chan struct{}, len(lists))
			ctx, cancel := context.WithTimeout(context.Background(), dnsblWait)
			defer cancel()
			for i, d := range lists {
				go func(i int, d config.DNSBL) {
					n, all, err := dnsblAnswers(ctx, s.lookupA, arg, d)
					var text string
					switch {
					case err != nil:
						text = "lookup failed: " + err.Error()
					case n > 0:
						text = fmt.Sprintf("LISTED (answer %d): %s", n, d.Action)
					case len(all) > 0:
						text = fmt.Sprintf("answers %v, which this list doesn't count (see its replies)", all)
					default:
						text = "not listed"
					}
					out[i] = line{d.Name, text}
					done <- struct{}{}
				}(i, d)
			}
			for range lists {
				<-done
			}
			s.post(func() {
				if c := s.clients[uid]; c != nil && c.user != nil {
					for _, l := range out {
						s.as(c, "  %-24s %s", l.name, l.text)
					}
				}
			})
		}()
	case "ENABLE", "DISABLE":
		d, ok := find(arg)
		if !ok {
			s.as(c, "There is no DNSBL list %s. See /as dnsbl list.", arg)
			return
		}
		name := strings.ToLower(d.Name)
		if sub == "DISABLE" {
			s.dnsbl.off[name] = true
			s.as(c, "%s is off until the server restarts. To keep it off, set enabled = false in its [[dnsbl]] block.", d.Name)
		} else {
			delete(s.dnsbl.off, name)
			if d.Enabled != nil && !*d.Enabled {
				s.as(c, "%s is switched off in beeircd.conf (enabled = false); change it there.", d.Name)
				return
			}
			s.as(c, "%s is on.", d.Name)
		}
		s.audit(c, s.adminServ, "DNSBL %s %s", sub, d.Name)
		s.svc.LogAdmin(c.uid, s.adminServ, sub+" "+d.Name)
	default:
		s.as(c, "Syntax: DNSBL LIST | DNSBL CHECK <ip> | DNSBL ENABLE|DISABLE <name>")
	}
}

package server

import (
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// emit is how the server changes the network: it applies ev, tells the
// local clients who should see it, and hands ev to every sink (server links,
// tests). Command handlers check permissions and send their
// own numerics; everything others see comes from here, so a change that
// arrives over a link later reaches local clients the same way.
func (s *Server) emit(ev state.Event) error {
	org := s.origin // for this event only, not what it sets off
	s.origin = nil
	if s.beforeEmit != nil {
		s.beforeEmit(ev)
	}
	secure := s.beforeModeEvent(ev)
	deliver := s.prepare(ev)
	watch := s.monitorPrepare(ev)
	histGone := s.historyChannels(ev)
	if err := s.net.Apply(ev); err != nil {
		return err
	}
	s.groupsAfter(ev)
	if deliver != nil {
		deliver()
	}
	if watch != nil {
		watch()
	}
	if cm, ok := ev.(*state.ChannelMode); ok {
		s.noteTimedBans(cm)
		s.historyModeChanged(cm)
	}
	s.dropGoneHistory(histGone)
	s.linkOut(ev, org)
	for _, sink := range s.sinks {
		sink(ev)
	}
	s.afterModeEvent(ev, secure)
	return nil
}

// prepare looks at the network before ev changes it and returns what
// delivers ev afterwards. Leaving events need the old member lists, nick
// changes the old prefix.
func (s *Server) prepare(ev state.Event) func() {
	switch e := ev.(type) {
	case *state.UserQuit:
		u := s.net.UserByUID(e.UID)
		if u == nil {
			return nil
		}
		o := s.out(u, "QUIT", e.Reason).text()
		to := s.net.Neighbours(u)
		return func() {
			s.deliverAll(to, o)
			s.addWhowas(u)
		}
	case *state.NickChange:
		u := s.net.UserByUID(e.UID)
		if u == nil {
			return nil
		}
		o := s.out(u, "NICK", e.Nick)
		renamed := irc.Fold(u.Nick) != irc.Fold(e.Nick) // not case only
		oldNick := u.Nick
		return func() {
			s.addWhowasNick(e.Old, u)
			if renamed {
				s.acceptForget(u.UID)
			}
			s.toNeighbours(u, o, true)
			s.snoNick(u, oldNick)
		}
	case *state.Join:
		return func() {
			u, ch := s.net.UserByUID(e.UID), s.net.Channel(e.Channel)
			join := s.out(u, "JOIN", ch.Name)
			join.extParams = []string{ch.Name, accountOrStar(u), u.Realname}
			// +D: only they see it, until they talk; +u: only the ops do.
			to := seers(ch, u)
			s.deliverAll(to, join)
			if u.Away != "" {
				away := s.out(u, "AWAY", u.Away).text()
				away.needCap = "away-notify"
				for _, o := range to {
					if o != u {
						s.deliverTo(o, away)
					}
				}
			}
		}
	case *state.Part:
		u, ch := s.net.UserByUID(e.UID), s.net.Channel(e.Channel)
		if u == nil || ch == nil {
			return nil
		}
		params := []string{ch.Name}
		if e.Reason != "" {
			params = append(params, e.Reason)
		}
		o := s.out(u, "PART", params...)
		o.msg.Trailing = e.Reason != ""
		to := seers(ch, u)
		return func() { s.deliverAll(to, o) }
	case *state.Kick:
		t, ch := s.net.UserByUID(e.UID), s.net.Channel(e.Channel)
		if t == nil || ch == nil {
			return nil
		}
		o := s.outFrom(e.Source, "KICK", ch.Name, t.Nick, e.Reason).text()
		to := seers(ch, t)
		if src := s.net.UserByUID(e.Source); src != nil && src != t && ch.Member(t) != nil && !ch.Sees(src, ch.Member(t)) {
			to = append(to, src)
		}
		return func() { s.deliverAll(to, o) }
	case *state.Reveal:
		return func() {
			u, ch := s.net.UserByUID(e.UID), s.net.Channel(e.Channel)
			if u == nil || ch == nil {
				return
			}
			join := s.out(u, "JOIN", ch.Name)
			join.extParams = []string{ch.Name, accountOrStar(u), u.Realname}
			for _, o := range seers(ch, u) {
				if o == u {
					continue
				}
				s.deliverTo(o, join)
				if u.Away != "" {
					away := s.out(u, "AWAY", u.Away).text()
					away.needCap = "away-notify"
					s.deliverTo(o, away)
				}
			}
		}
	case *state.Topic:
		return func() {
			ch := s.net.Channel(e.Channel)
			s.broadcast(ch, s.outFrom(e.Source, "TOPIC", ch.Name, e.Text).text(), nil)
		}
	case *state.ChannelMode:
		name := e.Channel
		if ch := s.net.Channel(e.Channel); ch != nil {
			name = ch.Name
		}
		return func() {
			ch := s.net.Channel(e.Channel)
			for _, line := range modeLines(fromState(e.Changes)) {
				o := s.outFrom(e.Source, "MODE", append([]string{name}, line...)...)
				if ch == nil { // -P closed the empty channel: tell whoever did it
					if src := s.net.UserByUID(e.Source); src != nil {
						s.deliverTo(src, o)
					}
					continue
				}
				s.broadcast(ch, o, nil)
			}
		}
	case *state.UserMode:
		return func() {
			u := s.net.UserByUID(e.UID)
			c := s.clientOf(u)
			if c == nil || len(e.Changes) == 0 {
				return
			}
			src := s.cfg.Server.Name
			if e.Source == e.UID {
				src = u.Nick
			} else if o := s.net.UserByUID(e.Source); o != nil {
				src = o.Prefix()
			}
			c.send(irc.Message{Source: src, Command: "MODE", Params: []string{u.Nick, formatModes(fromState(e.Changes))[0]}}.String())
		}
	case *state.Away:
		u := s.net.UserByUID(e.UID)
		if u == nil || u.Away == e.Message {
			return nil
		}
		return func() {
			o := s.out(u, "AWAY")
			if e.Message != "" {
				o = s.out(u, "AWAY", e.Message).text()
			}
			o.needCap = "away-notify"
			s.toNeighbours(u, o, false)
			s.toWatchers(u, o)
		}
	case *state.Login:
		return func() {
			u := s.net.UserByUID(e.UID)
			o := s.out(u, "ACCOUNT", accountOrStar(u))
			o.needCap = "account-notify"
			s.toNeighbours(u, o, true)
			s.toWatchers(u, o)
		}
	case *state.HostChange:
		u := s.net.UserByUID(e.UID)
		if u == nil {
			return nil
		}
		ident := u.Ident
		if e.Ident != "" {
			ident = e.Ident
		}
		if u.Host == e.Host && ident == u.Ident {
			return nil
		}
		o := s.out(u, "CHGHOST", ident, e.Host)
		o.needCap = "chghost"
		return func() { s.toNeighbours(u, o, true); s.toWatchers(u, o) }
	case *state.RealnameChange:
		u := s.net.UserByUID(e.UID)
		if u == nil || u.Realname == e.Realname {
			return nil
		}
		return func() {
			o := s.out(u, "SETNAME", e.Realname).text()
			o.needCap = "setname"
			s.toNeighbours(u, o, true)
			s.toWatchers(u, o)
		}
	case *state.Invite:
		if e.Remove {
			return func() {
				name := e.Channel
				if ch := s.net.Channel(e.Channel); ch != nil {
					name = ch.Name
				}
				by := s.cfg.Server.Name
				if u := s.net.UserByUID(e.Source); u != nil {
					by = u.Nick
				}
				if tc := s.clients[e.UID]; tc != nil && tc.user != nil {
					s.reply(tc, "493", "You were uninvited from "+name+" by "+by)
				}
			}
		}
		return func() {
			t := s.net.UserByUID(e.UID)
			name := e.Channel
			if ch := s.net.Channel(e.Channel); ch != nil {
				name = ch.Name
				notify := s.outFrom(e.Source, "INVITE", t.Nick, ch.Name)
				notify.needCap = "invite-notify"
				for _, m := range ch.Members {
					if m.AtLeast(state.RankHalfop) && m.User.UID != e.Source {
						s.deliverTo(m.User, notify)
					}
				}
			}
			s.deliverTo(t, s.outFrom(e.Source, "INVITE", t.Nick, name))
		}
	}
	return nil
}

// outFrom starts a message from the user with uid, or from the server when
// there is none.
func (s *Server) outFrom(uid, cmd string, params ...string) *outMsg {
	if u := s.net.UserByUID(uid); u != nil {
		return s.out(u, cmd, params...)
	}
	o := s.out(&state.User{Nick: s.cfg.Server.Name}, cmd, params...)
	o.msg.Source = s.cfg.Server.Name
	return o
}

func members(ch *state.Channel) []*state.User {
	out := make([]*state.User, 0, len(ch.Members))
	for _, m := range ch.Members {
		out = append(out, m.User)
	}
	return out
}

func (s *Server) deliverAll(to []*state.User, o *outMsg) {
	for _, u := range to {
		s.deliverTo(u, o)
	}
}

// modeLines splits changes into MODE parameter lists of at most
// maxModeParams arguments each.
func modeLines(changes []modeChange) [][]string {
	var out [][]string
	for len(changes) > 0 {
		n, params := 0, 0
		for n < len(changes) {
			if changes[n].arg != "" {
				if params == maxModeParams {
					break
				}
				params++
			}
			n++
		}
		out = append(out, formatModes(changes[:n]))
		changes = changes[n:]
	}
	return out
}

func fromState(list []state.ModeChange) []modeChange {
	out := make([]modeChange, len(list))
	for i, m := range list {
		out[i] = modeChange{m.Add, m.Mode, m.Arg}
	}
	return out
}

// umodes builds user mode changes like "+os".
func umodes(add bool, modes string) []state.ModeChange {
	out := make([]state.ModeChange, len(modes))
	for i := range modes {
		out[i] = state.ModeChange{Add: add, Mode: modes[i]}
	}
	return out
}

package server

import (
	"math/rand/v2"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
)

// Small options: the oper and bot MOTDs, RULES, a quote on connect, a
// hidden server list, modes and channels at /oper, switched-off commands
// and who may make channels.

const (
	errNoOperMotd = "425"
	rplRules      = "232"
	rplRulesStart = "308"
	rplRulesEnd   = "309"
	errNoRules    = "434"
)

func init() {
	commands["OPERMOTD"] = command{0, false, (*Server).cmdOperMotd}
	commands["BOTMOTD"] = command{0, false, (*Server).cmdBotMotd}
	commands["RULES"] = command{0, false, (*Server).cmdRules}
	helpTopics["OPERMOTD"] = []string{"OPERMOTD", "Shows the message of the day for opers (opers)."}
	helpTopics["BOTMOTD"] = []string{"BOTMOTD", "Shows the message of the day for bots."}
	helpTopics["RULES"] = []string{"RULES", "Shows the rules of this network."}
}

// motdLike sends lines the way MOTD is sent, under title.
func (s *Server) motdLike(c *Client, title, cmd string, lines []string) {
	s.reply(c, irc.RplMotdStart, "- "+s.cfg.Server.Name+" "+title+" -")
	for _, l := range lines {
		s.reply(c, irc.RplMotd, "- "+l)
	}
	s.reply(c, irc.RplEndOfMotd, "End of /"+cmd+" command.")
}

func (s *Server) cmdOperMotd(c *Client, m irc.Message) {
	if !s.needOper(c) {
		return
	}
	lines := config.TextLines(s.cfg.MOTD.OperFile, s.cfg.MOTD.OperText)
	if len(lines) == 0 {
		s.reply(c, errNoOperMotd, "OPERMOTD File is missing")
		return
	}
	s.motdLike(c, "IRC Operator Message of the Day", "OPERMOTD", lines)
}

func (s *Server) cmdBotMotd(c *Client, m irc.Message) {
	lines := config.TextLines(s.cfg.MOTD.BotFile, s.cfg.MOTD.BotText)
	if len(lines) == 0 {
		s.notice(c, "BOTMOTD File not found")
		return
	}
	s.motdLike(c, "Bot Message of the Day", "BOTMOTD", lines)
}

func (s *Server) cmdRules(c *Client, m irc.Message) {
	lines := config.TextLines(s.cfg.MOTD.RulesFile, s.cfg.MOTD.RulesText)
	if len(lines) == 0 {
		s.reply(c, errNoRules, "RULES File is missing")
		return
	}
	s.reply(c, rplRulesStart, "- "+s.cfg.Server.Name+" Server Rules -")
	for _, l := range lines {
		s.reply(c, rplRules, "- "+l)
	}
	s.reply(c, rplRulesEnd, "End of RULES command.")
}

// randomQuote sends one line of [motd] quotes_file to someone who just
// connected.
func (s *Server) randomQuote(c *Client) {
	if s.cfg.MOTD.QuotesFile == "" {
		return
	}
	var quotes []string
	for _, l := range config.TextLines(s.cfg.MOTD.QuotesFile, "") {
		if l = strings.TrimSpace(l); l != "" {
			quotes = append(quotes, l)
		}
	}
	if len(quotes) > 0 {
		s.notice(c, quotes[rand.IntN(len(quotes))])
	}
}

// hideServers reports whether c only gets to see its own server.
func (s *Server) hideServers(c *Client) bool {
	return s.cfg.Server.HideServers && !c.isOper()
}

// operExtras runs after a fresh /oper: the oper MOTD, [server] oper_modes
// and oper_join.
func (s *Server) operExtras(c *Client) {
	if lines := config.TextLines(s.cfg.MOTD.OperFile, s.cfg.MOTD.OperText); len(lines) > 0 {
		s.motdLike(c, "IRC Operator Message of the Day", "OPERMOTD", lines)
	}
	if m := s.cfg.Server.OperModes; m != "" {
		s.setUserModeLine(c, c.uid, m)
	}
	for _, name := range s.operJoins(c.operFlags) {
		if s.clients[c.uid] != c || c.closed {
			return
		}
		host{s}.ForceJoin(c.uid, name)
	}
}

// operJoins are the channels an oper with flags joins at /oper: oper_join,
// then oper_join_flag for each of their flags, each channel once.
func (s *Server) operJoins(flags string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(list []string) {
		for _, name := range list {
			if k := irc.Fold(name); !seen[k] {
				seen[k] = true
				out = append(out, name)
			}
		}
	}
	add(s.cfg.Server.OperJoin)
	for _, f := range config.OperFlagLetters {
		if strings.ContainsRune(flags, f) {
			add(s.cfg.Server.OperJoinFlag[string(f)])
		}
	}
	return out
}

// autoJoin joins c, just connected, to [server] auto_join (UnrealIRCd's
// set::auto-join), unless they are in a group of auto_join_skip. It is a
// normal JOIN: bans, keys and limits still apply.
func (s *Server) autoJoin(c *Client) {
	if len(s.cfg.Server.AutoJoin) == 0 || s.inAnyGroup(c.user, s.cfg.Server.AutoJoinSkip, time.Now()) {
		return
	}
	for _, name := range s.cfg.Server.AutoJoin {
		if s.clients[c.uid] != c || c.closed {
			return
		}
		s.joinOne(c, name, "")
	}
}

// commandOff reports whether [limits] disabled_commands names cmd.
func (s *Server) commandOff(cmd string) bool {
	for _, d := range s.cfg.Limits.DisabledCommands {
		if strings.EqualFold(d, cmd) {
			return true
		}
	}
	return false
}

// createRefused says why c may not make a new channel ([channels]
// create), or "".
func (s *Server) createRefused(c *Client) string {
	if c.isOper() {
		return ""
	}
	switch s.cfg.Channels.CreateMode() {
	case "opers":
		return "Only IRC operators can create new channels on this network."
	case "registered":
		if c.user.Account == "" {
			return "You need to be logged in to NickServ to create a new channel."
		}
	}
	return ""
}

package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"hash"
	"sort"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// More small options: commands of your own that show a text
// ([[showfile]]), shortened commands, a redirect for browsers, a PING
// that new connections must answer, and EXTJWT tokens.

func init() {
	commands["EXTJWT"] = command{1, false, (*Server).cmdExtJWT}
	helpTopics["EXTJWT"] = []string{"EXTJWT <#channel|*> [service]", "Gives a signed token that tells another service who you are here."}
}

// ---- [[showfile]] ----

// showFile returns the [[showfile]] block for command name, or nil.
func (s *Server) showFile(name string) *config.ShowFile {
	for i := range s.cfg.ShowFiles {
		if strings.EqualFold(s.cfg.ShowFiles[i].Command, name) {
			return &s.cfg.ShowFiles[i]
		}
	}
	return nil
}

func (s *Server) runShowFile(c *Client, f *config.ShowFile) {
	name := strings.ToUpper(f.Command)
	if f.Opers && !s.needOper(c) {
		return
	}
	lines := config.TextLines(f.File, f.Text)
	if len(lines) == 0 {
		s.notice(c, name+": the text is missing")
		return
	}
	title := f.Title
	if title == "" {
		title = name
	}
	s.motdLike(c, title, name, lines)
}

// ---- shortened commands ----

// abbreviated turns "WHOW." into the one command that starts with WHOW.
// done is true when the answer was already sent (more than one fits).
func (s *Server) abbreviated(c *Client, name string) (full string, done bool) {
	if !s.cfg.Limits.Abbreviations || len(name) < 2 || !strings.HasSuffix(name, ".") {
		return "", false
	}
	start := strings.ToUpper(name[:len(name)-1])
	var fits []string
	for cmd := range commands {
		if strings.HasPrefix(cmd, start) {
			fits = append(fits, cmd)
		}
	}
	switch len(fits) {
	case 0:
		return "", false
	case 1:
		return fits[0], false
	}
	sort.Strings(fits)
	if len(fits) > 12 {
		fits = append(fits[:12], "...")
	}
	s.reply(c, irc.ErrUnknownCommand, name, "More than one command starts like that: "+strings.Join(fits, ", "))
	return "", true
}

// ---- browsers on an IRC port ----

// webRedirect answers a web browser that opened an IRC port by mistake.
func (s *Server) webRedirect(c *Client, m irc.Message) bool {
	to := s.cfg.Server.WebRedirect
	if to == "" {
		return false
	}
	switch m.Command {
	case "GET", "POST", "HEAD", "PUT", "OPTIONS":
	default:
		return false
	}
	for _, l := range []string{"HTTP/1.1 301 Moved Permanently", "Location: " + to, "Content-Length: 0", "Connection: close", ""} {
		c.queueLine(l + crlf)
	}
	s.quit(c, "This is an IRC server, not a website")
	return true
}

// ---- ping cookie ----

// pingCookie reports whether c still owes the answer to its first PING,
// and sends that PING the first time.
func (s *Server) pingCookie(c *Client) bool {
	if !s.cfg.Server.PingCookie || c.cookieOK {
		return false
	}
	if c.cookie == "" {
		b := make([]byte, 4)
		rand.Read(b)
		c.cookie = strings.ToUpper(hex.EncodeToString(b))
		c.send("PING :" + c.cookie)
		c.send(":" + s.cfg.Server.Name + " NOTICE * :*** If your connection stops here, type /quote PONG " + c.cookie)
	}
	return true
}

// ---- EXTJWT ----

func (s *Server) cmdExtJWT(c *Client, m irc.Message) {
	cfg := &s.cfg.ExtJWT
	if !cfg.On() {
		s.reply(c, irc.ErrUnknownCommand, "EXTJWT", "Unknown command")
		return
	}
	fail := func(code, about, text string) {
		c.send(irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: []string{"EXTJWT", code, about, text}, Trailing: true}.String())
	}
	secret, method, expire, service := cfg.Secret, cfg.Method, cfg.Expire.Duration, "*"
	if name := m.Param(1); name != "" && name != "*" {
		secret = ""
		for _, v := range cfg.Services {
			if strings.EqualFold(v.Name, name) {
				secret, service = v.Secret, v.Name
				if v.Method != "" {
					method = v.Method
				}
				if v.Expire.Duration > 0 {
					expire = v.Expire.Duration
				}
			}
		}
		if secret == "" {
			fail("NO_SUCH_SERVICE", name, "No such service")
			return
		}
	} else if secret == "" {
		fail("NO_SUCH_SERVICE", "*", "Give the name of a service")
		return
	}
	if expire <= 0 {
		expire = 30 * time.Second
	}
	u := c.user
	umodes := []string{}
	for _, l := range userModes {
		if u.HasMode(byte(l)) {
			umodes = append(umodes, string(l))
		}
	}
	claims := map[string]any{
		"exp":     time.Now().Add(expire).Unix(),
		"iss":     s.cfg.Server.Name,
		"sub":     u.Nick,
		"account": u.Account,
		"umodes":  umodes,
	}
	target := m.Param(0)
	if target != "*" {
		ch := s.net.Channel(target)
		var mem *state.Member
		if ch != nil {
			mem = ch.Member(u)
		}
		if ch == nil || (mem == nil && (ch.HasMode('s') || ch.HasMode('p'))) {
			fail("NO_SUCH_CHANNEL", target, "No such channel")
			return
		}
		target = ch.Name
		joined, cmodes := int64(0), []string{}
		if mem != nil {
			joined = mem.Joined.Unix()
			for _, l := range s.rankModes() {
				if mem.Ranks&state.RankForMode(byte(l)) != 0 {
					cmodes = append(cmodes, string(l))
				}
			}
		}
		claims["channel"], claims["joined"], claims["cmodes"] = ch.Name, joined, cmodes
	}
	token := signJWT(method, secret, claims)
	for len(token) > 200 {
		c.send(irc.Message{Source: s.cfg.Server.Name, Command: "EXTJWT", Params: []string{target, service, "*", token[:200]}}.String())
		token = token[200:]
	}
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "EXTJWT", Params: []string{target, service, token}}.String())
}

// signJWT makes a JSON Web Token signed with HMAC and a shared secret.
func signJWT(method, secret string, claims map[string]any) string {
	method = strings.ToUpper(method)
	var h func() hash.Hash
	switch method {
	case "HS384":
		h = sha512.New384
	case "HS512":
		h = sha512.New
	default:
		method, h = "HS256", sha256.New
	}
	enc := base64.RawURLEncoding
	head := enc.EncodeToString([]byte(`{"alg":"` + method + `","typ":"JWT"}`))
	body, _ := json.Marshal(claims)
	signed := head + "." + enc.EncodeToString(body)
	mac := hmac.New(h, []byte(secret))
	mac.Write([]byte(signed))
	return signed + "." + enc.EncodeToString(mac.Sum(nil))
}

package server

// Front: the client ports inside the gate process (internal/gate). It uses
// the same accept code as the server in one process (acceptor), so PROXY,
// TLS and WebSocket behave the same; it only hands clients on instead of
// giving them to the loop. It never touches server state.

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/gate"
	"github.com/fhazal/beeircd/internal/tlsutil"
)

// Front owns the client ports in the gate process.
type Front struct {
	deliver gate.Deliver
	acc     *acceptor
	wg      sync.WaitGroup // accept goroutines; nobody waits: the gate exits
	done    chan struct{}
	wait    atomic.Int64 // how long a TLS handshake may take, in nanoseconds
	deny    atomic.Pointer[denyList]

	mu      sync.Mutex // guards the rest; Apply runs one at a time
	closed  bool
	ports   []frontPort
	files   *gate.TLSFiles
	certs   *tlsutil.Reloader
	tlsConf *tls.Config
	certGen int
}

type frontPort struct {
	key string
	l   listener
}

// NewFront makes a Front with no ports; Apply opens them.
func NewFront(logger *log.Logger, deliver gate.Deliver) *Front {
	f := &Front{deliver: deliver, done: make(chan struct{})}
	f.wait.Store(int64(30 * time.Second))
	f.acc = &acceptor{log: logger, wg: &f.wg, done: f.done, hand: f.hand, refuse: f.refuse, refuseIP: f.refuseIP}
	return f
}

// Apply makes the open ports match spec: ports in it are opened or kept,
// the others closed. It never waits for a client.
func (f *Front) Apply(spec gate.Spec) gate.Result {
	res := gate.Result{Addrs: make([]string, len(spec.Ports)), Errors: make([]string, len(spec.Ports))}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		for i := range res.Errors {
			res.Errors[i] = "the gate is stopping"
		}
		return res
	}
	if spec.Wait > 0 {
		f.wait.Store(int64(spec.Wait))
	}
	f.deny.Store(newDenyList(spec.Deny))
	if err := f.setTLS(spec); err != nil {
		res.Err = err.Error()
		return res
	}
	// Keep a port whose settings didn't change (a TLS one only with the
	// same certificate setup); close the rest before opening new ones, so
	// a port can move between settings.
	old := make(map[string]listener, len(f.ports))
	want := make(map[string]bool, len(spec.Ports))
	for _, c := range spec.Ports {
		want[portKey(c)] = true
	}
	for _, p := range f.ports {
		if !want[p.key] || (p.l.tls && p.l.tlsConf != f.tlsConf) {
			p.l.Close()
			continue
		}
		old[p.key] = p.l
	}
	f.ports = f.ports[:0]
	for i, c := range spec.Ports {
		k := portKey(c)
		l, ok := old[k]
		if ok {
			delete(old, k)
		} else {
			if c.TLS && f.tlsConf == nil {
				res.Errors[i] = "no certificate for a TLS port"
				continue
			}
			ln, err := net.Listen("tcp", c.Address)
			if err != nil {
				res.Errors[i] = err.Error()
				continue
			}
			l = newListener(c, ln, f.tlsConf)
			f.wg.Add(1)
			go f.acc.acceptLoop(l)
		}
		f.ports = append(f.ports, frontPort{k, l})
		res.Addrs[i] = l.Addr().String()
	}
	for _, l := range old { // the same port twice in spec: never happens
		l.Close()
	}
	return res
}

// setTLS loads the certificate spec names, or reads it again when the
// server did (CertGen).
func (f *Front) setTLS(spec gate.Spec) error {
	if spec.TLS == nil {
		return nil
	}
	if f.certs == nil || *f.files != *spec.TLS {
		certs, err := tlsutil.NewReloader(spec.TLS.Cert, spec.TLS.Key, spec.TLS.SelfSigned, spec.TLS.Host)
		if err != nil {
			return err
		}
		files := *spec.TLS
		f.certs, f.files, f.tlsConf, f.certGen = certs, &files, certs.Config(), spec.CertGen
		return nil
	}
	if spec.CertGen != f.certGen {
		if err := f.certs.Reload(); err != nil {
			return err
		}
		f.certGen = spec.CertGen
	}
	return nil
}

// Close stops accepting. Connected clients stay.
func (f *Front) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	close(f.done)
	for _, p := range f.ports {
		p.l.Close()
	}
	f.ports = nil
}

// refuse closes a client the server refuses anyway (Spec.Deny) before
// any TLS or WebSocket work, and tells the server, which counts and logs
// it as its own refusal. True: it was refused.
func (f *Front) refuse(conn net.Conn, l listener) bool {
	d := f.deny.Load()
	if d == nil {
		return false
	}
	ip, ok := addrOf(conn.RemoteAddr())
	if !ok || !d.has(ip, time.Now()) {
		return false
	}
	info := gate.Info{Remote: conn.RemoteAddr().String(), Local: conn.LocalAddr().String(), TLS: l.tls, WebSocket: l.websocket}
	conn.Close()
	f.deliver(nil, info)
	return true
}

// refuseIP is refuse for a visitor behind a proxy on a WebSocket port: ip
// is the address from the proxy's headers, read before the upgrade is
// answered. The server is told the visitor's address, not the proxy's.
func (f *Front) refuseIP(ip net.IP, conn net.Conn, l listener) bool {
	d := f.deny.Load()
	a, ok := netip.AddrFromSlice(ip)
	if d == nil || !ok || !d.has(a.Unmap(), time.Now()) {
		return false
	}
	f.deliver(nil, gate.Info{Remote: (&net.TCPAddr{IP: ip}).String(), Local: conn.LocalAddr().String(), TLS: l.tls, WebSocket: true})
	return true
}

// denyList is Spec.Deny, ready for lookups: single addresses in a map,
// wider prefixes in a list.
type denyList struct {
	ips  map[netip.Addr]int64 // until, Unix ms; 0: no end
	nets []denyNet
}

type denyNet struct {
	p     netip.Prefix
	until int64
}

// newDenyList reads Spec.Deny; nil when it is empty. Entries that don't
// parse are skipped.
func newDenyList(in []gate.Deny) *denyList {
	if len(in) == 0 {
		return nil
	}
	d := &denyList{ips: make(map[netip.Addr]int64)}
	for _, e := range in {
		p, err := netip.ParsePrefix(e.Net)
		if err != nil {
			continue
		}
		if p.IsSingleIP() {
			d.ips[p.Addr()] = e.Until
		} else {
			d.nets = append(d.nets, denyNet{p, e.Until})
		}
	}
	return d
}

// has reports whether ip is refused at now. ip is unmapped, as the server
// sees it.
func (d *denyList) has(ip netip.Addr, now time.Time) bool {
	ms := now.UnixMilli()
	if until, ok := d.ips[ip]; ok && (until == 0 || ms < until) {
		return true
	}
	for _, n := range d.nets {
		if (n.until == 0 || ms < n.until) && n.p.Contains(ip) {
			return true
		}
	}
	return false
}

// addrOf is the IP of a client address, unmapped (an IPv4 client on an
// IPv6 socket is its IPv4 address, as the server sees it).
func addrOf(a net.Addr) (netip.Addr, bool) {
	if ta, ok := a.(*net.TCPAddr); ok {
		ip, ok := netip.AddrFromSlice(ta.IP)
		return ip.Unmap(), ok
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// hand takes a client the acceptor made ready. A TLS client shakes hands
// first (in its own goroutine), so the server learns its certificate.
func (f *Front) hand(conn net.Conn, isTLS bool) bool {
	if tc, ok := conn.(*tls.Conn); ok {
		go f.handshake(tc)
		return true
	}
	f.send(conn, isTLS)
	return true
}

func (f *Front) handshake(tc *tls.Conn) {
	tc.SetDeadline(time.Now().Add(time.Duration(f.wait.Load())))
	if err := tc.Handshake(); err != nil {
		tc.Close()
		return
	}
	tc.SetDeadline(time.Time{})
	f.send(tc, true)
}

// send hands one ready client to the server process with what the gate
// knows about it.
func (f *Front) send(conn net.Conn, isTLS bool) {
	info := gate.Info{Remote: conn.RemoteAddr().String(), Local: conn.LocalAddr().String(), TLS: isTLS}
	switch c := conn.(type) {
	case *tls.Conn:
		st := c.ConnectionState()
		info.Cipher = tls.CipherSuiteName(st.CipherSuite)
		info.CertFP = certFP(st)
	case *wsConn:
		info.WebSocket = true // no certificate, as in one process
	}
	if !f.deliver(conn, info) {
		conn.Close()
	}
}

// portKey tells two port settings apart.
func portKey(c config.Listen) string { return fmt.Sprintf("%#v", c) }

// certFP is the SHA-256 of the client's certificate in hex, or "".
func certFP(st tls.ConnectionState) string {
	if len(st.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(st.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

package server

// The gate refuses Z-lined and throttled IPs itself, before any TLS
// handshake or WebSocket upgrade. This server tells it which: the ZLINEs
// on an IP or a CIDR that no ELINE cuts into (services GateZlines), and
// each IP this server refused (a ZLINE with a wider mask, or the connect
// throttle) for as long as it stays refused. The gate reports each client
// it refused (gateRefused), so logs, notices and throttle strikes come out
// as they do without the gate.

import (
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/fhazal/beeircd/internal/gate"
)

const (
	// maxGateDeny bounds the list sent to the gate (a Sync message has to
	// stay under 64 KB); the server refuses the rest itself, after TLS.
	maxGateDeny = 500
	// maxGateLearned bounds the IPs remembered for it.
	maxGateLearned = 1000
	// gateDenyDelay gathers changes into one Sync.
	gateDenyDelay = 100 * time.Millisecond
)

type gateDenyState struct {
	learned map[string]time.Time // refused IPs, when learned
	sent    []gate.Deny          // the list the gate has
	pending bool                 // a syncGateDeny is on its way
}

// gateLearn notes that this server refused ip, so the gate refuses it next
// time.
func (s *Server) gateLearn(ip string) {
	d := &s.gateDeny
	if s.gate == nil {
		return
	}
	if _, ok := d.learned[ip]; ok || len(d.learned) >= maxGateLearned {
		return
	}
	if d.learned == nil {
		d.learned = make(map[string]time.Time)
	}
	d.learned[ip] = time.Now()
	s.gateDenyChanged()
}

// gateDenyChanged sends the gate a new list soon (bans changed).
func (s *Server) gateDenyChanged() {
	if s.gate == nil || s.gateDeny.pending {
		return
	}
	s.gateDeny.pending = true
	time.AfterFunc(gateDenyDelay, func() { s.post(s.syncGateDeny) })
}

// syncGateDeny sends the gate the list when it changed.
func (s *Server) syncGateDeny() {
	d := &s.gateDeny
	d.pending = false
	if s.gate == nil || s.hand.started {
		return
	}
	list := s.gateDenyList(time.Now())
	if slices.Equal(list, d.sent) {
		return
	}
	old := d.sent
	d.sent = list
	if _, _, err := s.gateSync(s.listenConfs()); err != nil {
		d.sent = old
		s.log.Print(err)
	}
}

// gateDenyList is the list for the gate: the ZLINEs it can apply, then the
// learned IPs that are still refused, newest first. Learned IPs that are
// no longer refused are forgotten.
func (s *Server) gateDenyList(now time.Time) []gate.Deny {
	var out []gate.Deny
	for _, b := range s.svc.GateZlines() {
		if len(out) == maxGateDeny {
			return out
		}
		out = append(out, gate.Deny{Net: b.Net.String(), Until: unixMs(b.Until)})
	}
	type entry struct {
		ip    netip.Addr
		at    time.Time
		until time.Time
	}
	var es []entry
	for ip, at := range s.gateDeny.learned {
		a, err := netip.ParseAddr(ip)
		until, ok := s.refusedUntil(ip, now)
		if err != nil || a.Zone() != "" || !ok {
			delete(s.gateDeny.learned, ip)
			continue
		}
		es = append(es, entry{a.Unmap(), at, until})
	}
	slices.SortFunc(es, func(x, y entry) int {
		if c := y.at.Compare(x.at); c != 0 {
			return c
		}
		return x.ip.Compare(y.ip)
	})
	for _, e := range es {
		if len(out) == maxGateDeny {
			break
		}
		out = append(out, gate.Deny{Net: netip.PrefixFrom(e.ip, e.ip.BitLen()).String(), Until: unixMs(e.until)})
	}
	return out
}

// refusedUntil reports whether a new connection from ip is refused now
// (a ZLINE, or the connect throttle), and until when (zero: no end).
func (s *Server) refusedUntil(ip string, now time.Time) (time.Time, bool) {
	if z := s.svc.ZlineFor(ip); z != nil {
		return s.svc.BanEnd(z), true
	}
	if until, ok := s.throttleUntil(ip, now); ok {
		return until, true
	}
	return time.Time{}, false
}

// throttleUntil reports whether the connect throttle refuses the next
// connection from ip, and until when.
func (s *Server) throttleUntil(ip string, now time.Time) (time.Time, bool) {
	n, per, ok := s.cfg.Limits.ConnectLimit()
	if !ok || s.throttleExempt(ip) {
		return time.Time{}, false
	}
	h := s.throttle.hits[ip]
	if h == nil || h.n < n || now.Sub(h.start) >= per {
		return time.Time{}, false
	}
	return h.start.Add(per), true
}

// gateRefused runs on the loop for a client the gate refused (closed
// before TLS): it does what newClient does for a Z-lined or throttled
// client, so the logs, notices and throttle strikes are the same.
func (s *Server) gateRefused(ip string) {
	now := time.Now()
	if z := s.svc.ZlineFor(ip); z != nil {
		s.svc.LogBanHit(z.Kind, z.Mask, ip, z.SetBy, z.Reason)
		s.sno('x', "Z-line %s stopped a connection from %s", z.Mask, ip)
		return
	}
	if _, ok := s.throttleUntil(ip, now); ok {
		s.throttleCount(ip, now)
		return
	}
	s.gateDenyChanged() // the gate's list is out of date
}

// gateRefusedIP is the IP of a client the gate refused, written as
// newClient writes it.
func gateRefusedIP(r *gate.Refused) string {
	host, _, err := net.SplitHostPort(r.Info.Remote)
	if err != nil {
		return r.Info.Remote
	}
	return host
}

func unixMs(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return max(t.UnixMilli(), 1)
}

package server

// The server process behind the gate (internal/gate): the gate holds the
// client ports and hands each client over; this file is the server's side
// of that. In one-process mode (s.gate == nil) none of it runs.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/gate"
)

// gatePort stands for a client port the gate holds open. It knows the
// address; its clients arrive through gateLoop, so Accept never returns one.
type gatePort struct{ addr net.Addr }

func (p gatePort) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (p gatePort) Close() error              { return nil } // syncGate closes it in the gate
func (p gatePort) Addr() net.Addr            { return p.addr }

// openPorts opens the configured client ports, here or in the gate.
func (s *Server) openPorts(confs []config.Listen) error {
	if s.gate == nil {
		for _, c := range confs {
			ln, err := net.Listen("tcp", c.Address)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", c.Address, err)
			}
			s.listeners = append(s.listeners, newListener(c, ln, s.tlsConf))
		}
		return nil
	}
	s.gateDeny.sent = s.gateDenyList(time.Now()) // the ZLINEs there are already
	ls, errs, err := s.gateSync(confs)
	if err != nil {
		return err
	}
	for i, e := range errs {
		if e != "" {
			return fmt.Errorf("listen on %s: %s", confs[i].Address, e)
		}
	}
	s.listeners = ls
	return nil
}

// openPort opens one more client port (AdminServ PORT ADD). The error is
// the one net.Listen gave, here or in the gate.
func (s *Server) openPort(conf config.Listen) (listener, error) {
	if s.gate == nil {
		ln, err := net.Listen("tcp", conf.Address)
		if err != nil {
			return listener{}, err
		}
		return newListener(conf, ln, s.tlsConf), nil
	}
	ls, errs, err := s.gateSync(append(s.listenConfs(), conf))
	if err != nil {
		return listener{}, err
	}
	if e := errs[len(errs)-1]; e != "" {
		return listener{}, errors.New(e)
	}
	return ls[len(ls)-1], nil
}

// listenConfs returns the settings of the open client ports.
func (s *Server) listenConfs() []config.Listen {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	confs := make([]config.Listen, len(s.listeners))
	for i, l := range s.listeners {
		confs[i] = l.conf
	}
	return confs
}

// gateSync asks the gate to have exactly these client ports open, with the
// current certificate. Per port it returns a listener (the bound address
// only) and the error text, "" when it is open; err is for a gate that
// didn't answer or a certificate it couldn't load (no port changed then).
func (s *Server) gateSync(confs []config.Listen) ([]listener, []string, error) {
	spec := gate.Spec{Ports: confs, CertGen: s.certGen, Wait: s.cfg.Limits.RegisterTimeout.Duration, Deny: s.gateDeny.sent}
	if s.certs != nil {
		spec.TLS = s.certFiles
	}
	res, err := s.gate.Sync(spec)
	if err != nil {
		return nil, nil, fmt.Errorf("gate: %w", err)
	}
	if res.Err != "" {
		return nil, nil, fmt.Errorf("gate: the certificate didn't load: %s", res.Err)
	}
	ls := make([]listener, len(confs))
	for i, c := range confs {
		var addr net.Addr = &net.TCPAddr{}
		if ap, err := netip.ParseAddrPort(res.Addrs[i]); err == nil {
			addr = net.TCPAddrFromAddrPort(ap)
		}
		ls[i] = newListener(c, gatePort{addr}, s.tlsConf)
	}
	return ls, res.Errors, nil
}

// syncGate tells the gate the client ports and certificate as they are
// now: after PORT DEL, a failed PORT ADD, a rehash or a new certificate.
func (s *Server) syncGate() {
	if s.gate == nil {
		return
	}
	confs := s.listenConfs()
	_, errs, err := s.gateSync(confs)
	if err != nil {
		s.log.Print(err)
		return
	}
	for i, e := range errs {
		if e != "" {
			s.log.Printf("gate: listen on %s: %s", confs[i].Address, e)
		}
	}
}

// certsChanged runs on the loop after the certificate was read again, so
// the gate's TLS ports read it too.
func (s *Server) certsChanged() {
	s.certGen++
	s.syncGate()
}

// gateLoop takes the clients the gate hands over, like acceptLoop.
func (s *Server) gateLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.gate.Accept()
		if errors.Is(err, gate.ErrHandover) {
			// The gate wants this server's clients for the next server
			// process. No client comes after this, and every client that
			// came before it is on the loop already.
			s.post(s.startHandover)
			return
		}
		var refused *gate.Refused
		if errors.As(err, &refused) {
			ip := gateRefusedIP(refused)
			s.post(func() { s.gateRefused(ip) })
			continue
		}
		if err != nil {
			return // closed, or the gate is gone (main stops the server)
		}
		isTLS := false
		if gc, ok := conn.(*gate.Conn); ok {
			isTLS = gc.Info.TLS
		}
		if !s.handToLoop(conn, isTLS) {
			conn.Close()
			return
		}
	}
}

package server

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/geoip"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// GeoIP: each user's country and network (ASN), looked up on this server
// in DB-IP Lite (downloaded once a month) or MaxMind files. For ~C: and
// ~A: bans and the WHOIS lines opers see.

type geoState struct {
	set     geoip.Set
	first   time.Duration // delay before the first download check (tests: short)
	every   time.Duration
	client  *http.Client
	lastErr string
	now     func() time.Time
}

// startGeoIP loads the database files (missing ones are fetched later)
// and starts the daily check for new ones.
func (s *Server) startGeoIP() {
	if !s.cfg.GeoIP.On() {
		return
	}
	paths := s.geoPaths()
	for i, kind := range geoip.Kinds {
		db, err := geoip.Open(paths[i])
		if err != nil {
			continue // not there yet: the download brings it
		}
		s.log.Printf("geoip: %s database %s, made %s", kind, db.Type, time.Unix(int64(db.Built), 0).UTC().Format("2006-01-02"))
		s.geoSet(kind, db)
	}
	if !s.cfg.GeoIP.DownloadOn() {
		if s.geo.set.Country == nil && s.geo.set.ASN == nil {
			s.log.Printf("geoip: no database at %s or %s (download is off)", paths[0], paths[1])
		}
		return
	}
	if s.geo.first == 0 {
		s.geo.first = time.Minute
	}
	if s.geo.every == 0 {
		s.geo.every = 24 * time.Hour
	}
	if s.geo.client == nil {
		s.geo.client = &http.Client{Timeout: 2 * time.Minute}
	}
	if s.geo.now == nil {
		s.geo.now = time.Now
	}
	s.wg.Add(1)
	go s.geoLoop(paths)
}

func (s *Server) geoPaths() []string {
	country, asn := s.cfg.GeoIPFiles()
	return []string{country, asn}
}

func (s *Server) geoSet(kind string, db *geoip.DB) {
	if kind == "country" {
		s.geo.set.Country = db
	} else {
		s.geo.set.ASN = db
	}
}

// geoLoop fetches a database that is missing or over 35 days old, once a
// day at most.
func (s *Server) geoLoop(paths []string) {
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-s.done
		cancel()
	}()
	wait := s.geo.first
	for {
		select {
		case <-s.done:
			return
		case <-time.After(wait):
		}
		wait = s.geo.every
		for i, kind := range geoip.Kinds {
			stale := make(chan bool, 1)
			s.post(func() { stale <- geoip.Stale(s.geoDB(kind), s.geo.now()) })
			select {
			case <-s.done:
				return
			case old := <-stale:
				if !old {
					continue
				}
			}
			db, err := geoip.Download(ctx, s.geo.client, kind, paths[i], s.geo.now())
			if ctx.Err() != nil {
				return
			}
			s.post(func() { s.geoDownloaded(kind, db, err) })
		}
	}
}

func (s *Server) geoDB(kind string) *geoip.DB {
	if kind == "country" {
		return s.geo.set.Country
	}
	return s.geo.set.ASN
}

func (s *Server) geoDownloaded(kind string, db *geoip.DB, err error) {
	if err != nil {
		if err.Error() != s.geo.lastErr {
			s.geo.lastErr = err.Error()
			s.log.Printf("geoip: %v", err)
		}
		return
	}
	s.geo.lastErr = ""
	s.geoSet(kind, db)
	s.log.Printf("geoip: new %s database (%s)", kind, db.Type)
	for _, u := range s.net.Users() {
		s.geoFill(u)
	}
}

// geoFill sets u's country and network from its IP.
func (s *Server) geoFill(u *state.User) {
	if u.Service || u.IP == "" {
		return
	}
	info := s.geo.set.Lookup(u.IP)
	if info.Country != "" || u.Country == "" {
		u.Country = info.Country
	}
	if info.ASN != 0 || u.ASN == 0 {
		u.ASN, u.ASOrg = info.ASN, info.ASOrg
	}
}

// whoisGeo adds the country and network lines (UnrealIRCd's 344 and 569).
func (s *Server) whoisGeo(u *state.User, reply func(code string, p ...string)) {
	if u.Country != "" {
		name := s.geo.set.Lookup(u.IP).Name
		if name == "" {
			name = u.Country
		}
		reply(irc.RplWhoisCountry, u.Nick, u.Country, "is connecting from "+name)
	}
	if u.ASN != 0 {
		text := "is connecting from AS" + strconv.FormatUint(uint64(u.ASN), 10)
		if u.ASOrg != "" {
			text += " [" + u.ASOrg + "]"
		}
		reply(irc.RplWhoisASN, u.Nick, strconv.FormatUint(uint64(u.ASN), 10), text)
	}
}

// whereMax is how many countries and networks the panel gets; the rest
// are counted together.
const whereMax = 50

// panelWhere counts the people of the network by country and network;
// nil when GeoIP is off.
func (s *Server) panelWhere() *control.Where {
	if !s.geoOn() {
		return nil
	}
	out := &control.Where{Countries: []control.Place{}, Networks: []control.Place{}}
	if db := s.geo.set.Country; db != nil {
		out.Source, out.Built = db.Type, time.Unix(int64(db.Built), 0).UTC()
	} else if db := s.geo.set.ASN; db != nil {
		out.Source, out.Built = db.Type, time.Unix(int64(db.Built), 0).UTC()
	}
	countries, networks := map[string]*control.Place{}, map[uint32]*control.Place{}
	for _, u := range s.net.Users() {
		if u.Service {
			continue
		}
		out.Total++
		if u.Country == "" {
			out.NoCountry++
		} else if p := countries[u.Country]; p != nil {
			p.People++
		} else {
			name := s.geo.set.Lookup(u.IP).Name
			if name == "" {
				name = u.Country
			}
			countries[u.Country] = &control.Place{Code: u.Country, Name: name, People: 1}
		}
		if u.ASN == 0 {
			out.NoNetwork++
		} else if p := networks[u.ASN]; p != nil {
			p.People++
		} else {
			networks[u.ASN] = &control.Place{Code: "AS" + strconv.FormatUint(uint64(u.ASN), 10), Name: u.ASOrg, People: 1}
		}
	}
	out.Countries, out.MoreCountries = topPlaces(countries)
	out.Networks, out.MoreNetworks = topPlaces(networks)
	return out
}

// topPlaces sorts the places, biggest first (then by code), and keeps
// whereMax of them; more is the people in the rest.
func topPlaces[K comparable](m map[K]*control.Place) (list []control.Place, more int) {
	list = make([]control.Place, 0, len(m))
	for _, p := range m {
		list = append(list, *p)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].People != list[j].People {
			return list[i].People > list[j].People
		}
		return list[i].Code < list[j].Code
	})
	if len(list) > whereMax {
		for _, p := range list[whereMax:] {
			more += p.People
		}
		list = list[:whereMax]
	}
	return list, more
}

package server

// Hand-over: one server process passes its clients to the next one, so an
// upgrade doesn't disconnect anybody. It only works behind the gate
// (internal/gate), which keeps the client ports, the TLS sessions and the
// WebSocket framing while the server process is replaced.
//
// The old server (startHandover, on the loop):
//
//  1. stops every client's reader between two lines; what a reader had
//     taken from the connection but not handed to the loop is kept;
//  2. waits a moment for password checks and lookups that are under way;
//  3. drops its server links (the other side sees a split; links are not
//     handed over), stops every client's writer and keeps what wasn't
//     sent;
//  4. writes a snapshot: the network, every client's own state with its
//     unread input and unsent output, and what the server and services
//     only keep in memory;
//  5. gives the gate the snapshot and each client's socket, saves what a
//     normal stop saves and ends (Serve returns ErrHandover).
//
// The new server (takeOver, before its loop starts) loads the snapshot
// into its freshly started network, where its own service bots already
// are, and goes on reading and writing each socket where the old one
// stopped. No events run for that: nobody joined or connected.
//
// It is never worse than a restart. A snapshot the new server can't use
// (another format version, another server name) is thrown away, its
// clients are disconnected and the server starts empty. The format has a
// version number: bump handoverVersion whenever a field changes meaning or
// a new one can't safely be empty. A newer server reads an older snapshot
// of the same version (missing fields are empty); unknown fields are
// ignored. Fields are found by name, so renaming one is a format change.

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/gate"
	"github.com/fhazal/beeircd/internal/history"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/version"
)

const (
	handoverMagic = "BEEIRCD-HANDOVER"
	// handoverVersion is the snapshot format. A server only loads its
	// own version; any other one means "start empty".
	handoverVersion = 1
)

// HandoverVersion is the snapshot format this program writes and loads
// (`beeircd handover-version`, Status.HandoverVersion).
const HandoverVersion = handoverVersion

// How long the old server waits at each step; tests shorten them.
var (
	handoverReadWait   = 5 * time.Second        // for readers to stop
	handoverSettleWait = 2 * time.Second        // for password checks and lookups under way
	handoverWriteWait  = 2 * time.Second        // for writers to stop
	handoverSettleStep = 25 * time.Millisecond  // between two looks at them
	handoverGoodbye    = 200 * time.Millisecond // to tell one client it can't come along
)

// ErrHandover is returned by Serve when the server handed its clients to
// the next server process and stopped.
var ErrHandover = errors.New("handed over to the next server process")

// ErrHandoverBroken is returned by New when taking over the last server's
// clients failed half-way. The process should end, so that a clean one
// starts (the gate does that).
var ErrHandoverBroken = errors.New("taking over the last server's clients failed")

var errHandoverVersion = errors.New("the hand-over snapshot has another format version")

// handState is the server's hand-over bookkeeping.
type handState struct {
	started bool          // handing over: no new clients, no second hand-over
	freeze  chan struct{} // closed when it starts: wakes readers from flood pauses
	// give sends the hand-over away; nil: to the gate. Tests set it to
	// pass a hand-over on inside one process; keepConns then says the
	// connections went along as they are, so this server must not close
	// them.
	give       func(snapshot []byte, conns map[string]net.Conn) error
	keepConns  bool
	version    int    // tests: write this format version (0: handoverVersion)
	beforeSnap func() // tests: runs when readers and writers have stopped, before the snapshot
	// took is how this process took over from the last one (status, for
	// beeircd update); nil when it started fresh.
	took *control.Handover
}

// handoverSnap is everything one server process tells the next.
type handoverSnap struct {
	// Server, SID and Casemapping must be the loading server's own.
	Server, SID, Casemapping string
	From                     string // the version that wrote it, for the log
	Taken                    time.Time
	Net                      *state.Snapshot
	Clients                  []clientSnap
	Services                 *services.Handover
	MaxLocal, MaxGlobal      int
	DayPeak                  int
	DayPeakAt                time.Time
	TimedBans                []timedBanSnap
	FloodUnsets              []floodUnsetSnap
	// History is the channel history when it is kept in memory only
	// ([history] secret not set). With a secret it goes through the
	// history file, as at every stop and start.
	History history.Snapshot
}

type timedBanSnap struct {
	Channel string
	Mode    byte
	Mask    string
	Until   time.Time
}

type floodUnsetSnap struct {
	Channel string
	Mode    byte
	Until   time.Time
}

// clientSnap is one connection: what Client holds, as far as it means
// something to another process. Lookups and checks under way aren't in
// it: the old server waits for them, or the client doesn't come along.
type clientSnap struct {
	UID  string     // the old server's; also the name of its socket in the hand-over
	Pipe *gate.Info // behind a gate pipe (TLS, WebSocket, PROXY): what the gate said; nil: its own socket

	Registered            bool
	Nick, Ident, Realname string // before registration
	Host, IP              string
	TLS                   bool
	WebSocket             bool
	Port                  int
	WebIRC                string
	CertFP                string
	UnregCounted          bool
	CapBusy               bool
	HostDone              bool
	DNSBL                 *dnsblSnap
	TempShun, ShunLogged  bool
	Caps                  []string
	PreAway               string
	Multiline             *mlInSnap
	Marks                 map[string]time.Time

	SASLMech, SASLBuf string
	SASLAccount       string // logged in by SASL, not registered yet

	AuthHeld    bool
	AuthUntil   time.Time
	AuthReason  string
	AuthCmd     bool
	SoftReason  string
	SessionLate bool

	Monitor, Watch map[string]string
	Accept         []string             // UIDs
	CalleridAt     map[string]time.Time // by UID
	DCCAllow       []string             // UIDs
	DCCWarned      bool
	AmsgText       string
	AmsgTarget     string
	AmsgAt         time.Time
	NickLocked     bool
	IdentAnswer    string
	Silence        []string
	Knocks         []time.Time
	GreetWait      bool
	GreetHeld      []string

	Oper        bool // gets server notices for opers
	NoLag       bool
	OperFlags   string
	OperTitle   string
	OperClass   string
	OperSwhois  []string
	OperVhost   string
	OperAccount int64
	OperReach   string
	Snomask     string

	ConnectedAt, LastRecv, LastMsg time.Time
	PingSent                       time.Time
	Cookie                         string
	CookieOK                       bool

	FloodAhead time.Duration // how far the flood clock ran ahead
	// In: bytes the old server took from the connection and didn't
	// handle: lines held back, whole lines not looked at yet, the start
	// of a line. Out: bytes it meant to send and didn't.
	In  []byte
	Out []byte
}

type dnsblSnap struct {
	List  string
	Reply int
	Until time.Time
}

type mlInSnap struct {
	ID, Target, Verb string
	Tags             map[string]string
	Parts            []mlPartSnap
	Bytes            int
	Label            string
	Bad              string
	BadCtx           []string
}

type mlPartSnap struct {
	Text   string
	Concat bool
}

// encodeHandover writes a snapshot: one line of text, "BEEIRCD-HANDOVER
// <format version> <bytes that follow>", then the data as a gob. (Not
// JSON: topics, real names and away texts are bytes, not always UTF-8,
// and must come out as they went in.)
func encodeHandover(h *handoverSnap, version int) ([]byte, error) {
	var body bytes.Buffer
	if err := gob.NewEncoder(&body).Encode(h); err != nil {
		return nil, err
	}
	b := fmt.Appendf(nil, "%s %d %d\n", handoverMagic, version, body.Len())
	return append(b, body.Bytes()...), nil
}

// decodeHandover reads a snapshot. Another format version gives
// errHandoverVersion, before anything else is looked at.
func decodeHandover(b []byte) (*handoverSnap, error) {
	head, body, ok := bytes.Cut(b, []byte("\n"))
	f := strings.Fields(string(head))
	if !ok || len(f) != 3 || f[0] != handoverMagic {
		return nil, errors.New("not a hand-over snapshot")
	}
	if v, err := strconv.Atoi(f[1]); err != nil || v != handoverVersion {
		return nil, fmt.Errorf("%w (%s; this server reads %d)", errHandoverVersion, f[1], handoverVersion)
	}
	if n, err := strconv.Atoi(f[2]); err != nil || n != len(body) {
		return nil, fmt.Errorf("hand-over snapshot: %d bytes arrived, the header says %s", len(body), f[2])
	}
	var h handoverSnap
	if err := gob.NewDecoder(bytes.NewReader(body)).Decode(&h); err != nil {
		return nil, fmt.Errorf("hand-over snapshot: %w", err)
	}
	if h.Net == nil {
		return nil, errors.New("hand-over snapshot: no network in it")
	}
	return &h, nil
}

// RequestHandover asks the gate to replace this server process with a new
// one (the program file as it is on disk now) while the clients stay
// connected. It is the entry point for `beeircd update` and RESTART; the
// gate's SIGUSR2 does the same. It only starts the hand-over: Serve
// returns ErrHandover when this server's part is done.
func (s *Server) RequestHandover() error {
	if s.gate == nil {
		return errors.New("a hand-over needs the gate in front of the server (beeircd run on Linux, without -no-gate)")
	}
	return s.gate.RequestHandover()
}

// floodSleep is the reader's flood pause; a hand-over ends it early.
func (s *Server) floodSleep(d time.Duration) {
	t := time.NewTimer(d)
	select {
	case <-t.C:
	case <-s.hand.freeze:
		t.Stop()
	}
}

// startHandover begins a hand-over (on the loop): it stops the readers
// and goes on once they have.
func (s *Server) startHandover() {
	if s.hand.started || s.closing() || s.stopAfter != 0 {
		return
	}
	s.hand.started = true
	s.log.Printf("hand-over: passing %d clients on to the next server process", len(s.clients))
	close(s.hand.freeze)
	clients := make([]*Client, 0, len(s.clients))
	now := time.Now()
	for _, c := range s.clients {
		c.frozen.Store(true)
		c.conn.SetReadDeadline(now) // wakes a reader waiting for bytes
		clients = append(clients, c)
	}
	go func() {
		late := time.After(handoverReadWait)
	wait:
		for _, c := range clients {
			select {
			case <-c.readDone:
			case <-late:
				break wait // whoever still reads doesn't come along
			}
		}
		s.post(func() { s.handoverSettle(time.Now().Add(handoverSettleWait)) })
	}()
}

// handoverBusy reports whether something is under way for c that another
// process can't finish: a password check, a lookup, held lines.
func (s *Server) handoverBusy(c *Client) bool {
	return s.passwordBusy(c) || len(c.heldLines) > 0 || c.saslBusy || c.dnsblBusy || c.identBusy || c.webircBusy || !c.hostDone
}

// handoverSettle waits (without holding the loop) until nothing is under
// way for any client, or until it is time to go on anyway.
func (s *Server) handoverSettle(until time.Time) {
	if s.stopAfter != 0 {
		return // a stop got in first; it says goodbye to everyone
	}
	if time.Now().Before(until) {
		for _, c := range s.clients {
			if s.handoverBusy(c) {
				go func() {
					time.Sleep(handoverSettleStep)
					s.post(func() { s.handoverSettle(until) })
				}()
				return
			}
		}
	}
	s.handoverNow()
}

// handoverNow takes the snapshot and gives everything away. After it this
// server knows no clients any more; Serve stops it.
func (s *Server) handoverNow() {
	const reason = "Server restarting"
	if s.stopAfter != 0 {
		return
	}
	// Links are not handed over: the other side sees a split, the next
	// server links again and both sides sync.
	var links []*linkConn
	for l := range s.links.conns {
		links = append(links, l)
	}
	for _, l := range links {
		s.dropLink(l, "Server upgrade")
	}
	s.svc.Flush()
	s.reap()

	// Who comes along: everyone whose reader stopped and who isn't in the
	// middle of something only this process can finish.
	var keep []*Client
	for _, c := range s.clients {
		stopped := false
		select {
		case <-c.readDone:
			stopped = c.inFrozen
		default:
		}
		switch {
		case !stopped:
			s.quit(c, reason)
		case !c.registered && (s.handoverBusy(c) || c.authRelay != ""):
			s.quit(c, reason) // logging in, with a lookup or check still running
		default:
			keep = append(keep, c)
		}
	}
	keep = s.stopWriters(keep, reason)
	s.svc.Flush()
	if s.hand.beforeSnap != nil {
		s.hand.beforeSnap()
	}
	sort.Slice(keep, func(i, j int) bool { return keep[i].uid < keep[j].uid })

	snap := &handoverSnap{
		Server: s.cfg.Server.Name, SID: s.cfg.Server.SID, Casemapping: irc.Casemapping(),
		From: version.String(), Taken: time.Now(),
		MaxLocal: s.maxLocal, MaxGlobal: s.maxGlobal, DayPeak: s.dayPeak, DayPeakAt: s.dayPeakAt,
	}
	for _, b := range s.timedBans {
		snap.TimedBans = append(snap.TimedBans, timedBanSnap{b.channel, b.mode, b.mask, b.until})
	}
	for _, f := range s.floodUnsets {
		snap.FloodUnsets = append(snap.FloodUnsets, floodUnsetSnap{f.channel, f.mode, f.until})
	}
	conns := make(map[string]net.Conn, len(keep))
	for _, c := range keep {
		snap.Clients = append(snap.Clients, s.snapClient(c))
		conns[c.uid] = c.conn
	}
	// The network and services last: snapClient may still answer a
	// client (a line that was too long).
	s.svc.Flush()
	snap.Net = s.net.Snapshot()
	snap.Services = s.svc.HandoverSave()
	if s.cfg.History.Secret == "" && s.hist.store != nil {
		snap.History = s.hist.store.Snapshot()
	}

	ver := handoverVersion
	if s.hand.version != 0 {
		ver = s.hand.version
	}
	give := s.hand.give
	if give == nil && s.gate != nil {
		give = s.gate.Give
	}
	b, err := encodeHandover(snap, ver)
	switch {
	case err != nil:
	case give == nil:
		err = errors.New("no gate to hand over to")
	default:
		err = give(b, conns)
	}
	if err != nil {
		// As at a restart: everyone is told and disconnected, and the
		// next server starts empty.
		s.log.Printf("hand-over failed: %v; disconnecting %d clients as at a restart", err, len(keep))
		handoverDropAll(keep, reason)
	} else {
		s.log.Printf("hand-over: %d clients and %d channels given to the next server process (%d KB)", len(keep), s.net.ChannelCount(), len(b)>>10)
		if !s.hand.keepConns {
			for _, c := range keep {
				c.conn.Close() // this process's copy; the gate holds the socket
			}
		}
	}
	// This server has no clients any more. Nothing is said to anyone and
	// no event runs: for the network these people never left.
	for _, c := range keep {
		c.closed = true
		c.heldLines, c.capture = nil, nil
	}
	clear(s.clients)
	clear(s.held)
	clear(s.opers)
	clear(s.watchers)
	clear(s.perIP)
	s.dirty, s.toKill, s.local = nil, nil, 0
	s.stopAfter = stopHandover
}

// stopWriters stops the writer of each client in cs, keeping what it
// didn't send, and returns the clients whose connection still works; the
// others quit here.
func (s *Server) stopWriters(cs []*Client, reason string) []*Client {
	for _, c := range cs {
		c.mu.Lock()
		c.handoff = true
		c.mu.Unlock()
	}
	late := time.Now().Add(handoverWriteWait)
	keep := cs[:0]
	for _, c := range cs {
		stopped := false
		for !stopped {
			// A writer in the middle of a write to a slow client is cut
			// short by the deadline; one that was about to write may set
			// its own deadline after ours, so ask again until it is out.
			c.conn.SetWriteDeadline(time.Now())
			select {
			case c.notify <- struct{}{}:
			default:
			}
			select {
			case <-c.writeDone:
				stopped = true
			case <-time.After(10 * time.Millisecond):
			}
			if !stopped && time.Now().After(late) {
				break
			}
		}
		c.mu.Lock()
		broken := c.writeErr
		c.mu.Unlock()
		if !stopped || broken {
			// Its writer hangs or its connection broke: it leaves the
			// usual way (the others' QUIT lines stay in their queues and
			// go out from the next server).
			c.mu.Lock()
			c.handoff = false
			c.mu.Unlock()
			s.quit(c, reason)
			continue
		}
		keep = append(keep, c)
	}
	return keep
}

// handoverDrop tells a client that can't come along and closes its
// connection. It writes to the connection itself: the client's writer is
// gone.
// until is the write deadline: callers dropping many clients give them all
// one, so stalled clients hold the loop handoverGoodbye in all, not each.
func handoverDrop(conn net.Conn, host, reason string, until time.Time) {
	conn.SetWriteDeadline(until)
	conn.Write([]byte("ERROR :Closing Link: " + host + " (" + reason + ")" + crlf))
	conn.Close()
}

// handoverDropAll drops cs with one shared write deadline.
func handoverDropAll(cs []*Client, reason string) {
	until := time.Now().Add(handoverGoodbye)
	for _, c := range cs {
		handoverDrop(c.conn, c.host, reason, until)
	}
}

// snapClient copies c for the next server process. c's reader and writer
// have stopped.
func (s *Server) snapClient(c *Client) clientSnap {
	cs := clientSnap{
		UID: c.uid, Registered: c.registered, Nick: c.nick, Ident: c.ident, Realname: c.realname,
		Host: c.host, IP: c.ip, TLS: c.tls, WebSocket: c.websocket, Port: c.port, WebIRC: c.webirc, CertFP: c.certfp,
		UnregCounted: c.unregCounted, CapBusy: c.capBusy, HostDone: c.hostDone,
		TempShun: c.tempShun, ShunLogged: c.shunLogged, PreAway: c.preAway, Marks: c.marks,
		SASLMech: c.saslMech, SASLBuf: c.saslBuf.String(),
		AuthHeld: c.authHeld, AuthUntil: c.authUntil, AuthReason: c.authReason, AuthCmd: c.authCmd,
		SoftReason: c.softReason, SessionLate: c.sessionLate,
		Monitor: c.monitor, Watch: c.watch, CalleridAt: c.calleridAt, DCCWarned: c.dccWarned,
		AmsgText: c.amsgText, AmsgTarget: c.amsgTarget, AmsgAt: c.amsgAt, NickLocked: c.nickLocked,
		IdentAnswer: c.identAnswer, Silence: c.silence, Knocks: c.knocks, GreetWait: c.greetWait, GreetHeld: c.greetHeld,
		Oper: s.opers[c], NoLag: c.noLag.Load(), OperFlags: c.operFlags, OperTitle: c.operTitle, OperClass: c.operClass,
		OperSwhois: c.operSwhois, OperVhost: c.operVhost, OperAccount: c.operAccount, OperReach: c.operReach, Snomask: c.snomask,
		ConnectedAt: c.connectedAt, LastRecv: c.lastRecv, LastMsg: c.lastMsg, PingSent: c.pingSent,
		Cookie: c.cookie, CookieOK: c.cookieOK, FloodAhead: c.floodAhead,
	}
	if gc, ok := c.conn.(*gate.Conn); ok {
		info := gc.Info
		cs.Pipe = &info
	}
	if c.registered {
		cs.Nick, cs.Ident, cs.Realname = "", "", "" // the user in the network has them
	}
	for name, on := range c.caps {
		if on {
			cs.Caps = append(cs.Caps, name)
		}
	}
	sort.Strings(cs.Caps)
	for uid, on := range c.accept {
		if on {
			cs.Accept = append(cs.Accept, uid)
		}
	}
	sort.Strings(cs.Accept)
	for uid, on := range c.dccAllow {
		if on {
			cs.DCCAllow = append(cs.DCCAllow, uid)
		}
	}
	sort.Strings(cs.DCCAllow)
	if a := c.saslAccount; a != nil {
		cs.SASLAccount = a.Name
	}
	if r := c.dnsblListed; r != nil {
		cs.DNSBL = &dnsblSnap{r.list, r.reply, r.until}
	}
	if m := c.mlIn; m != nil {
		ml := &mlInSnap{ID: m.id, Target: m.target, Verb: m.verb, Tags: m.tags, Bytes: m.bytes, Label: m.label, Bad: m.bad, BadCtx: m.badCtx}
		for _, p := range m.parts {
			ml.Parts = append(ml.Parts, mlPartSnap{p.text, p.concat})
		}
		cs.Multiline = ml
	}
	// Input, in the order it came: lines held back while a password was
	// checked (that check's answer is lost; the lines run again), then
	// what the reader had taken from the connection.
	for _, l := range c.heldLines {
		cs.In = append(append(cs.In, l...), crlf...)
	}
	rest := c.inRest
	if c.inSkip {
		// The reader was dropping a line that is too long.
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			rest = rest[i+1:] // its end is here: answer now
			s.reply(c, irc.ErrInputTooLong, "Input line was too long")
		} else {
			// It goes on: the next reader finds it too long as well.
			rest = bytes.Repeat([]byte{'x'}, maxInput+1)
		}
	}
	cs.In = append(cs.In, rest...)
	c.mu.Lock()
	cs.Out = append(cs.Out, c.outRest...)
	for _, l := range c.queue {
		cs.Out = append(cs.Out, l...)
	}
	c.mu.Unlock()
	return cs
}

// finishHandover stops the server after handoverNow: like shutdown, but
// nobody is told anything and the gate keeps the client ports.
func (s *Server) finishHandover() {
	s.log.Printf("stopping: handed over")
	snap := s.historySnapshot()
	close(s.done)
	s.lmu.Lock()
	for _, l := range s.listeners {
		l.Close()
	}
	s.lmu.Unlock()
	if s.gate != nil {
		s.gate.Close() // no Sync first: the ports stay open for the next server
	}
	s.closeLinks("Server upgrade")
	s.closeControl()
	s.closeRPC()
	s.finishStop(snap)
}

// resume is what a starting server takes over from the last one: the
// gate's hand-over, or a test's stand-in.
type resume struct {
	snapshot []byte
	err      error                                              // it didn't arrive whole
	has      func(id string) bool                               // that client's connection came along
	conn     func(id string, info *gate.Info) (net.Conn, error) // takes it
	close    func()                                             // disconnects whoever wasn't taken
	done     func(kept int, problem string)                     // reports how it went
}

func resumeFromGate(child *gate.Child, h *gate.Handover) *resume {
	return &resume{snapshot: h.Snapshot, err: h.Err, has: h.Has, conn: h.Conn, close: h.Close,
		done: func(kept int, problem string) { child.Resumed(kept, problem) }}
}

// takeOver loads the last server's hand-over into this freshly started
// one, before its loop runs. A hand-over it can't use is dropped (those
// clients are disconnected) and the server starts empty: nil. An error
// (ErrHandoverBroken) means it broke half-way and this server is in no
// state to run.
func (s *Server) takeOver(r *resume) (err error) {
	start := time.Now()
	empty := func(why string) {
		s.log.Printf("hand-over: %s; starting without the last server's clients", why)
		r.close()
		s.hand.took = &control.Handover{Problem: why}
		r.done(0, why)
	}
	if r.err != nil {
		empty(r.err.Error())
		return nil
	}
	snap, derr := decodeHandover(r.snapshot)
	if derr != nil {
		empty(derr.Error())
		return nil
	}
	if snap.SID != s.cfg.Server.SID || !strings.EqualFold(snap.Server, s.cfg.Server.Name) || snap.Casemapping != irc.Casemapping() {
		empty(fmt.Sprintf("the snapshot is from a server set up differently (%s, SID %s, casemapping %s)", snap.Server, snap.SID, snap.Casemapping))
		return nil
	}
	var taken []*Client
	defer func() {
		if p := recover(); p != nil {
			s.log.Printf("PANIC while taking over the last server's clients: %v\n%s", p, debug.Stack())
			for _, c := range taken {
				c.conn.Close()
			}
			r.close()
			s.hand.took = &control.Handover{Problem: "internal error"}
			r.done(0, "internal error")
			err = fmt.Errorf("%w: %v", ErrHandoverBroken, p)
		}
	}()

	// UIDs. Our own service bots are on the network already, maybe under
	// other UIDs than in the last process (a bot added while it ran, a
	// new service in this version): the snapshot's bots become ours, by
	// nick, and a person whose UID one of our bots has now gets a new
	// one. Users without a connection here (another server's, lost in a
	// split that wasn't finished) are left out.
	records := make(map[string]*clientSnap, len(snap.Clients))
	for i := range snap.Clients {
		records[snap.Clients[i].UID] = &snap.Clients[i]
	}
	s.net.Reserve(snap.Net.Next)
	to := make(map[string]string)
	for _, u := range snap.Net.Users {
		rec := records[u.UID]
		switch {
		case u.Service:
			if ours := s.net.UserByNick(u.Nick); ours != nil && ours.Service {
				to[u.UID] = ours.UID
			} else {
				to[u.UID] = ""
			}
		case rec == nil || !rec.Registered || !r.has(u.UID):
			to[u.UID] = ""
		case s.net.UserByUID(u.UID) != nil:
			to[u.UID] = s.net.NextUID()
		}
	}
	uidNow := func(old string) string {
		if id, ok := to[old]; ok {
			return id
		}
		return old
	}
	snap.Net.Remap(to)
	s.net.Load(snap.Net)

	var lost []string    // users whose connection couldn't be taken after all
	people, kept := 0, 0 // registered clients: in the snapshot, taken over
	for i := range snap.Clients {
		cs := &snap.Clients[i]
		if cs.Registered {
			people++
		}
		var u *state.User
		uid := ""
		if cs.Registered {
			if uid = uidNow(cs.UID); uid != "" {
				u = s.net.UserByUID(uid)
			}
			if u == nil || u.Service || s.clients[uid] != nil {
				// Not on the network: one of our bots has the nick now.
				if conn, err := r.conn(cs.UID, cs.Pipe); err == nil {
					handoverDrop(conn, cs.Host, "Server restarting", time.Now().Add(handoverGoodbye))
				}
				continue
			}
		} else {
			uid = s.net.NextUID() // nobody else knows an unregistered client's UID
		}
		conn, err := r.conn(cs.UID, cs.Pipe)
		if err != nil {
			s.log.Printf("hand-over: %s (%s): %v", cs.UID, cs.IP, err)
			if u != nil {
				lost = append(lost, uid)
			}
			continue
		}
		taken = append(taken, s.restoreClient(cs, uid, u, conn, uidNow))
		if cs.Registered {
			kept++
		}
	}
	r.close() // sockets nobody asked for

	s.maxLocal, s.maxGlobal = max(s.maxLocal, snap.MaxLocal), max(s.maxGlobal, snap.MaxGlobal)
	if snap.DayPeakAt.After(s.dayPeakAt) {
		s.dayPeak, s.dayPeakAt = snap.DayPeak, snap.DayPeakAt
	}
	for _, b := range snap.TimedBans {
		s.timedBans = append(s.timedBans, timedBan{b.Channel, b.Mode, b.Mask, b.Until})
	}
	for _, f := range snap.FloodUnsets {
		s.floodUnsets = append(s.floodUnsets, floodUnset{f.Channel, f.Mode, f.Until})
	}
	if len(snap.History) > 0 && s.cfg.History.Secret == "" && s.hist.store != nil {
		s.hist.store.Restore(snap.History, time.Now())
	}
	s.svc.HandoverLoad(snap.Services, uidNow)
	for _, uid := range lost {
		s.emit(&state.UserQuit{UID: uid, Reason: "Connection closed"})
	}
	s.svc.Flush()
	// Start reading and writing only now that everything is in place.
	for _, c := range taken {
		s.wg.Add(1)
		go c.writeLoop()
		go c.readLoop()
	}
	s.hand.took = &control.Handover{Kept: kept, Of: people}
	r.done(len(taken), "")
	s.log.Printf("hand-over: took over %d clients and %d channels from %s (%d ms after its snapshot, %d ms to load)",
		len(taken), s.net.ChannelCount(), snap.From, time.Since(snap.Taken).Milliseconds(), time.Since(start).Milliseconds())
	return nil
}

// restoreClient makes the Client for one connection of the hand-over. u is
// its user on the network, nil before registration. Its reader and writer
// aren't started yet.
func (s *Server) restoreClient(cs *clientSnap, uid string, u *state.User, conn net.Conn, uidNow func(string) string) *Client {
	conn.SetDeadline(time.Time{}) // the same connection object, in tests: the old server's deadlines are still on it
	c := &Client{
		s: s, conn: conn, uid: uid, user: u, registered: cs.Registered,
		nick: cs.Nick, ident: cs.Ident, realname: cs.Realname, host: cs.Host, ip: cs.IP,
		tls: cs.TLS, websocket: cs.WebSocket, port: cs.Port, webirc: cs.WebIRC, certfp: cs.CertFP,
		capBusy: cs.CapBusy, hostDone: cs.HostDone, tempShun: cs.TempShun, shunLogged: cs.ShunLogged,
		caps: make(map[string]bool, len(cs.Caps)), preAway: cs.PreAway, marks: cs.Marks,
		saslMech: cs.SASLMech,
		authHeld: cs.AuthHeld, authUntil: cs.AuthUntil, authReason: cs.AuthReason, authCmd: cs.AuthCmd,
		softReason: cs.SoftReason, sessionLate: cs.SessionLate,
		monitor: cs.Monitor, watch: cs.Watch, dccWarned: cs.DCCWarned,
		amsgText: cs.AmsgText, amsgTarget: cs.AmsgTarget, amsgAt: cs.AmsgAt, nickLocked: cs.NickLocked,
		identAnswer: cs.IdentAnswer, silence: cs.Silence, knocks: cs.Knocks, greetWait: cs.GreetWait, greetHeld: cs.GreetHeld,
		operFlags: cs.OperFlags, operTitle: cs.OperTitle, operClass: cs.OperClass, operSwhois: cs.OperSwhois,
		operVhost: cs.OperVhost, operAccount: cs.OperAccount, operReach: cs.OperReach, snomask: cs.Snomask,
		floodBurst: s.cfg.Limits.FloodBurst, floodRate: s.cfg.Limits.FloodRate,
		connectedAt: cs.ConnectedAt, lastRecv: cs.LastRecv, lastMsg: cs.LastMsg, pingSent: cs.PingSent,
		cookie: cs.Cookie, cookieOK: cs.CookieOK,
		notify: make(chan struct{}, 1), readDone: make(chan struct{}), writeDone: make(chan struct{}),
		in0: cs.In, ahead0: cs.FloodAhead,
	}
	for _, name := range cs.Caps {
		c.caps[name] = true
	}
	c.saslBuf.WriteString(cs.SASLBuf)
	c.noLag.Store(cs.NoLag)
	if cs.SASLAccount != "" {
		if a, err := s.store.AccountByNick(cs.SASLAccount); err == nil && a != nil {
			c.saslAccount = a
		}
	}
	if d := cs.DNSBL; d != nil {
		c.dnsblListed = &dnsblResult{d.List, d.Reply, d.Until}
	}
	if m := cs.Multiline; m != nil {
		c.mlIn = &mlIn{id: m.ID, target: m.Target, verb: m.Verb, tags: m.Tags, bytes: m.Bytes, label: m.Label, bad: m.Bad, badCtx: m.BadCtx}
		for _, p := range m.Parts {
			c.mlIn.parts = append(c.mlIn.parts, mlPart{p.Text, p.Concat})
		}
	}
	// Lists of other people, by UID.
	for _, old := range cs.Accept {
		if id := uidNow(old); id != "" {
			if c.accept == nil {
				c.accept = make(map[string]bool)
			}
			c.accept[id] = true
		}
	}
	for _, old := range cs.DCCAllow {
		if id := uidNow(old); id != "" {
			if c.dccAllow == nil {
				c.dccAllow = make(map[string]bool)
			}
			c.dccAllow[id] = true
		}
	}
	for old, at := range cs.CalleridAt {
		if id := uidNow(old); id != "" {
			if c.calleridAt == nil {
				c.calleridAt = make(map[string]time.Time)
			}
			c.calleridAt[id] = at
		}
	}
	// The server's own books, as newClient, tryRegister and the commands
	// keep them.
	s.clients[uid] = c
	s.perIP[c.ip]++
	switch {
	case c.registered:
		s.local++
	case cs.UnregCounted:
		c.unregCounted = true
		s.throttle.unreg[c.ip]++
		s.throttle.unregAll++
	}
	if cs.Oper {
		s.opers[c] = true
	}
	for key := range c.monitor {
		s.indexWatch(c, key)
	}
	for key := range c.watch {
		s.indexWatch(c, key)
	}
	if len(cs.Out) > 0 {
		c.queue, c.queued = []string{string(cs.Out)}, len(cs.Out)
		c.dirty = true
		s.dirty = append(s.dirty, c)
	}
	return c
}

package server

// Channel history: +H lines:time (UnrealIRCd syntax), playback on
// join for clients without chathistory, and IRCv3 draft/chathistory.
// History lives in memory (internal/history) and is saved encrypted to
// [history] file when [history] secret is set.

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/history"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

const (
	chathistoryCap = "draft/chathistory"
	// chathistoryMax is the most lines one CHATHISTORY request returns
	// (005 CHATHISTORY=100); bigger limits are cut to it.
	chathistoryMax = 100
	// historySaveEvery: how often changed history is written to disk.
	historySaveEvery = 5 * time.Minute
)

// histState is the server's channel history.
type histState struct {
	store     *history.Store
	dirty     bool // lines added or dropped since the last save
	saving    bool // a save is running off the loop
	lastSave  time.Time
	lastSweep time.Time
}

// setupHistory makes the store, loads the saved file and sets the +H
// every new channel gets.
func (s *Server) setupHistory() {
	h := s.cfg.History
	s.hist.store = history.New(int64(h.MaxMemoryMB)<<20, irc.Fold)
	s.hist.lastSave, s.hist.lastSweep = time.Now(), time.Now()
	if h.Default != "" {
		lines, age, _ := config.ParseHistoryMode(h.Default)
		v := s.clampHistory(lines, age, false)
		s.net.NewChannelParams = map[byte]string{'H': v}
	}
	if h.Secret == "" {
		s.log.Printf("channel history is kept in memory only ([history] secret is not set)")
		return
	}
	chans, lines, err := s.hist.store.Load(h.File, h.Secret, time.Now())
	switch {
	case err == history.ErrWrongSecret:
		s.log.Printf("warning: %s was saved with another [history] secret; starting with no history (the old file is replaced at the next save)", h.File)
	case err != nil:
		s.log.Printf("warning: reading %s: %v; starting with no history", h.File, err)
	case chans > 0:
		s.log.Printf("channel history: %d line(s) in %d channel(s) loaded from %s", lines, chans, h.File)
	}
}

// clampHistory writes lines:age as +H stores it, cut to the server's caps.
func (s *Server) clampHistory(lines int, age time.Duration, registered bool) string {
	h := s.cfg.History
	most := h.MaxLinesUnregistered
	if registered {
		most = h.MaxLinesRegistered
	}
	lines = min(lines, most)
	age = min(age, h.MaxTime.Duration)
	if age < time.Minute {
		age = time.Minute
	}
	return config.FormatHistoryMode(lines, age)
}

// checkHistoryMode is checkParamMode for +H.
func (s *Server) checkHistoryMode(name, arg string) (string, string) {
	lines, age, err := config.ParseHistoryMode(arg)
	if err != nil {
		return "", "Use +H <lines>:<time>, like +H 50:1d (time in minutes, or with m, h or d)"
	}
	ch := s.net.Channel(name)
	return s.clampHistory(lines, age, ch != nil && ch.HasMode('r')), ""
}

// historyLimit is ch's +H as a history.Limit; ok false when ch has no +H.
func historyLimit(ch *state.Channel) (history.Limit, bool) {
	if !ch.HasMode('H') {
		return history.Limit{}, false
	}
	lines, age, err := config.ParseHistoryMode(ch.Param('H'))
	if err != nil {
		return history.Limit{}, false
	}
	return history.Limit{Lines: lines, Age: age}, true
}

// mlRecordHistory is recordHistory, a line at a time for a multiline
// message.
func (s *Server) mlRecordHistory(ch *state.Channel, o *outMsg) {
	if o.multi == nil {
		s.recordHistory(ch, o)
		return
	}
	for i, t := range s.mlTexts(o.msg.Param(1)) {
		l := *o
		l.multi, l.built = nil, 0
		l.msg.Params = []string{o.msg.Params[0], t}
		if i > 0 {
			l.msgid = s.newMsgID()
		}
		s.recordHistory(ch, &l)
	}
}

// recordHistory keeps a channel PRIVMSG or NOTICE for +H.
func (s *Server) recordHistory(ch *state.Channel, o *outMsg) {
	lim, ok := historyLimit(ch)
	if !ok {
		return
	}
	var tags map[string]string
	for k, v := range o.tags {
		if k == "+typing" || k == "+draft/typing" {
			continue
		}
		if tags == nil {
			tags = make(map[string]string, len(o.tags))
		}
		tags[k] = v
	}
	s.hist.store.Add(ch.Name, lim, history.Line{
		At:      o.at,
		MsgID:   o.msgid,
		Source:  o.msg.Source,
		Account: o.account,
		Bot:     o.bot,
		Verb:    o.msg.Command,
		Target:  ch.Name,
		Text:    o.msg.Param(1),
		Tags:    tags,
	})
	s.hist.dirty = true
}

// historyModeChanged follows +H/-H on a channel.
func (s *Server) historyModeChanged(e *state.ChannelMode) {
	for _, m := range e.Changes {
		if m.Mode != 'H' {
			continue
		}
		if !m.Add {
			s.hist.store.Drop(e.Channel)
		} else if ch := s.net.Channel(e.Channel); ch != nil {
			if lim, ok := historyLimit(ch); ok {
				s.hist.store.SetLimit(ch.Name, lim)
			}
		}
		s.hist.dirty = true
	}
}

// historyChannels lists the +H channels ev may empty, so their history can
// go when the channel does (like UnrealIRCd: no channel, no history).
func (s *Server) historyChannels(ev state.Event) []string {
	switch e := ev.(type) {
	case *state.Part:
		return []string{e.Channel}
	case *state.Kick:
		return []string{e.Channel}
	case *state.UserQuit:
		var out []string
		if u := s.net.UserByUID(e.UID); u != nil {
			for _, ch := range u.Channels {
				if ch.HasMode('H') && len(ch.Members) == 1 {
					out = append(out, ch.Name)
				}
			}
		}
		return out
	case *state.ChannelMode:
		for _, m := range e.Changes {
			if m.Mode == 'P' && !m.Add {
				return []string{e.Channel}
			}
		}
	}
	return nil
}

// dropGoneHistory forgets the history of channels that no longer exist.
func (s *Server) dropGoneHistory(names []string) {
	if s.closing() {
		return // shutdown already took its snapshot
	}
	for _, name := range names {
		if s.net.Channel(name) == nil && s.hist.store.Lines(name) > 0 {
			s.hist.store.Drop(name)
			s.hist.dirty = true
		}
	}
}

func (s *Server) closing() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// historyTick expires old lines once a minute and saves every few minutes.
func (s *Server) historyTick(now time.Time) {
	if now.Sub(s.hist.lastSweep) >= time.Minute {
		s.hist.lastSweep = now
		before := s.hist.store.Bytes()
		s.hist.store.Expire(now)
		if s.hist.store.Bytes() != before {
			s.hist.dirty = true
		}
	}
	h := s.cfg.History
	if h.Secret == "" || !s.hist.dirty || s.hist.saving || now.Sub(s.hist.lastSave) < historySaveEvery {
		return
	}
	snap := s.hist.store.Snapshot()
	s.hist.dirty, s.hist.saving, s.hist.lastSave = false, true, now
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := history.Save(h.File, h.Secret, snap)
		s.post(func() {
			s.hist.saving = false
			if err != nil {
				s.hist.dirty = true
				s.log.Printf("saving channel history: %v", err)
			}
		})
	}()
}

// historySnapshot is taken at shutdown, before everyone quits.
func (s *Server) historySnapshot() history.Snapshot {
	if s.cfg.History.Secret == "" || s.hist.store == nil {
		return nil
	}
	return s.hist.store.Snapshot()
}

func (s *Server) saveHistorySnapshot(snap history.Snapshot) {
	if snap == nil {
		return
	}
	if err := history.Save(s.cfg.History.File, s.cfg.History.Secret, snap); err != nil {
		s.log.Printf("saving channel history: %v", err)
	}
}

// historyOut rebuilds a stored line as a message for c.
func historyOut(l *history.Line) *outMsg {
	return &outMsg{
		msg:     irc.Message{Source: l.Source, Command: l.Verb, Params: []string{l.Target, l.Text}, Trailing: true},
		tags:    l.Tags,
		msgid:   l.MsgID,
		account: l.Account,
		bot:     l.Bot,
		at:      l.At,
	}
}

// sendHistoryBatch sends lines to c in one batch of kind (chathistory)
// for target, or plain when c has no batch.
func (s *Server) sendHistoryBatch(c *Client, target string, lines []history.Line) {
	id := ""
	if c.caps["batch"] {
		s.batchSeq++
		id = "h" + strconv.FormatUint(s.batchSeq, 36)
		c.send(":" + s.cfg.Server.Name + " BATCH +" + id + " chathistory " + target)
	}
	for i := range lines {
		line, ok := c.format(historyOut(&lines[i]))
		if !ok {
			continue
		}
		line = strings.TrimSuffix(line, crlf)
		if id != "" {
			line = addTag(line, "batch", id)
		}
		c.send(line)
	}
	if id != "" {
		c.send(":" + s.cfg.Server.Name + " BATCH -" + id)
	}
}

// joinPlayback shows the newest lines to someone joining a +H channel
// whose client can't ask for history itself.
func (s *Server) joinPlayback(c *Client, ch *state.Channel) {
	h := s.cfg.History
	if !ch.HasMode('H') || c.caps[chathistoryCap] || h.PlaybackLines == 0 {
		return
	}
	lines := s.hist.store.Recent(ch.Name, h.PlaybackLines, time.Now().Add(-h.PlaybackTime.Duration))
	if len(lines) > 0 {
		s.sendHistoryBatch(c, ch.Name, lines)
	}
}

// ---- CHATHISTORY ----

func (s *Server) chathistoryFail(c *Client, code string, params ...string) {
	m := irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: append([]string{"CHATHISTORY", code}, params...), Trailing: true}
	c.send(m.String())
}

// parseRef reads a CHATHISTORY reference: timestamp=..., msgid=... or *.
func parseRef(arg string, star bool) (history.Ref, bool) {
	if arg == "*" {
		return history.Ref{Star: true}, star
	}
	k, v, ok := strings.Cut(arg, "=")
	if !ok || v == "" {
		return history.Ref{}, false
	}
	switch k {
	case "msgid":
		return history.Ref{MsgID: v}, true
	case "timestamp":
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return history.Ref{}, false
		}
		return history.Ref{At: t}, true
	}
	return history.Ref{}, false
}

func parseLimit(arg string) (int, bool) {
	n, err := strconv.Atoi(arg)
	if err != nil || n < 1 {
		return 0, false
	}
	return min(n, chathistoryMax), true
}

func (s *Server) cmdChathistory(c *Client, m irc.Message) {
	sub := strings.ToUpper(m.Params[0])
	need := map[string]int{"BEFORE": 4, "AFTER": 4, "LATEST": 4, "AROUND": 4, "BETWEEN": 5, "TARGETS": 4}
	n, known := need[sub]
	if !known {
		s.chathistoryFail(c, "UNKNOWN_COMMAND", m.Params[0], "Unknown subcommand")
		return
	}
	if len(m.Params) < n {
		s.chathistoryFail(c, "NEED_MORE_PARAMS", sub, "Missing parameters")
		return
	}
	if sub == "TARGETS" {
		s.chathistoryTargets(c, m.Params[1], m.Params[2], m.Params[3])
		return
	}
	target := m.Params[1]
	limit, ok := parseLimit(m.Params[len(m.Params)-1])
	if !ok {
		s.chathistoryFail(c, "INVALID_PARAMS", sub, m.Params[len(m.Params)-1], "Invalid limit")
		return
	}
	ref, ok := parseRef(m.Params[2], sub == "LATEST")
	if !ok {
		s.chathistoryFail(c, "INVALID_PARAMS", sub, m.Params[2], "Invalid message reference")
		return
	}
	var ref2 history.Ref
	if sub == "BETWEEN" {
		if ref2, ok = parseRef(m.Params[3], false); !ok {
			s.chathistoryFail(c, "INVALID_PARAMS", sub, m.Params[3], "Invalid message reference")
			return
		}
	}
	ch := s.net.Channel(target)
	if !irc.IsChannel(target) || ch == nil || ch.Member(c.user) == nil {
		// Only channel history is kept; you must be in the channel.
		s.chathistoryFail(c, "INVALID_TARGET", sub, target, "Messages could not be retrieved")
		return
	}
	var lines []history.Line
	if ch.HasMode('H') {
		st := s.hist.store
		switch sub {
		case "BEFORE":
			lines = st.Before(ch.Name, ref, limit)
		case "AFTER":
			lines = st.After(ch.Name, ref, limit)
		case "LATEST":
			lines = st.Latest(ch.Name, ref, limit)
		case "AROUND":
			lines = st.Around(ch.Name, ref, limit)
		case "BETWEEN":
			lines = st.Between(ch.Name, ref, ref2, limit)
		}
	}
	// Always a batch, even when empty.
	s.sendHistoryBatch(c, ch.Name, lines)
}

// chathistoryTargets is CHATHISTORY TARGETS: the caller's +H channels with
// lines between two timestamps.
func (s *Server) chathistoryTargets(c *Client, a, b, limitArg string) {
	from, ok1 := parseRef(a, false)
	to, ok2 := parseRef(b, false)
	if !ok1 || !ok2 || from.MsgID != "" || to.MsgID != "" {
		s.chathistoryFail(c, "INVALID_PARAMS", "TARGETS", a, "Use timestamp= references")
		return
	}
	limit, ok := parseLimit(limitArg)
	if !ok {
		s.chathistoryFail(c, "INVALID_PARAMS", "TARGETS", limitArg, "Invalid limit")
		return
	}
	var names []string
	for _, ch := range c.user.Channels {
		if ch.HasMode('H') {
			names = append(names, ch.Name)
		}
	}
	found := s.hist.store.Targets(names, from.At, to.At, limit)
	name := s.cfg.Server.Name
	id := ""
	if c.caps["batch"] {
		s.batchSeq++
		id = "h" + strconv.FormatUint(s.batchSeq, 36)
		c.send(":" + name + " BATCH +" + id + " draft/chathistory-targets")
	}
	for _, t := range found {
		line := ":" + name + " CHATHISTORY TARGETS " + t.Name + " " + t.Latest.UTC().Format(timeFormat)
		if id != "" {
			line = addTag(line, "batch", id)
		}
		c.send(line)
	}
	if id != "" {
		c.send(":" + name + " BATCH -" + id)
	}
}

package server

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// host is the server as services see it (services.Host). Everything goes to
// people connected here; once servers link, the link layer carries the
// rest.
type host struct{ s *Server }

var _ services.Host = host{}

func (h host) Emit(ev state.Event) error { return h.s.emit(ev) }

func (h host) Notice(fromUID, toUID, text string) {
	s := h.s
	from, to := s.net.UserByUID(fromUID), s.clients[toUID]
	if from != nil && to == nil {
		s.sendRemote(toUID, &link.Message{Source: fromUID, Verb: "NOTICE", Target: toUID, Text: text})
		return
	}
	if from == nil || to == nil || to.user == nil {
		return
	}
	to.deliver(s.out(from, "NOTICE", to.target(), text).text())
}

func (h host) ChannelMessage(fromUID, channel string, status byte, privmsg bool, text string) {
	s := h.s
	from, ch := s.net.UserByUID(fromUID), s.net.Channel(channel)
	if from == nil || ch == nil {
		return
	}
	cmd := "NOTICE"
	if privmsg {
		cmd = "PRIVMSG"
	}
	target, min := ch.Name, state.Rank(0)
	if r := state.RankForPrefix(status); status != 0 && r != 0 {
		target, min = string(status)+ch.Name, r
	}
	o := s.out(from, cmd, target, text).text()
	for _, m := range ch.Members {
		if min == 0 || m.AtLeast(min) {
			s.deliverTo(m.User, o)
		}
	}
	prefix := ""
	if min != 0 {
		prefix = string(status)
	}
	s.routeChannel(nil, fromUID, ch, prefix, cmd, text, nil)
}

func (h host) Numeric(uid, code string, params ...string) {
	if c := h.s.clients[uid]; c != nil {
		h.s.reply(c, code, params...)
		return
	}
	if (code == irc.RplLoggedIn || code == irc.RplLoggedOut) && !h.s.beeLink(uid) {
		return // UnrealIRCd says it itself when SVSLOGIN arrives
	}
	h.s.sendRemote(uid, &link.Numeric{Source: h.s.cfg.Server.SID, Code: code, Params: append([]string{uid}, params...)})
}

func (h host) ServerNotice(uid, text string) {
	if c := h.s.clients[uid]; c != nil {
		h.s.notice(c, text)
		return
	}
	h.s.sendRemote(uid, &link.Message{Source: h.s.cfg.Server.SID, Verb: "NOTICE", Target: uid, Text: text})
}

func (h host) Snotice(letter byte, text string) { h.s.sno(letter, "%s", text) }

func (h host) Disconnect(uid, reason string) {
	if c := h.s.clients[uid]; c != nil {
		h.s.quit(c, reason)
		return
	}
	if u := h.s.net.UserByUID(uid); u != nil && h.s.linkOf(uid) != nil {
		h.s.killRemote(u, h.s.cfg.Server.Name, reason)
	}
}

func (h host) Kill(uid, by, reason string) {
	if u := h.s.net.UserByUID(uid); u != nil {
		h.s.killUser(u, by, reason)
	}
}

func (h host) OperFlags(uid string) string {
	if c := h.s.clients[uid]; c != nil {
		return c.operFlags
	}
	if u := h.s.net.UserByUID(uid); u != nil && u.Modes['o'] {
		// An oper on another server; "o" = oper, nothing more known.
		return orStr(u.OperFlags, "o")
	}
	return ""
}

func (h host) AccountGone(id int64) {
	for _, c := range h.s.clients {
		if c.user != nil && c.operAccount == id {
			h.s.deoper(c, "Your account is gone, so you are no longer an operator.")
		}
	}
}

func (h host) IsAdminAccount(a *store.Account) bool { return h.s.isAdminAccount(a) }

func (h host) ApplyChannelModes(uid, srcUID, channel, modes string, args []string) {
	s := h.s
	c, src, ch := s.clients[uid], s.net.UserByUID(srcUID), s.net.Channel(channel)
	if c == nil || src == nil || ch == nil {
		return
	}
	s.applyChannelModes(c, src, ch, servicesRank, modes, args)
}

func (h host) CheckModeParam(channel string, m byte, arg string) (string, string) {
	return h.s.checkParamMode(channel, m, arg)
}

func (h host) ApplySetting(uid, botUID, key, value string) {
	s := h.s
	c, bot := s.clients[uid], s.net.UserByUID(botUID)
	if c != nil && bot != nil {
		s.applySetting(c, bot, key, value)
	}
}

func (h host) Post(f func()) { h.s.post(f) }

func (h host) Stats() services.HostStats {
	return services.HostStats{Started: h.s.created, PeakUsers: h.s.maxLocal, Loop: h.s.loop.summary(), DNSBL: h.s.dnsblSummary(), Links: h.s.uplinkLines()}
}

// botReply sends a notice from a service bot to c.
func (s *Server) botReply(c *Client, bot *state.User, text string) {
	switch {
	case c.user == nil:
	case c.adminFrom != "" || bot == nil || bot.UID == "":
		// AdminServ run from another server, or no bot here: a notice
		// from this server says which one answers.
		host{s}.ServerNotice(c.uid, "["+s.cfg.Server.Name+" AdminServ] "+text)
	default:
		s.svc.Reply(bot, c.uid, text)
	}
}

// accountID is the NickServ account c is identified to, 0 for none.
func (s *Server) accountID(c *Client) int64 { return s.svc.AccountID(c.uid) }

// /ns, /cs, /ms, /os: the rest of the line goes to the service as if sent
// with /msg.
func (s *Server) cmdNS(c *Client, m irc.Message) { s.toAlias(c, "ns", m) }
func (s *Server) cmdCS(c *Client, m irc.Message) { s.toAlias(c, "cs", m) }
func (s *Server) cmdMS(c *Client, m irc.Message) { s.toAlias(c, "ms", m) }
func (s *Server) cmdOS(c *Client, m irc.Message) { s.toAlias(c, "os", m) }
func (s *Server) cmdAS(c *Client, m irc.Message) { s.toAlias(c, "as", m) }
func (s *Server) cmdHS(c *Client, m irc.Message) { s.toAlias(c, "hs", m) }
func (s *Server) cmdBS(c *Client, m irc.Message) { s.toAlias(c, "bs", m) }
func (s *Server) cmdHE(c *Client, m irc.Message) { s.toAlias(c, "he", m) }

// isServiceUID reports whether uid is a service bot (ours or a linked
// services server's).
func (s *Server) isServiceUID(uid string) bool {
	u := s.net.UserByUID(uid)
	return u != nil && u.Service
}

func (h host) DefaultHost(uid string) string {
	u := h.s.net.UserByUID(uid)
	if u == nil {
		return ""
	}
	if h.s.cfg.CloakEnabled() && u.Modes['x'] {
		return h.s.cloakFor(u)
	}
	return u.RealHost
}

func (s *Server) toAlias(c *Client, alias string, m irc.Message) {
	text := strings.Join(m.Params, " ")
	if s.svc.Off() {
		// Services run on another server: the line goes to its bot.
		nick := aliasBots[alias]
		bot := s.net.UserByNick(nick)
		if bot == nil || s.ours(bot.UID) || strings.TrimSpace(text) == "" {
			s.reply(c, irc.ErrServicesDown, nick, "Services are not available right now")
			return
		}
		s.routeUser(c.uid, bot, "PRIVMSG", text, nil)
		return
	}
	s.svc.MessageAlias(c.uid, alias, text)
}

// aliasBots are the bots behind /ns, /cs ...
var aliasBots = map[string]string{"ns": "NickServ", "cs": "ChanServ", "ms": "MemoServ", "os": "OperServ", "hs": "HostServ", "bs": "BotServ", "he": "HelpServ", "as": "AdminServ"}

// lockedFor and friends keep the oper password code short.
func (s *Server) lockedFor(key int64, src string) time.Duration { return s.svc.LockedFor(key, src) }

func (h host) ResetPeak() { h.s.maxLocal = h.s.localUsers() }

// Rehash is OperServ RELOAD. Services run on the loop, and so does REHASH:
// call rehash directly, posting and waiting would deadlock.
func (h host) Rehash(by string) error {
	_, err := h.s.rehash(by)
	return err
}

func (h host) JoinBlocked(uid, channel, key string) (string, bool) {
	s := h.s
	c, ch := s.clients[uid], s.net.Channel(channel)
	if c == nil || c.user == nil || ch == nil {
		return "", false
	}
	code, _, _ := s.joinRefusal(c, ch, key, false)
	switch code {
	case irc.ErrBannedFromChan, irc.ErrInviteOnlyChan, irc.ErrBadChannelKey, irc.ErrChannelIsFull, irc.ErrNeedReggedNick:
		return code, true
	}
	return code, false
}

func (h host) ForceJoin(uid, channel string) {
	s := h.s
	c := s.clients[uid]
	if c == nil && s.net.UserByUID(uid) != nil {
		s.svsJoinRemote(uid, channel) // on another server: it joins them
		return
	}
	if c == nil || c.user == nil {
		return
	}
	if s.emit(&state.Join{UID: uid, Channel: channel, TS: time.Now().Unix()}) != nil {
		return
	}
	if ch := s.net.Channel(channel); ch != nil {
		if ch.Topic != "" {
			s.sendTopic(c, ch)
		}
		s.joinNames(c, ch)
	}
}

func (h host) SetUserModes(uid, srcUID, modes string) bool {
	c := h.s.clients[uid]
	if c == nil || c.user == nil {
		return false
	}
	return h.s.setUserModeLine(c, srcUID, modes)
}

package server

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Ident lookups (RFC 1413), off by default ([server] ident_lookup): the
// server asks port 113 of a connecting computer who owns the connection.
// With an answer the username shows without the leading ~.

// identTimeout covers the whole question: connecting and the answer.
const identTimeout = 3 * time.Second

// identStart asks c's ident server; registration waits for the answer.
func (s *Server) identStart(c *Client) {
	if !s.cfg.Server.IdentLookup || c.websocket || s.proxyPort(c.port) {
		return // behind a proxy the other end of the connection isn't theirs
	}
	ra, ok := c.conn.RemoteAddr().(*net.TCPAddr)
	la, ok2 := c.conn.LocalAddr().(*net.TCPAddr)
	if !ok || !ok2 {
		return
	}
	port := s.identPort
	if port == 0 {
		port = 113
	}
	c.identBusy = true
	s.notice(c, "*** Checking Ident")
	gen := c.lookupGen
	go func() {
		id := identQuery(la.IP, net.JoinHostPort(ra.IP.String(), strconv.Itoa(port)), ra.Port, la.Port, identTimeout)
		s.post(func() {
			if c.closed || c.lookupGen != gen {
				return
			}
			c.identBusy = false
			if id != "" {
				c.identAnswer = id
				s.notice(c, "*** Got Ident response")
			} else {
				s.notice(c, "*** No Ident response")
			}
			s.tryRegister(c)
		})
	}()
}

// proxyPort reports whether our port takes PROXY protocol connections.
func (s *Server) proxyPort(port int) bool {
	for _, l := range s.cfg.Listen {
		if !l.Proxy {
			continue
		}
		if _, p, err := net.SplitHostPort(l.Address); err == nil && p == strconv.Itoa(port) {
			return true
		}
	}
	return false
}

// identQuery asks the ident server at addr about the connection from
// theirPort (on their side) to ourPort; "" when there is no usable answer.
func identQuery(from net.IP, addr string, theirPort, ourPort int, timeout time.Duration) string {
	d := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: from}}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "%d , %d\r\n", theirPort, ourPort); err != nil {
		return ""
	}
	line, _ := bufio.NewReader(&limitedConn{conn, 512}).ReadString('\n')
	return identUser(line, theirPort, ourPort)
}

// limitedConn stops reading after n bytes: an ident answer is one line.
type limitedConn struct {
	net.Conn
	n int
}

func (l *limitedConn) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("ident answer too long")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.Conn.Read(p)
	l.n -= n
	return n, err
}

// identUser reads "<their port> , <our port> : USERID : <os> : <user>"
// and returns the user, cleaned for use as an ident; "" for anything else.
func identUser(line string, theirPort, ourPort int) string {
	f := strings.SplitN(strings.TrimRight(line, "\r\n"), ":", 4)
	if len(f) != 4 || !strings.EqualFold(strings.TrimSpace(f[1]), "USERID") {
		return ""
	}
	a, b, ok := strings.Cut(f[0], ",")
	if !ok || strings.TrimSpace(a) != strconv.Itoa(theirPort) || strings.TrimSpace(b) != strconv.Itoa(ourPort) {
		return ""
	}
	var out strings.Builder
	for _, ch := range []byte(strings.TrimSpace(f[3])) {
		if out.Len() == maxIdentLen {
			break
		}
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == '-' {
			out.WriteByte(ch)
		}
	}
	return out.String()
}

package server

import (
	"runtime"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/version"
)

// cmdInfo answers INFO with what this server is (RPL_INFO, RPL_ENDOFINFO).
// A server name, when given, can only be this one.
func (s *Server) cmdInfo(c *Client, m irc.Message) {
	if t := m.Param(0); t != "" && !irc.Match(t, s.cfg.Server.Name) && s.net.UserByNick(t) == nil {
		s.reply(c, irc.ErrNoSuchServer, t, "No such server")
		return
	}
	for _, l := range s.infoLines(c) {
		s.reply(c, irc.RplInfo, l)
	}
	s.reply(c, irc.RplEndOfInfo, "End of /INFO list")
}

func (s *Server) infoLines(c *Client) []string {
	lines := []string{
		version.String(),
		"BeeIRCd - The Hive of IRC",
		"Where communities gather, conversations thrive, and every connection strengthens the hive.",
		"",
		"Made by BajuBesi Labs. Licence: GNU AGPL v3.",
		"Source: https://github.com/fhazal/BeeIRCd",
		"",
		"Built with " + runtime.Version() + buildTime(),
		"Running since " + s.created.UTC().Format("Mon Jan 2 2006 at 15:04:05 UTC"),
	}
	if c.isOper() && s.cfg.Path != "" {
		lines = append(lines, "Config file: "+s.cfg.Path)
	}
	return lines
}

// buildTime is ", from a commit made <time>" when the binary knows it.
func buildTime() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, st := range bi.Settings {
		if st.Key == "vcs.time" && st.Value != "" {
			return ", from a commit made " + st.Value
		}
	}
	return ""
}

// helpTopics holds HELP/HELPOP text: the syntax first, then what it does.
var helpTopics = map[string][]string{
	"AWAY":         {"AWAY [message]", "Marks you away with message; without one you are back."},
	"AUTHENTICATE": {"AUTHENTICATE <mechanism|data>", "SASL login (PLAIN or EXTERNAL); your client does this for you."},
	"CAP":          {"CAP LS|REQ|END [...]", "Asks for IRCv3 capabilities; your client does this for you."},
	"MARKREAD":     {"MARKREAD <target> [timestamp=...]", "Tells the server how far you have read in a channel or private chat, so your other devices know (IRCv3 read-marker, when the network offers the drafts); your client does this for you."},
	"ISUPPORT":     {"ISUPPORT", "Sends the server's feature list (005) again, also before you have signed in (IRCv3 extended-isupport); your client does this for you."},
	"BATCH":        {"BATCH +<id> draft/multiline <target> ... BATCH -<id>", "Sends several lines as one message (IRCv3 multiline): up to 24 lines or 4096 bytes. Your client does this when you paste a block of text."},
	"REDACT":       {"REDACT <target> <msgid> [reason]", "Takes back a message: your own for 15 minutes; channel ops and IRC operators any message in their channel (IRCv3 message-redaction)."},
	"REGISTER":     {"REGISTER <account|*> <email|*> <password>", "Registers your current nick from your client's sign-up screen (IRCv3 account-registration), with the same rules as /msg NickServ REGISTER."},
	"VERIFY":       {"VERIFY <account> <code>", "Confirms a new account with the code from the registration mail (IRCv3 account-registration), like /msg NickServ CONFIRM."},
	"CHATHISTORY":  {"CHATHISTORY LATEST|BEFORE|AFTER|AROUND|BETWEEN|TARGETS ...", "Fetches the history of a +H channel you are in (IRCv3 chathistory); your client does this for you. At most 100 lines per request."},
	"CHMODES":      chmodesHelp,
	"EXTBANS":      extbansHelp,
	"UMODES":       umodesHelp,
	"KNOCK":        {"KNOCK <#channel> [reason]", "Asks the ops of a +i, +k or full +l channel to let you in. Not on +K channels."},
	"SILENCE":      {"SILENCE [+|-]<nick|mask>", "Ignores private messages, notices and invites from someone, on the server.", "SILENCE alone lists your entries (at most 32)."},
	"SETNAME":      {"SETNAME <new real name>", "Changes your real name (at most 50 characters)."},
	"CHGNAME":      {"CHGNAME <nick> <real name>", "Changes someone's real name (opers, flag h)."},
	"SETHOST":      {"SETHOST <host>", "Changes your displayed host (opers, flag h)."},
	"SETIDENT":     {"SETIDENT <ident>", "Changes your displayed username (opers, flag h)."},
	"CHGHOST":      {"CHGHOST <nick> <host>", "Changes someone's displayed host (opers, flag h)."},
	"CHGIDENT":     {"CHGIDENT <nick> <ident>", "Changes someone's displayed username (opers, flag h)."},
	"REHASH":       {"REHASH", "Reads beeircd.conf again and applies what is safe while running; says what waits for a restart (opers, flag a)."},
	"SAJOIN":       {"SAJOIN <nick> <#channel[,#channel]>", "Makes someone join channels (opers, flag a)."},
	"SAPART":       {"SAPART <nick> <#channel[,#channel]> [reason]", "Makes someone leave channels (opers, flag a)."},
	"SANICK":       {"SANICK <nick> <newnick>", "Changes someone's nick (opers, flag a)."},
	"SAMODE":       {"SAMODE <#channel|nick> <modes> [params]", "Changes modes without needing channel status (opers, flag a)."},
	"SATOPIC":      {"SATOPIC <#channel> <topic>", "Sets a topic without needing channel status (opers, flag a)."},
	"INFO":         {"INFO", "Shows what this server is, its version and licence."},
	"INVITE":       {"INVITE <nick> <#channel>", "Invites someone to a channel."},
	"ISON":         {"ISON <nick> [nick ...]", "Shows which of these nicks are online."},
	"JOIN":         {"JOIN <#channel[,#channel]> [key[,key]]", "Joins channels. JOIN 0 leaves them all."},
	"KICK":         {"KICK <#channel> <nick[,nick]> [reason]", "Removes people from a channel (halfop and up).", "KICK #a,#b nick1,nick2 kicks nick1 from #a and nick2 from #b."},
	"KILL":         {"KILL <nick> <reason>", "Disconnects someone (opers)."},
	"SPAMREPORT":   {"SPAMREPORT <nick|ip> [place]", "Reports a spammer's IP to the [[spamreport]] places, like DroneBL (opers, flag k). LAN addresses, opers and EXCEPTION BAN masks are never reported."},
	"AUTH":         {"AUTH <nick>:<password>", "Logs in while connecting, when the server asks you to (a soft ban). Same as SASL."},
	"KLINE":        {"KLINE [%]<nick|user@host> [time] [reason]", "Bans someone from this server only (opers, flag k). Time: 30m, 12h, 7d (or +time before the mask); none or 0 = until removed. A % before the mask is a soft ban: people logged in to services pass. KLINE <user@host> alone or KLINE -<user@host> removes it."},
	"UNKLINE":      {"UNKLINE <user@host>", "Lifts a K-line (opers, flag k)."},
	"LINKS":        {"LINKS [mask]", "Lists the servers on the network."},
	"MAP":          {"MAP", "Shows the server tree and how many people are on each server."},
	"CONNECT":      {"CONNECT <server>", "Connects to a server in the link blocks now (opers, flag c)."},
	"SQUIT":        {"SQUIT <server> [reason]", "Ends a server link (opers, flag c)."},
	"REPUTATION":   {"REPUTATION [nick|ip|#channel|<N] [score]", "Reputation scores of IPs (opers, flag h; flag g to change one)."},
	"THROTTLE":     {"THROTTLE [STATUS|ON|OFF|RESET]", "The new-user connect throttle (opers, flag h; flag g to change it)."},
	"STATS":        {"STATS <l|c|k|f|u> [server]", "l links, c link blocks, k K-lines (opers); f spam filter rules (opers, flag k); u uptime."},
	"GLINE":        {"GLINE [-][%]<user@host> [duration reason]", "Bans someone from the whole network (= /os akill; opers, flag k).", "Duration like 1d or 2h30m, 0 = until removed; none = OperServ's default. -mask removes it, GLINE alone lists them. %mask is a soft ban: people logged in to services pass."},
	"ZLINE":        {"ZLINE [-]<ip> [duration reason]", "Bans an IP or range network-wide, before the connection says anything (= /os zline; opers, flag k).", "Same durations as GLINE. -ip removes it, ZLINE alone lists them."},
	"SHUN":         {"SHUN [-]<user@host> [duration reason]", "Lets someone stay connected but ignores almost everything they send (= /os shun; opers, flag k).", "Same durations as GLINE. -mask removes it, SHUN alone lists them."},
	"QLINE":        {"QLINE [-]<nick mask> [duration reason]", "Forbids nicks or channel names matching a mask (= /os sqline; opers, flag s).", "Same durations as GLINE. -mask removes it, QLINE alone lists them."},
	"RLINE":        {"RLINE [-]<realname mask> [duration reason]", "Bans people whose real name matches (= /os snline; opers, flag k).", "Same durations as GLINE. -mask removes it, RLINE alone lists them."},
	"ELINE":        {"ELINE [-]<user@host> [duration reason]", "Exempts a mask from network bans (= /os exception ban; opers, flag k). Session limits: /os exception.", "Same durations as GLINE. -mask removes it, ELINE alone lists them."},
	"SPAMFILTER": {"SPAMFILTER [add|del|test ...]", "Rules that catch spam as it is sent, on every linked server (opers, flag k). Alone it lists the rules (= STATS F).",
		"add [-simple|-regex] [-force] <targets> <action> <ban-time|-> <reason> <match ...>",
		" targets: c channel, p private, n private notice, N channel notice, P part, q quit, t topic, a away, u nick!user@host:realname",
		" actions: warn block kill tempshun shun gline gzline (kline = gline, zline = gzline). Use _ for spaces in the reason.",
		" A rule that would also catch normal chat is refused unless -force.",
		"del <id> removes a rule. test <targets> <text> shows which rules would catch text."},
	"ADMIN":    {"ADMIN [server]", "Shows who runs a server."},
	"LIST":     {"LIST [#channel|mask]", "Lists channels and their topics."},
	"LUSERS":   {"LUSERS", "Shows how many people and channels there are."},
	"MODE":     {"MODE <#channel|nick> [modes [params]]", "Shows or changes modes. See HELP CHMODES for channel modes."},
	"MONITOR":  {"MONITOR +|-|C|L|S [nick,...]", "Tells you when the nicks you watch come online or leave."},
	"MOTD":     {"MOTD [server]", "Shows the message of the day (of another server too)."},
	"NAMES":    {"NAMES <#channel>", "Shows who is on a channel."},
	"NICK":     {"NICK <newnick>", "Changes your nick."},
	"NOTICE":   {"NOTICE <target[,target]> <text>", "Sends a notice: like PRIVMSG, but never answered automatically."},
	"OPER":     {"OPER <nick> <oper password>", "Makes you an IRC operator. The oper password is separate from your NickServ one."},
	"PART":     {"PART <#channel[,#channel]> [reason]", "Leaves channels."},
	"PASS":     {"PASS <password>", "Sends a server password while connecting."},
	"PING":     {"PING <token>", "Asks the server to answer with PONG."},
	"PONG":     {"PONG <token>", "Answers the server's PING."},
	"PRIVMSG":  {"PRIVMSG <target[,target]> <text>", "Sends a message to a channel or a person.", "Targets like @#channel reach only the ops of #channel."},
	"QUIT":     {"QUIT [reason]", "Disconnects you."},
	"TAGMSG":   {"TAGMSG <target>", "Sends only message tags (typing and reactions); your client does this."},
	"TIME":     {"TIME", "Shows the server's time."},
	"TOPIC":    {"TOPIC <#channel> [topic]", "Shows or sets a channel's topic."},
	"USER":     {"USER <username> 0 * <realname>", "Sends your username and real name while connecting."},
	"USERHOST": {"USERHOST <nick> [nick ...]", "Shows the user@host of these nicks."},
	"VERSION":  {"VERSION", "Shows the server's version and what it supports."},
	"GLOBOPS":  {"GLOBOPS <text>", "Sends a message to the opers who have the g server notice letter, here and on the other servers."},
	"WALLOPS":  {"WALLOPS <text>", "Sends a message to everyone with user mode +w (opers)."},
	"WHO":      {"WHO <#channel|mask> [o][%fields[,token]]", "Lists people on a channel or matching a mask; o shows only opers. With %fields (WHOX: t c u i h s n f d l a o r) each person is one line with just those fields, a for the account."},
	"WHOIS":    {"WHOIS <nick>", "Shows who someone is."},
	"WHOWAS":   {"WHOWAS <nick> [count]", "Shows who used a nick that is gone."},
}

// cmdHelp answers HELP and HELPOP with the modern help numerics:
// 704 first line, 705 the rest, 706 the end, 524 for an unknown topic.
func (s *Server) cmdHelp(c *Client, m irc.Message) {
	subject := strings.ToUpper(strings.TrimPrefix(m.Param(0), "/"))
	if subject == "" {
		subject = "*"
	}
	lines := s.helpLines(subject)
	if lines == nil {
		s.reply(c, irc.ErrHelpNotFound, subject, "No help available on this topic")
		return
	}
	s.reply(c, irc.RplHelpStart, subject, lines[0])
	for _, l := range lines[1:] {
		s.reply(c, irc.RplHelpTxt, subject, l)
	}
	s.reply(c, irc.RplEndOfHelp, subject, "End of /HELP")
}

// helpLines is the HELP text of a topic ("*" the index), nil when there
// is none. HelpServ answers from it too.
func (s *Server) helpLines(subject string) []string {
	if subject == "*" {
		return helpIndex()
	}
	lines := helpTopics[subject]
	if subject == "CHMODES" && lines != nil && !s.cfg.FullPrefixes() {
		lines = shortPrefixHelp(lines)
	}
	return lines
}

// umodesHelp is HELP UMODES.
var umodesHelp = []string{
	"***** User modes *****",
	"Anyone:",
	" i invisible         w wallops            x cloaked host",
	" B bot (WHOIS shows it)                   d deaf: no channel messages",
	" D no private messages (opers still can)  R private messages only from",
	"                                            identified users",
	" T no CTCPs          p hide my channels in WHOIS",
	" g caller ID: private messages only from people on my /ACCEPT list",
	" G hide the words in [censor] of beeircd.conf in private messages to me",
	" Z private messages only with TLS users",
	"Opers:",
	" H hide that I'm an oper                  W see who WHOISes me",
	" q can't be kicked (flag a)               s server notices (snomask)",
	"   +s alone gives the default letters acdfgkloqrxGKLOX; +s +cq-k adds c, q",
	"   and takes k away. Letters (lowercase here, uppercase other servers):",
	"   a everything else, c/C connects, q/Q quits, k/K kills, o/O opers,",
	"   x/X bans, f spam filter, d DNSBL, l/L links, r rehash,",
	"   n/N nick changes, t STATS, v oper override",
	"Opers and HelpServ helpers:",
	" h available for help: HelpServ sends you people's questions",
	"Set by the server:",
	" o oper    r identified    z connected with TLS",
}

// helpIndex is the HELP page without a topic.
func helpIndex() []string {
	var names []string
	for n := range helpTopics {
		if n != "CHMODES" && n != "UMODES" && n != "EXTBANS" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	lines := []string{"***** BeeIRCd help *****", "HELP <command> explains a command. Commands:"}
	for len(names) > 0 {
		n := min(8, len(names))
		lines = append(lines, " "+strings.Join(names[:n], " "))
		names = names[n:]
	}
	return append(lines,
		"Other topics: CHMODES (channel modes), EXTBANS (special bans), UMODES (user modes).",
		"Services: /ns help, /cs help, /ms help, /hs help, /bs help, /os help, /as help",
		"Ask a person: /msg HelpServ <your question>")
}

// shortPrefixHelp drops owner/admin/halfop from the CHMODES status lines
// when the server uses only @ and +.
func shortPrefixHelp(in []string) []string {
	out := make([]string, 0, len(in))
	for _, l := range in {
		switch {
		case strings.HasPrefix(l, "~q "):
			continue
		case strings.HasPrefix(l, "%h "):
			l = "@o op (@)          +v voice (@)"
		}
		out = append(out, l)
	}
	return out
}

package server

import (
	"encoding/base64"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/store"
)

// Network bans over links: AKILL = G-line, ZLINE = GZ-line,
// SHUN = shun, ELINE = ban exception, as UnrealIRCd's TKL. One list per
// server (the services database), kept the same everywhere: each change
// goes to every link, the burst sends the whole list, and every server
// enforces it on its own users.

var banTypes = map[string]byte{
	store.BanAkill:  link.BanGline,
	store.BanZline:  link.BanGZline,
	store.BanShun:   link.BanShun,
	store.BanEline:  link.BanException,
	store.BanSNLine: link.BanRealname, // BeeIRCd links only
}

func banKind(t byte) string {
	for k, v := range banTypes {
		if v == t {
			return k
		}
	}
	return ""
}

// banItem writes a ban for the wire.
func (s *Server) banItem(b store.NetBan, add bool) *link.Ban {
	it := &link.Ban{Source: s.cfg.Server.SID, Add: add, Type: banTypes[b.Kind], SetBy: orStr(b.SetBy, s.cfg.Server.Name),
		SetAt: b.SetAt.Unix(), Reason: orStr(b.Reason, "No reason")}
	if !b.Expires.IsZero() {
		it.Expires = b.Expires.Unix()
	}
	switch {
	case irc.IsPlaceMask(b.Mask): // ~C:NL travels as ~C: NL
		it.User, it.Host = irc.SplitServerExtban(b.Mask, false)
	case b.Kind == store.BanZline:
		it.User, it.Host = "*", b.Mask
	case b.Kind == store.BanSNLine:
		it.User, it.Host = "*", base64.RawURLEncoding.EncodeToString([]byte(b.Mask))
	default:
		it.User, it.Host, _ = strings.Cut(b.Mask, "@")
		if it.Host == "" {
			it.User, it.Host = "*", b.Mask
		}
	}
	if b.Kind == store.BanEline {
		it.Exempt = "GZs" // what an ELINE lifts here: AKILL, ZLINE, SHUN
	}
	return it
}

// linkBanChanged sends a ban change to every link but the one it came
// from (services call it, see OnBanChange).
func (s *Server) linkBanChanged(b store.NetBan, add bool) {
	it := s.banItem(b, add)
	for _, o := range s.upLinks(s.banFrom) {
		if it.Type == link.BanRealname && !o.peer.Bee {
			continue // UnrealIRCd has no realname TKL
		}
		for _, line := range o.codecOf().Encode(it) {
			o.send(line)
		}
	}
	if add && s.banFrom == nil {
		return // our own: services already removed whoever it hits
	}
	if add {
		s.enforceBan(b)
	}
}

// banBurst is the ban list for a new link.
func (s *Server) banBurst(l *linkConn) []string {
	var out []string
	cd := l.codecOf()
	for _, b := range s.svc.LinkedBans() {
		if b.Kind == store.BanSNLine && !l.peer.Bee {
			continue
		}
		out = append(out, cd.Encode(s.banItem(b, true))...)
	}
	out = append(out, s.qlineBurst(l)...)
	out = append(out, s.spamBurst(l)...)
	return out
}

// remoteBan is a TKL from l.
func (s *Server) remoteBan(l *linkConn, raw irc.Message, b *link.Ban) {
	if b.Type == link.BanQline {
		s.remoteQline(l, raw, b)
		return
	}
	if b.Type == link.BanRealname {
		if m, err := base64.RawURLEncoding.DecodeString(b.Host); err == nil {
			b.User, b.Host = "", string(m)
		} else {
			return
		}
	}
	kind := banKind(b.Type)
	ext := ""
	if irc.IsPlaceUser(b.User) {
		// UnrealIRCd's extended server ban: ~country: NL. The ones we
		// don't know pass on like the kinds we don't keep.
		var ok bool
		if ext, ok = irc.ServerExtban(b.User + b.Host); !ok {
			b.Unsupported = true
		}
	}
	if b.Unsupported || kind == "" {
		// Nick bans, spamfilters ...: not ours to keep, but the servers
		// further on may be UnrealIRCd.
		for _, o := range s.upLinks(l) {
			o.send(raw.String())
		}
		return
	}
	mask := b.Host
	if kind != store.BanZline && kind != store.BanSNLine {
		mask = orStr(b.User, "*") + "@" + b.Host
	}
	mask = strings.ToLower(mask)
	if ext != "" {
		mask = ext
	}
	nb := store.NetBan{Kind: kind, Mask: mask, Reason: irc.Truncate(b.Reason, 200), SetBy: b.SetBy, SetAt: time.Unix(b.SetAt, 0)}
	if b.SetAt == 0 {
		nb.SetAt = time.Now()
	}
	if b.Expires > 0 {
		nb.Expires = time.Unix(b.Expires, 0)
	}
	if !b.Add && nb.Reason == "" {
		// InspIRCd's DELLINE has no reason: the ban we keep has it.
		for _, have := range s.svc.LinkedBans() {
			if have.Kind == kind && strings.EqualFold(have.Mask, mask) {
				nb.Reason = have.Reason
				break
			}
		}
	}
	s.banFrom = l
	changed := s.svc.RemoteBan(nb, b.Add)
	s.banFrom = nil
	if changed && l.eos {
		// UnrealIRCd names the setter nick!user@host; the notice, like
		// InspIRCd's, names the nick.
		by, _, _ := strings.Cut(nb.SetBy, "!")
		switch {
		case !b.Add:
			s.snoBanRemoved('X', by, kind, nb.Mask, nb.Reason)
		default:
			s.snoBanAdded('X', by, kind, nb.Mask, nb.Reason, nb.SetAt, nb.Expires)
		}
	}
}

// enforceBan removes our users a ban from another server hits.
func (s *Server) enforceBan(b store.NetBan) {
	switch b.Kind {
	case store.BanAkill, store.BanZline, store.BanSNLine:
	default:
		return
	}
	var hit []*Client
	var bans []*store.NetBan
	for _, c := range s.clients {
		if c.user == nil || c.closed || c.user.Service {
			continue
		}
		u := c.user
		if k := s.svc.ConnectBan(u.TrueIdent(), u.RealHost, u.IP, u.Realname, u.Account != ""); k != nil {
			hit = append(hit, c)
			bans = append(bans, k)
		}
	}
	for i, c := range hit {
		k := bans[i]
		s.svc.LogBanHit(k.Kind, k.Mask, c.logMask(c.nick), k.SetBy, k.Reason)
		s.reply(c, irc.ErrYoureBannedCreep, s.cfg.Messages.BanText("You are banned from this network: "+b.Reason))
		s.banQuit(c, "Banned", b.Reason)
	}
}

package server

// The burst. When a link comes up both sides send
// every user and channel they have; nick collisions are settled (L5) and
// channels merged by timestamp (L6). Users joining through a burst reach
// local clients inside an IRCv3 netjoin batch. A split takes the users
// behind it off the network.
//
// Live changes after the burst (NICK, JOIN, PRIVMSG ... over links) are
// in link_propagate.go.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/state"
)

// behind reports whether server sid is reached through l.
func (s *Server) behind(l *linkConn, sid string) bool {
	r := s.links.servers[sid]
	return r != nil && r.via == l
}

// userHops is the hop count sent for a user of server sid.
func (s *Server) userHops(sid string) int {
	if si, ok := s.servicesInfo(); ok && sid == si.SID {
		return 2
	}
	return s.hopsOf(sid) + 1
}

// serverDescription is a server's description: ours, or a linked one's
// (WHOIS 312).
func (s *Server) serverDescription(name string) string {
	if r := s.serverByName(name); r != nil {
		return r.desc
	}
	if si, ok := s.servicesInfo(); ok && strings.EqualFold(si.Name, name) {
		return si.Description
	}
	return s.cfg.Server.Description
}

// uidServer is the server a UID belongs to ("" when it isn't a UID).
func uidServer(uid string) string {
	if len(uid) != 9 {
		return ""
	}
	return uid[:3]
}

// codecOf is l's codec, made once the handshake is done.
func (l *linkConn) codecOf() link.Codec {
	if l.codec == nil {
		l.codec = l.hs.Codec()
	}
	return l.codec
}

// ---- our burst ----

// burstBody is every user and channel not behind l, written for l.
func (s *Server) burstBody(l *linkConn) []string {
	cd := l.codecOf()
	var out []string
	users := s.net.Users()
	sort.Slice(users, func(i, j int) bool { return users[i].UID < users[j].UID })
	for _, u := range users {
		sid := uidServer(u.UID)
		if s.behind(l, sid) {
			continue
		}
		out = append(out, cd.User(s.linkUser(u, s.userHops(sid)), sid)...)
		if u.Away != "" {
			out = append(out, cd.Away(u.UID, u.Away))
		}
	}
	chans := s.net.Channels()
	sort.Slice(chans, func(i, j int) bool { return chans[i].Name < chans[j].Name })
	for _, ch := range chans {
		lc := link.Channel{Name: ch.Name, TS: ch.TS, Args: map[byte]string{}}
		for uid, m := range ch.Members {
			if s.behind(l, uidServer(uid)) {
				continue
			}
			lc.Members = append(lc.Members, link.Member{UID: uid, Ranks: rankLetters(m.Ranks)})
		}
		if len(lc.Members) == 0 {
			continue
		}
		sort.Slice(lc.Members, func(i, j int) bool { return lc.Members[i].UID < lc.Members[j].UID })
		lc.Modes = link.SortedModes(ch.Modes)
		for i := 0; i < len(lc.Modes); i++ {
			switch m := lc.Modes[i]; {
			case m == 'k':
				lc.Args[m] = ch.Key
			case m == 'l':
				lc.Args[m] = strconv.Itoa(ch.Limit)
			case state.IsParamMode(m):
				lc.Args[m] = ch.Param(m)
			}
		}
		for _, mode := range []byte{'b', 'e', 'I'} {
			for _, e := range ch.Lists[mode] {
				lc.Lists = append(lc.Lists, link.ListEntry{Mode: mode, Mask: e.Mask, SetBy: orStr(e.SetBy, s.cfg.Server.Name), SetAt: e.SetAt.Unix()})
			}
		}
		out = append(out, cd.Channel(lc, s.cfg.Server.SID)...)
		if ch.Topic != "" {
			out = append(out, cd.Topic(link.Topic{Channel: ch.Name, Text: ch.Topic, By: orStr(ch.TopicBy, s.cfg.Server.Name), At: ch.TopicAt.Unix()}, s.cfg.Server.SID))
		}
	}
	return append(out, s.banBurst(l)...)
}

func (s *Server) linkUser(u *state.User, hops int) link.User {
	modes := link.SortedModes(u.Modes)
	if u.Service {
		// +S marks a service bot, as in UnrealIRCd: the other side keeps
		// it out of the people counts and lists.
		modes = link.SortedModes(withMode(u.Modes, 'S'))
	}
	return link.User{
		UID: u.UID, Nick: u.Nick, NickTS: u.NickTS, Hops: hops,
		Ident: u.Ident, RealHost: u.RealHost, Host: u.Host, Cloak: s.userCloak(u), IP: u.IP,
		Account: u.Account, Modes: modes, Realname: u.Realname,
	}
}

func withMode(m map[byte]bool, c byte) map[byte]bool {
	out := make(map[byte]bool, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	out[c] = true
	return out
}

// userCloak is the host +x gives u: ours made here, others' from their
// server; "" when cloaks are off (or a service).
func (s *Server) userCloak(u *state.User) string {
	switch {
	case u.Cloak != "":
		return u.Cloak
	case !s.ours(u.UID) || u.Service || !s.cfg.CloakEnabled():
		return ""
	}
	return s.cloakFor(u)
}

// rankLetters writes ranks as mode letters, highest first ("ov").
func rankLetters(r state.Rank) string {
	var b []byte
	for _, ri := range state.Ranks {
		if r&ri.Rank != 0 {
			b = append(b, ri.Mode)
		}
	}
	return string(b)
}

// ---- their burst ----

// linkItem handles a decoded burst line from l; false when m wasn't one.
func (s *Server) linkItem(l *linkConn, m irc.Message) bool {
	switch it := l.codecOf().Decode(m).(type) {
	case *link.User:
		s.remoteUser(l, m.Source, it)
	case *link.Channel:
		s.remoteSJoin(l, m.Source, it)
	case *link.Topic:
		s.remoteTopic(l, m.Source, it)
	case *link.Away:
		if u := s.net.UserByUID(it.UID); u != nil && s.behind(l, uidServer(u.UID)) && u.Away != it.Message {
			s.emitFrom(l, m.Source, &state.Away{UID: u.UID, Message: it.Message})
		}
	case *link.Kill:
		s.remoteKill(l, it)
	case *link.SvsKill:
		s.remoteSvsKill(l, it)
	case *link.SvsJoin:
		s.remoteSvsJoin(l, m, it)
	case *link.SvsPart:
		s.remoteSvsPart(l, m, it)
	default:
		return s.linkLive(l, m, it)
	}
	return true
}

// ignoreOnce logs something we skip, once per link and kind.
func (s *Server) ignoreOnce(l *linkConn, kind, format string, a ...any) {
	if l.ignored[kind] {
		return
	}
	l.ignored[kind] = true
	s.log.Printf("link %s: "+format, append([]any{l.peer.Name}, a...)...)
}

func (s *Server) remoteUser(l *linkConn, source string, in *link.User) {
	src := s.sourceServer(l, source)
	home := s.links.servers[uidServer(in.UID)]
	switch {
	case src == nil || home == nil || home.via != l:
		s.dropLink(l, fmt.Sprintf("UID %s (%s) from a server that isn't behind this link", in.UID, in.Nick))
		return
	case s.net.UserByUID(in.UID) != nil:
		s.dropLink(l, "UID collision: "+in.UID+" is on the network already")
		return
	}
	cd := l.codecOf()
	if !irc.ValidNick(in.Nick, 64) || strings.EqualFold(in.Nick, in.UID) {
		if !cd.Rename() {
			l.send(cd.Kill(s.cfg.Server.SID, in.UID, "Bad nickname"))
			s.ignoreOnce(l, "badnick:"+in.Nick, "killed %s: nick %q is not valid here", in.UID, in.Nick)
			return
		}
		in.Nick = in.UID
	}
	if ex := s.net.UserByNick(in.Nick); ex != nil && !s.ours(ex.UID) && uidServer(ex.UID) == uidServer(in.UID) {
		// One server never has two users with one nick, so the one we
		// hold is a ghost: we missed how it left. Drop it here; killing
		// the real user over it would be wrong.
		s.sno('l', "Dropped stale %s (%s): %s introduced the nick again as %s", ex.Nick, ex.UID, home.name, in.UID)
		s.emitQuiet(&state.UserQuit{UID: ex.UID, Reason: "Gone (" + home.name + " has the nick again)"})
	}
	if ex := s.net.UserByNick(in.Nick); ex != nil {
		if ex.Service && s.ours(ex.UID) {
			// A services server behind the link (Anope on UnrealIRCd):
			// one network, one set of services.
			s.dropLink(l, fmt.Sprintf("the network behind %s has its own services (%s on %s); only one server may run them, set [services] enabled = false here", l.peer.Name, in.Nick, home.name))
			return
		}
		keep, ok := s.collide(l, ex, in, home.name)
		if !ok {
			return // the newcomer was killed
		}
		if !keep {
			in.Nick = in.UID
		}
	}
	modes := map[byte]bool{}
	for i := 0; i < len(in.Modes); i++ {
		if strings.IndexByte(userModes, in.Modes[i]) >= 0 {
			modes[in.Modes[i]] = true
		}
	}
	u := &state.User{
		UID: in.UID, Nick: in.Nick, Ident: in.Ident, Host: in.Host, RealHost: in.RealHost,
		IP: in.IP, Realname: in.Realname, Server: home.name, Account: in.Account,
		SignOn: time.Unix(in.NickTS, 0), NickTS: in.NickTS, Modes: modes, TLS: modes['z'], Cloak: in.Cloak,
		Channels: map[string]*state.Channel{}, Service: strings.IndexByte(in.Modes, 'S') >= 0,
	}
	s.geoFill(u) // every server looks them up itself: nothing extra on the link
	if err := s.emitFrom(l, source, &state.UserAdd{User: u}); err != nil {
		s.dropLink(l, fmt.Sprintf("could not add %s (%s): %v", in.Nick, in.UID, err))
		return
	}
	if !u.Service && s.serverSynced(uidServer(u.UID)) {
		s.snoOnly('C', "Client connecting at "+u.Server+": "+snoMaskIP(u)+" ["+u.Realname+"\x0F]")
	}
}

// renames reports whether u's side settles collisions by renaming: a user
// here, or one behind a BeeIRCd link.
func (s *Server) renames(u *state.User) bool {
	sid := uidServer(u.UID)
	if sid == s.cfg.Server.SID {
		return true
	}
	r := s.links.servers[sid]
	return r != nil && r.via.codec != nil && r.via.codec.Rename()
}

// collide settles a nick collision between ex (on the network) and in
// (arriving from l). keep: in keeps its nick; ok false: in was killed
// and must not be added.
//
// Between BeeIRCd servers (L5) the loser is renamed to its UID: an
// identified user beats one who isn't, then the older nick wins, equal
// times rename both. Otherwise UnrealIRCd's rule (src/modules/nick.c):
// equal times kill both; with a different user@host the older wins, with
// the same user@host (a reconnect) the newer wins; the loser is killed.
func (s *Server) collide(l *linkConn, ex *state.User, in *link.User, inServer string) (keep, ok bool) {
	exServer := ex.Server
	rename := l.codecOf().Rename() && s.renames(ex)
	exWins, inWins := collisionWinner(rename,
		collider{ts: ex.NickTS, account: ex.Account, ident: ex.TrueIdent(), host: ex.RealHost},
		collider{ts: in.NickTS, account: in.Account, ident: in.Ident, host: in.RealHost})
	how := "renamed"
	if !rename {
		how = "killed"
	}
	switch {
	case exWins:
		s.sno('l', "Nick collision on %s: %s (%s) keeps it, %s (%s) %s", in.Nick, ex.UID, exServer, in.UID, inServer, how)
	case inWins:
		s.sno('l', "Nick collision on %s: %s (%s) keeps it, %s (%s) %s", in.Nick, in.UID, inServer, ex.UID, exServer, how)
	default:
		s.sno('l', "Nick collision on %s: %s (%s) and %s (%s) both %s (same time)", in.Nick, ex.UID, exServer, in.UID, inServer, how)
	}
	if rename {
		if !exWins {
			s.renameToUID(ex)
		}
		if t, ok := l.codecOf().(interface{ TellsRenames() bool }); ok && t.TellsRenames() && !inWins {
			// InspIRCd decides by its own rule; tell it that its user
			// lost here (its SAVE), so both sides agree on the nick.
			for _, line := range l.codecOf().Encode(&link.ForceNick{Source: s.cfg.Server.SID, UID: in.UID, Nick: in.UID, TS: in.NickTS}) {
				l.send(line)
			}
		}
		return inWins, true
	}
	comment := fmt.Sprintf("Nick collision: %s <- %s", exServer, inServer)
	if !exWins {
		s.killForCollision(ex, comment)
	}
	if !inWins {
		l.send(l.codecOf().Kill(s.cfg.Server.SID, in.UID, fmt.Sprintf("Nick collision: %s <- %s", inServer, exServer)))
		return false, false
	}
	return true, true
}

// collider is what a nick collision looks at.
type collider struct {
	ts          int64
	account     string
	ident, host string
}

// collisionWinner says who keeps the nick: rename is the BeeIRCd rule
// (L5), otherwise UnrealIRCd's (see collide). Both false: both lose.
func collisionWinner(rename bool, ex, in collider) (exWins, inWins bool) {
	if rename {
		exAcc, inAcc := ex.account != "", in.account != ""
		switch {
		case exAcc != inAcc:
			return exAcc, inAcc
		case ex.ts < in.ts:
			return true, false
		case ex.ts > in.ts:
			return false, true
		}
		return false, false
	}
	differ := !strings.EqualFold(ex.ident, in.ident) || !strings.EqualFold(ex.host, in.host)
	switch {
	case ex.ts == in.ts:
		return false, false
	case differ && ex.ts > in.ts, !differ && ex.ts < in.ts:
		return false, true
	}
	return true, false
}

// renameToUID gives u its UID as nick (collision loser, L5).
func (s *Server) renameToUID(u *state.User) {
	if c := s.clientOf(u); c != nil {
		s.stdReply(c, "NOTE", "*", "NICK_COLLISION", "Your nick "+u.Nick+" collided with someone on another server who had it first; you are now "+u.UID, "", u.Nick)
	}
	s.emit(&state.NickChange{UID: u.UID, Nick: u.UID, TS: time.Now().Unix()})
}

// killForCollision removes u (UnrealIRCd's rule) here and tells every link.
func (s *Server) killForCollision(u *state.User, comment string) {
	comment = unwrapKill(comment)
	s.svc.LogKill(u, s.cfg.Server.Name, comment)
	s.linkBroadcastKill(nil, s.cfg.Server.SID, u.UID, comment)
	if c := s.clientOf(u); c != nil {
		c.send(irc.Message{Source: s.cfg.Server.Name, Command: "KILL", Params: []string{u.Nick, comment}, Trailing: true}.String())
		s.origin = &linkOrigin{quiet: true} // every link has the KILL
		s.quit(c, "Killed ("+s.cfg.Server.Name+" ("+comment+"))")
		return
	}
	s.emitQuiet(&state.UserQuit{UID: u.UID, Reason: "Killed (" + s.cfg.Server.Name + " (" + comment + "))"})
}

// remoteKill is a KILL from l for a user anywhere.
func (s *Server) remoteKill(l *linkConn, k *link.Kill) {
	u := s.net.UserByUID(k.UID)
	if u == nil {
		return // gone already (both sides killed it in a collision)
	}
	by, shown, src := k.Source, k.Source, k.Source
	if r := s.links.servers[by]; r != nil {
		by, shown, src = r.name, r.name, r.name // a server's kill keeps its name
	} else if v := s.net.UserByUID(by); v != nil {
		by, shown, src = v.Nick, s.killedBy(v.Nick), v.Nick
		if shown != by {
			src = s.cfg.Server.Name // [messages] hide_killed_by: not the oper
		}
	}
	why := unwrapKill(k.Reason)
	reason := "Killed (" + shown + " (" + why + "))"
	s.svc.LogKill(u, by, why)
	s.sno('K', "Remote kill by %s: %s (%s)", by, snoRealMask(u), why)
	s.linkBroadcastKill(l, k.Source, u.UID, why) // on to the rest of the network
	if c := s.clientOf(u); c != nil {
		c.send(irc.Message{Source: src, Command: "KILL", Params: []string{u.Nick, why}, Trailing: true}.String())
		s.origin = &linkOrigin{quiet: true}
		s.quit(c, reason)
		return
	}
	s.snoRemoteQuit(u, reason)
	s.emitQuiet(&state.UserQuit{UID: u.UID, Reason: reason})
}

// remoteSvsKill is SVSKILL: services remove a user anywhere. UnrealIRCd
// sends it to every server and each drops the user with the reason as
// its quit message (src/modules/svskill.c).
func (s *Server) remoteSvsKill(l *linkConn, k *link.SvsKill) {
	u := s.userByUIDOrNick(k.UID)
	if u == nil || u.Service && s.ours(u.UID) {
		return
	}
	for _, o := range s.upLinks(l) {
		o.send(":" + k.Source + " SVSKILL " + u.UID + " :" + k.Reason)
	}
	reason := s.hideKillerIn(k.Reason)
	if c := s.clientOf(u); c != nil {
		s.origin = &linkOrigin{quiet: true} // every link has the SVSKILL
		s.quit(c, reason)
		return
	}
	s.snoRemoteQuit(u, reason)
	s.emitQuiet(&state.UserQuit{UID: u.UID, Reason: reason})
}

// hideKillerIn applies [messages] hide_killed_by to a quit reason shaped
// like a kill, "Killed (who (why))", as services send in SVSKILL; any
// other text stays as it is.
func (s *Server) hideKillerIn(reason string) string {
	if s.cfg.Messages.HideKilledBy == "" || !strings.HasPrefix(reason, "Killed (") || !strings.HasSuffix(reason, "))") {
		return reason
	}
	rest := reason[len("Killed ("):]
	i := strings.Index(rest, " (")
	if i <= 0 || strings.ContainsAny(rest[:i], " ()") {
		return reason
	}
	return "Killed (" + s.killedBy(rest[:i]) + rest[i:]
}

// supportedRank turns a rank letter from another server into one this
// server shows: with only @ and +, owner and admin become op, halfop
// voice.
func (s *Server) supportedRank(m byte) state.Rank {
	if strings.IndexByte(s.rankModes(), m) < 0 {
		switch m {
		case 'q', 'a':
			m = 'o'
		case 'h':
			m = 'v'
		}
	}
	return state.RankForMode(m)
}

// chanModeKnown reports whether m is a channel mode this server has
// (lists and ranks aside).
func chanModeKnown(m byte) bool {
	return strings.IndexByte(chanModesFlags+chanModesParam+chanModesKey, m) >= 0
}

// remoteSJoin merges a channel from l's burst (UnrealIRCd's SJOIN rule):
// an older channel wins its modes, lists and ranks; the same age merges;
// a younger one only adds members.
func (s *Server) remoteSJoin(l *linkConn, source string, c *link.Channel) {
	src := s.sourceServer(l, source)
	if src == nil || !irc.ValidChannel(c.Name, 200) {
		s.ignoreOnce(l, "sjoin:"+c.Name, "SJOIN for %q from %s skipped", c.Name, source)
		return
	}
	ch := s.net.Channel(c.Name)
	removeTheirs, merge := false, false
	if ch != nil {
		switch {
		case c.TS < ch.TS:
			s.sno('l', "Channel %s: %s has it from %s, older than ours; our modes and ranks are dropped", ch.Name, src.name, time.Unix(c.TS, 0).UTC().Format(time.DateTime))
			s.clearChannel(l, ch, src.name)
			s.emitFrom(l, src.sid, &state.ChannelTS{Channel: ch.Name, TS: c.TS})
		case c.TS == ch.TS:
			merge = true
		default:
			removeTheirs = true
		}
	}
	for _, m := range c.Members {
		u := s.net.UserByUID(m.UID)
		if u == nil || !s.behind(l, uidServer(m.UID)) {
			s.ignoreOnce(l, "member:"+m.UID, "SJOIN %s: member %s unknown or not behind this link", c.Name, m.UID)
			continue
		}
		var ranks state.Rank
		if !removeTheirs {
			for i := 0; i < len(m.Ranks); i++ {
				ranks |= s.supportedRank(m.Ranks[i])
			}
		}
		if ch = s.net.Channel(c.Name); ch != nil && ch.Members[u.UID] != nil {
			if ranks != 0 {
				var chg []state.ModeChange
				for _, ri := range state.Ranks {
					if ranks&ri.Rank != 0 {
						chg = append(chg, state.ModeChange{Add: true, Mode: ri.Mode, UID: u.UID, Arg: u.Nick})
					}
				}
				s.emitFrom(l, src.sid, &state.ChannelMode{Channel: ch.Name, By: src.name, At: time.Now(), Changes: chg})
			}
			continue
		}
		s.emitFrom(l, src.sid, &state.Join{UID: u.UID, Channel: c.Name, TS: c.TS, Ranks: ranks, Burst: true})
	}
	ch = s.net.Channel(c.Name)
	if ch == nil || removeTheirs {
		return
	}
	var chg []state.ModeChange
	for i := 0; i < len(c.Modes); i++ {
		m := c.Modes[i]
		arg := c.Args[m]
		switch {
		case !chanModeKnown(m):
			s.ignoreOnce(l, "cmode:"+string(m), "channel mode %c from %s is not one we have; skipped", m, src.name)
			continue
		case m == 'k' && merge && ch.Modes['k'] && ch.Key >= arg:
			continue // the same age: the larger key wins on both sides
		case m == 'l' && merge && ch.Modes['l']:
			if n, _ := strconv.Atoi(arg); n <= ch.Limit {
				continue // the larger limit wins
			}
		case state.IsParamMode(m) && merge && ch.Modes[m] && ch.Param(m) >= arg:
			continue
		}
		chg = append(chg, state.ModeChange{Add: true, Mode: m, Arg: arg})
	}
	if len(chg) > 0 {
		s.emitFrom(l, src.sid, &state.ChannelMode{Channel: ch.Name, By: src.name, At: time.Now(), Changes: chg})
	}
	// Lists keep who set them and when: one event per setter and time.
	for i := 0; i < len(c.Lists); {
		j := i
		for j < len(c.Lists) && c.Lists[j].SetBy == c.Lists[i].SetBy && c.Lists[j].SetAt == c.Lists[i].SetAt {
			j++
		}
		var lc []state.ModeChange
		for _, e := range c.Lists[i:j] {
			lc = append(lc, state.ModeChange{Add: true, Mode: e.Mode, Arg: e.Mask})
		}
		at := time.Unix(c.Lists[i].SetAt, 0)
		if c.Lists[i].SetAt == 0 {
			at = time.Now()
		}
		s.emitFrom(l, src.sid, &state.ChannelMode{Channel: ch.Name, By: orStr(c.Lists[i].SetBy, src.name), At: at, Changes: lc})
		i = j
	}
}

// clearChannel takes away every mode, list entry and rank of ch: an older
// copy of it came over a link.
func (s *Server) clearChannel(l *linkConn, ch *state.Channel, by string) {
	var chg []state.ModeChange
	for _, m := range link.SortedModes(ch.Modes) {
		switch b := byte(m); {
		case b == 'k':
			chg = append(chg, state.ModeChange{Mode: b, Arg: ch.Key})
		default:
			chg = append(chg, state.ModeChange{Mode: b})
		}
	}
	for _, mode := range []byte{'b', 'e', 'I'} {
		for _, e := range ch.Lists[mode] {
			chg = append(chg, state.ModeChange{Mode: mode, Arg: e.Mask})
		}
	}
	uids := make([]string, 0, len(ch.Members))
	for uid := range ch.Members {
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	for _, uid := range uids {
		mem := ch.Members[uid]
		for _, ri := range state.Ranks {
			if mem.Has(ri.Rank) {
				chg = append(chg, state.ModeChange{Mode: ri.Mode, UID: uid, Arg: mem.User.Nick})
			}
		}
	}
	if len(chg) > 0 {
		// The other links lose them too; l never had them.
		s.emitFrom(l, "", &state.ChannelMode{Channel: ch.Name, By: by, At: time.Now(), Changes: chg})
	}
}

// remoteTopic: from a server (a burst) the newer topic wins (UnrealIRCd's
// rule); a person changing it always does.
func (s *Server) remoteTopic(l *linkConn, src string, t *link.Topic) {
	ch := s.net.Channel(t.Channel)
	if ch == nil {
		return
	}
	user := s.net.UserByUID(src)
	if user == nil && ch.Topic != "" && t.At <= ch.TopicAt.Unix() {
		return
	}
	if ch.Topic == t.Text && ch.TopicBy == t.By {
		return
	}
	source := ""
	if user != nil {
		source = user.UID
	}
	s.emitFrom(l, src, &state.Topic{Source: source, Channel: ch.Name, Text: t.Text, By: t.By, At: time.Unix(t.At, 0)})
}

// ---- splits ----

// quitSplit takes every user on the servers in gone off the network, with
// the classic "near far" quit reason (L8: real names).
func (s *Server) quitSplit(gone map[string]bool, near, far string) int {
	var uids []string
	for _, u := range s.net.Users() {
		if gone[uidServer(u.UID)] {
			uids = append(uids, u.UID)
		}
	}
	sort.Strings(uids)
	if len(uids) == 0 {
		return 0
	}
	// The QUITs reach clients with the batch capability inside an IRCv3
	// netsplit batch; with [link] hide_split non-opers see
	// "*.net *.split" instead of the server names (L8).
	s.batchSeq++
	b := &netjoinBatch{id: "ns" + strconv.FormatUint(s.batchSeq, 36), kind: "netsplit", near: near, far: far, started: map[*Client]bool{}}
	s.netsplit = b
	for _, uid := range uids {
		s.emitQuiet(&state.UserQuit{UID: uid, Reason: near + " " + far}) // every server sees the SQUIT
	}
	s.netsplit = nil
	b.end()
	return len(uids)
}

// ---- netjoin batch ----

// netjoinBatch wraps the JOINs a burst brings in an IRCv3 netjoin batch
// for clients with the batch capability.
type netjoinBatch struct {
	id       string
	kind     string // "netjoin" ("" too) or "netsplit"
	near     string
	far      string
	started  map[*Client]bool
	finished bool
}

// netjoinFor is l's batch while its burst is coming in.
func (s *Server) netjoinFor(l *linkConn) *netjoinBatch {
	if l.netjoin == nil {
		s.batchSeq++
		l.netjoin = &netjoinBatch{id: "nj" + strconv.FormatUint(s.batchSeq, 36), near: s.cfg.Server.Name, far: l.peer.Name, started: map[*Client]bool{}}
	}
	return l.netjoin
}

// tag puts line (a JOIN for c) in the batch, opening it for c first.
func (b *netjoinBatch) tag(c *Client, line string) string {
	if !b.started[c] {
		b.started[c] = true
		kind := orStr(b.kind, "netjoin")
		near, far := b.near, b.far
		if b.hidden(c) {
			near, far = "*.net", "*.split"
		}
		c.queueLine(":" + c.s.cfg.Server.Name + " BATCH +" + b.id + " " + kind + " " + near + " " + far + crlf)
	}
	return addTag(line, "batch", b.id)
}

// hidden reports whether c sees "*.net *.split" ([link] hide_split, not
// an oper).
func (b *netjoinBatch) hidden(c *Client) bool {
	return c.s.cfg.Link.HideSplit && !c.isOper()
}

// end closes the batch for everyone it was opened for.
func (b *netjoinBatch) end() {
	if b == nil || b.finished {
		return
	}
	b.finished = true
	cs := make([]*Client, 0, len(b.started))
	for c := range b.started {
		cs = append(cs, c)
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].uid < cs[j].uid })
	for _, c := range cs {
		if !c.closed {
			c.queueLine(":" + c.s.cfg.Server.Name + " BATCH -" + b.id + crlf)
		}
	}
}

package server

// Oper and info commands for a linked
// network: /LINKS, /MAP, /CONNECT, /SQUIT, /STATS, /ADMIN, remote
// /MOTD /VERSION /ADMIN /TIME <server>, and K-lines (this server only).

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/version"
)

// Numerics used here only.
const (
	rplMap         = "006"
	rplMapEnd      = "007"
	rplStatsLinks  = "211"
	rplStatsCLine  = "213"
	rplStatsKLine  = "216"
	rplEndOfStats  = "219"
	rplStatsUptime = "242"
	rplAdminMe     = "256"
	rplAdminLoc1   = "257"
	rplAdminLoc2   = "258"
	rplAdminEmail  = "259"
	rplLinks       = "364"
	rplEndOfLinks  = "365"
	errNoSuchSrv   = "402"
)

// netServer is one server for /LINKS and /MAP.
type netServer struct {
	name, sid, uplink, desc string
	hops                    int
}

// netServers is every server on the network, us first.
func (s *Server) netServers() []netServer {
	out := []netServer{{name: s.cfg.Server.Name, sid: s.cfg.Server.SID, desc: s.cfg.Server.Description}}
	if si, ok := s.servicesInfo(); ok {
		out = append(out, netServer{si.Name, si.SID, s.cfg.Server.SID, si.Description, 1})
	}
	for _, j := range s.jupeInfos() {
		out = append(out, netServer{j.Name, j.SID, s.cfg.Server.SID, j.Description, 1})
	}
	var rest []netServer
	for _, r := range s.links.servers {
		rest = append(rest, netServer{r.name, r.sid, r.uplink, r.desc, r.hops})
	}
	sort.Slice(rest, func(i, k int) bool {
		if rest[i].hops != rest[k].hops {
			return rest[i].hops < rest[k].hops
		}
		return rest[i].name < rest[k].name
	})
	return append(out, rest...)
}

func (s *Server) sidName(sid string) string {
	for _, n := range s.netServers() {
		if n.sid == sid {
			return n.name
		}
	}
	return sid
}

// cmdLinks is LINKS [mask]: every server and which one it hangs off.
func (s *Server) cmdLinks(c *Client, m irc.Message) {
	mask := "*"
	if len(m.Params) > 0 {
		mask = m.Params[len(m.Params)-1]
	}
	for _, n := range s.netServers() {
		if !irc.Match(mask, n.name) || (s.hideServers(c) && n.sid != s.cfg.Server.SID) {
			continue
		}
		up := n.name
		if n.uplink != "" {
			up = s.sidName(n.uplink)
		}
		s.reply(c, rplLinks, n.name, up, strconv.Itoa(n.hops)+" "+n.desc)
	}
	s.reply(c, rplEndOfLinks, mask, "End of /LINKS list.")
}

// cmdMap is MAP: the server tree with people on each.
func (s *Server) cmdMap(c *Client, m irc.Message) {
	if s.hideServers(c) {
		n := 0
		for _, u := range s.net.Users() {
			if !u.Service {
				n++
			}
		}
		s.reply(c, rplMap, fmt.Sprintf("%s %d", s.cfg.Server.Name, n))
		s.reply(c, rplMapEnd, "End of /MAP")
		return
	}
	count := map[string]int{}
	for _, u := range s.net.Users() {
		if !u.Service {
			count[uidServer(u.UID)]++
		}
	}
	kids := map[string][]netServer{}
	all := s.netServers()
	for _, n := range all[1:] {
		kids[n.uplink] = append(kids[n.uplink], n)
	}
	var walk func(n netServer, prefix string, last bool, top bool)
	walk = func(n netServer, prefix string, last bool, top bool) {
		branch, next := "", prefix
		if !top {
			if last {
				branch, next = prefix+"`- ", prefix+"   "
			} else {
				branch, next = prefix+"|- ", prefix+"|  "
			}
		}
		s.reply(c, rplMap, fmt.Sprintf("%s%s (%s) %d", branch, n.name, n.sid, count[n.sid]))
		ks := kids[n.sid]
		sort.Slice(ks, func(i, k int) bool { return ks[i].name < ks[k].name })
		for i, k := range ks {
			walk(k, next, i == len(ks)-1, false)
		}
	}
	walk(all[0], "", true, true)
	s.reply(c, rplMapEnd, "End of /MAP")
}

// cmdConnect is CONNECT <server>: connect to a [[link.server]] block now
// (oper flag c).
func (s *Server) cmdConnect(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'c') {
		return
	}
	if len(m.Params) < 1 {
		s.reply(c, irc.ErrNeedMoreParams, "CONNECT", "Not enough parameters")
		return
	}
	s.notice(c, "*** "+s.linkNow(c, m.Params[0]))
}

// linkNow connects to block name now; the result is a sentence for opers.
func (s *Server) linkNow(c *Client, name string) string { return s.linkNowBy(c.user.Nick, name) }

// linkNowBy is linkNow asked by who (a nick, or an oper in the Hive Panel).
func (s *Server) linkNowBy(who, name string) string {
	b := s.cfg.Link.Server(name)
	switch {
	case !s.cfg.Link.Linked():
		return "This server doesn't link ([link] role = standalone)."
	case b == nil:
		return "There is no link block for " + name + "."
	case b.Host == "":
		return b.Name + " connects to us; it has no host to connect to."
	case s.linkKnown(b.Name) || s.linkPending(b.Name):
		return b.Name + " is linked or linking already."
	}
	key := strings.ToLower(b.Name)
	r := s.links.retry[key]
	if r == nil {
		r = &linkRetry{}
		s.links.retry[key] = r
	}
	if r.dialing {
		return "Already connecting to " + b.Name + "."
	}
	r.dialing, r.next = true, time.Now().Add(linkRetryMin)
	s.wg.Add(1)
	go s.dialLink(*b)
	s.lnotice("CONNECT: Connecting to server \x02%s\x02 (%s:%d), asked by %s", b.Name, b.Host, b.Port, who)
	return fmt.Sprintf("Connecting to %s (%s:%d). Opers with +s see how it goes.", b.Name, b.Host, b.Port)
}

// cmdSquit is SQUIT <server> [reason]: end a link here, or split a server
// further away (oper flag c).
func (s *Server) cmdSquit(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'c') {
		return
	}
	if len(m.Params) < 1 {
		s.reply(c, irc.ErrNeedMoreParams, "SQUIT", "Not enough parameters")
		return
	}
	name := m.Params[0]
	reason := "SQUIT by " + c.user.Nick
	if len(m.Params) > 1 && m.Params[len(m.Params)-1] != "" {
		reason = m.Params[len(m.Params)-1]
	}
	switch text, ok := s.squitBy(c.user.Nick, c.uid, name, reason); {
	case !ok:
		s.reply(c, errNoSuchSrv, name, "No such server")
	case text != "":
		s.notice(c, "*** "+text)
	}
}

// squitBy splits server name off, asked by who (from source: a UID or our
// SID). ok is false when there is no such server; text is for the asker.
func (s *Server) squitBy(who, source, name, reason string) (text string, ok bool) {
	if j := s.jupeFor(name); j != nil {
		delete(s.links.jupes, strings.ToLower(j.name))
		s.linkBroadcast(nil, fmt.Sprintf(":%s SQUIT %s :%s", s.cfg.Server.SID, j.name, reason))
		return "The jupe on " + j.name + " is lifted.", true
	}
	r := s.serverByName(name)
	if r == nil || r.via == nil {
		return "", false
	}
	s.lnotice("SQUIT: Server \x02%s\x02 removed from network by %s", r.name, who)
	if r.sid == r.via.peer.SID {
		s.dropLink(r.via, reason)
		return "", true
	}
	r.via.send(fmt.Sprintf(":%s SQUIT %s :%s", source, r.name, reason))
	gone, users := s.splitOff(r.sid, s.links.servers[r.uplink].nameOr(r.uplink), r.name, reason)
	s.linkBroadcast(r.via, fmt.Sprintf(":%s SQUIT %s :%s", r.uplink, r.name, reason))
	s.remoteSplit(r.name, s.links.servers[r.uplink].nameOr(r.uplink), reason, gone, users)
	return "", true
}

// cmdStats is STATS <letter> [server]: l links, c link blocks, k
// K-lines, u uptime (l, c and k for opers).
func (s *Server) cmdStats(c *Client, m irc.Message) {
	letter := "*"
	if len(m.Params) > 0 && m.Params[0] != "" {
		letter = m.Params[0][:1]
	}
	if len(m.Params) > 1 && s.queryElsewhere(c, "STATS", m.Params[1], letter) {
		return
	}
	s.statsHere(c, letter)
}

func (s *Server) statsHere(c *Client, letter string) {
	if u := c.user; u != nil {
		s.snoOnly('t', "Stats '"+letter+"' requested by "+u.Nick+" ("+u.TrueIdent()+"@"+u.RealHost+")")
	}
	switch letter {
	case "l", "L":
		if !c.isOper() {
			break
		}
		for _, st := range s.linkStatus() {
			if st.State != "up" {
				continue
			}
			// sendq sent recv_lines ... (as UnrealIRCd shows): we give
			// the name, state and seconds up.
			s.reply(c, rplStatsLinks, st.Name, "0", "0", "0", "0", "0", strconv.Itoa(int(time.Since(st.Since).Seconds())))
		}
	case "c", "C":
		if !c.isOper() {
			break
		}
		for _, b := range s.cfg.Link.Servers {
			s.reply(c, rplStatsCLine, "C", orStr(b.Host, "*"), "*", b.Name, strconv.Itoa(b.Port), "servers")
		}
	case "k", "K":
		if !c.isOper() {
			break
		}
		for _, b := range s.svc.Klines() {
			user, host, _ := strings.Cut(b.Mask, "@")
			s.reply(c, rplStatsKLine, "K", host, "*", user, b.Reason)
		}
	case "f", "F":
		if c.can('k') {
			s.statsSpam(c)
		}
	case "u", "U":
		up := time.Since(s.created)
		days := int(up.Hours()) / 24
		s.reply(c, rplStatsUptime, fmt.Sprintf("Server Up %d days, %d:%02d:%02d", days, int(up.Hours())%24, int(up.Minutes())%60, int(up.Seconds())%60))
	}
	s.reply(c, rplEndOfStats, letter, "End of /STATS report")
}

// cmdAdmin is ADMIN [server]: who runs the server.
func (s *Server) cmdAdmin(c *Client, m irc.Message) {
	if len(m.Params) > 0 && s.queryElsewhere(c, "ADMIN", m.Params[0], "") {
		return
	}
	s.adminHere(c)
}

func (s *Server) adminHere(c *Client) {
	s.reply(c, rplAdminMe, s.cfg.Server.Name, "Administrative info")
	s.reply(c, rplAdminLoc1, s.cfg.Server.Description)
	s.reply(c, rplAdminLoc2, s.cfg.Server.Network)
	s.reply(c, rplAdminEmail, "Admin: "+orStr(s.cfg.Services.Admin, "not set"))
}

// queryElsewhere sends "CMD [arg] :server" to another server named by
// where (a server name, or the nick of someone on it); false = answer
// here. Unknown names get 402.
func (s *Server) queryElsewhere(c *Client, cmd, where, arg string) bool {
	if strings.EqualFold(where, s.cfg.Server.Name) || irc.Match(where, s.cfg.Server.Name) && !strings.ContainsAny(where, "*?") {
		return false
	}
	var r *remoteServer
	if r = s.serverByName(where); r == nil {
		if u := s.net.UserByNick(where); u != nil {
			if s.ours(u.UID) {
				return false
			}
			r = s.links.servers[uidServer(u.UID)]
		}
	}
	if r == nil {
		if si, ok := s.servicesInfo(); ok && strings.EqualFold(where, si.Name) {
			return false // our services: we answer
		}
		for _, x := range s.links.servers {
			if irc.Match(where, x.name) {
				r = x
				break
			}
		}
	}
	if r == nil || r.via == nil {
		s.reply(c, errNoSuchSrv, where, "No such server")
		return true
	}
	if arg != "" {
		r.via.send(":" + c.uid + " " + cmd + " " + arg + " :" + r.name)
	} else {
		r.via.send(":" + c.uid + " " + cmd + " :" + r.name)
	}
	return true
}

// remoteQuery is MOTD/VERSION/ADMIN/TIME/STATS <server> from someone on
// another server: answered here when it names us, else passed on.
func (s *Server) remoteQuery(l *linkConn, m irc.Message) {
	asker := s.net.UserByUID(m.Source)
	if asker == nil || !s.behind(l, uidServer(asker.UID)) || len(m.Params) == 0 {
		return
	}
	target := m.Params[len(m.Params)-1]
	if !strings.EqualFold(target, s.cfg.Server.Name) && target != s.cfg.Server.SID {
		r := s.serverByName(target)
		if r == nil {
			r = s.links.servers[target]
		}
		if r != nil && r.via != nil && r.via != l {
			r.via.send(m.String())
		}
		return
	}
	s.runFor(asker.UID, func(c *Client) {
		switch m.Command {
		case "MOTD":
			s.motd(c)
		case "VERSION":
			s.reply(c, irc.RplVersion, version.Name+"-"+version.Version+".", s.cfg.Server.Name, version.String())
		case "ADMIN":
			s.adminHere(c)
		case "TIME":
			s.reply(c, irc.RplTime, s.cfg.Server.Name, time.Now().Format("Monday January 2 2006 -- 15:04:05 -07:00"))
		case "TRACE":
			s.traceHere(c)
		case "STATS":
			letter := "*"
			if len(m.Params) > 1 && m.Params[0] != "" {
				letter = m.Params[0][:1]
			}
			s.statsHere(c, letter)
		}
	})
}

// ---- K-lines ----

// cmdKline is KLINE [+time] <nick|user@host> [duration] [reason] (oper
// flag k): a ban on this server only; whoever it covers here is
// disconnected. Like InspIRCd, KLINE <mask> alone (or KLINE -<mask>)
// removes the K-line, and a duration after the mask (0 = until removed)
// sets how long it lasts.
func (s *Server) cmdKline(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'k') {
		return
	}
	args := append([]string{}, m.Params...)
	var life time.Duration
	timed := false
	if len(args) > 0 && strings.HasPrefix(args[0], "+") {
		d, err := parseLife(args[0][1:])
		if err != nil {
			s.stdReply(c, "FAIL", "KLINE", "INVALID_DURATION", args[0]+" isn't a time. Use +30m, +12h, +7d, or +0 for until removed.", "", args[0])
			return
		}
		life, args, timed = d, args[1:], true
	}
	if len(args) == 0 {
		s.reply(c, irc.ErrNeedMoreParams, "KLINE", "Not enough parameters")
		return
	}
	if rest, ok := strings.CutPrefix(args[0], "-"); ok || len(args) == 1 && !timed {
		if !ok {
			rest = args[0]
		}
		if rest == "" {
			s.reply(c, irc.ErrNeedMoreParams, "KLINE", "Not enough parameters")
			return
		}
		s.removeKline(c, "KLINE", rest)
		return
	}
	if !timed && len(args) > 1 {
		if d, err := parseLife(args[1]); err == nil {
			life, timed = d, true
			args = append(args[:1:1], args[2:]...)
		}
	}
	mask := args[0]
	// A % before the mask makes a soft K-line: logged-in people pass.
	soft := strings.HasPrefix(mask, "%")
	mask = strings.TrimPrefix(mask, "%")
	if !strings.Contains(mask, "@") {
		u := s.net.UserByNick(mask)
		if u == nil {
			s.reply(c, irc.ErrNoSuchNick, mask, "No such nick")
			return
		}
		mask = "*@" + u.RealHost
	}
	if user, host, _ := strings.Cut(mask, "@"); user == "" || user == "%" || host == "" || strings.Trim(host, "*?.") == "" {
		s.stdReply(c, "FAIL", "KLINE", "MASK_TOO_WIDE", "That mask would ban everyone; give a user@host with a real host part.", "", mask)
		return
	}
	reason := orStr(strings.Join(args[1:], " "), "No reason")
	match := mask
	if soft {
		mask = "%" + mask
	}
	if err := s.svc.AddKline(mask, reason, c.user.Nick, life); err != nil {
		s.log.Printf("services database: %v", err)
		s.stdReply(c, "FAIL", "KLINE", "INTERNAL_ERROR", "The K-line couldn't be saved.", "")
		return
	}
	hit := 0
	for _, o := range s.clients {
		if o.user == nil || o.closed || o.user.Service || o.isOper() || soft && o.user.Account != "" {
			continue
		}
		u := o.user
		if irc.MatchUserHost(strings.ToLower(match), u.TrueIdent(), u.RealHost, u.IP) {
			s.svc.LogBanHit(store.BanKline, mask, o.logMask(o.nick), c.user.Nick, reason)
			s.reply(o, irc.ErrYoureBannedCreep, s.cfg.Messages.BanText("You are banned from this server: "+reason))
			s.banQuit(o, "K-Lined", reason)
			hit++
		}
	}
	until := "until removed"
	if life > 0 {
		until = "for " + config.DurationWords(life)
	}
	now := time.Now()
	var expires time.Time
	if life > 0 {
		expires = now.Add(life)
	}
	s.snoBanAdded('x', c.user.Nick, store.BanKline, strings.ToLower(mask), reason, now, expires)
	s.notice(c, fmt.Sprintf("*** K-line on %s added %s.", strings.ToLower(mask), until))
}

// cmdUnkline is UNKLINE <user@host> (oper flag k).
func (s *Server) cmdUnkline(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'k') {
		return
	}
	if len(m.Params) < 1 {
		s.reply(c, irc.ErrNeedMoreParams, "UNKLINE", "Not enough parameters")
		return
	}
	s.removeKline(c, "UNKLINE", m.Params[0])
}

// removeKline takes the K-line on mask away for UNKLINE, KLINE -mask and
// KLINE mask.
func (s *Server) removeKline(c *Client, cmd, mask string) {
	why := ""
	for _, b := range s.svc.Klines() {
		if b.Mask == strings.ToLower(mask) {
			why = b.Reason
		}
	}
	gone, err := s.svc.DelKline(mask)
	switch {
	case err != nil:
		s.log.Printf("services database: %v", err)
		s.stdReply(c, "FAIL", cmd, "INTERNAL_ERROR", "The K-line couldn't be removed.", "")
	case !gone && cmd == "KLINE":
		s.notice(c, "*** No such K-line: "+strings.ToLower(mask)+".")
	case !gone:
		s.stdReply(c, "FAIL", cmd, "NO_SUCH_KLINE", "There is no K-line on "+mask+".", "", mask)
	default:
		s.snoBanRemoved('x', c.user.Nick, store.BanKline, strings.ToLower(mask), why)
		s.notice(c, "*** K-line on "+strings.ToLower(mask)+" removed.")
	}
}

// parseLife reads a ban time: 30m, 12h, 7d, 2m30s, 90 (seconds), 0.
func parseLife(v string) (time.Duration, error) {
	return config.ParseBanDuration(v)
}

package server

// Session exceptions over BeeIRCd links. They live with the services, so
// a server whose services are off (a leaf) knew none and held everyone to
// the default session_limit (found when SKINTERNET moved over: the leaf
// refused bouncers the hub let in). The services server sends its whole
// list, when a link has synced and whenever it changes:
//
//	:<sid> BEESESS START
//	:<sid> BEESESS ADD <mask> <limit> <expires unix|0> :<reason>
//	:<sid> BEESESS END
//
// A server takes the list at END, in place of the one before, and passes
// it on to its other BeeIRCd links. Only the services server may send it.

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
)

// exceptLines is the list as BEESESS lines from sid.
func exceptLines(sid string, ex []store.SessionExcept) []string {
	out := []string{":" + sid + " BEESESS START"}
	for _, e := range ex {
		exp := int64(0)
		if !e.Expires.IsZero() {
			exp = e.Expires.Unix()
		}
		out = append(out, ":"+sid+" BEESESS ADD "+e.Mask+" "+strconv.Itoa(e.Max)+" "+strconv.FormatInt(exp, 10)+" :"+irc.Truncate(e.Reason, 200))
	}
	return append(out, ":"+sid+" BEESESS END")
}

// exceptsKey sums up a list, to send it only when it changed.
func exceptsKey(ex []store.SessionExcept) string {
	var b strings.Builder
	for _, e := range ex {
		b.WriteString(e.Mask + " " + strconv.Itoa(e.Max) + " " + strconv.FormatInt(e.Expires.Unix(), 10) + "\n")
	}
	return b.String()
}

// sendExcepts gives a BeeIRCd link that just synced the session
// exceptions: ours when we run the services, else the ones we were sent
// (unless they came from that link).
func (s *Server) sendExcepts(l *linkConn) {
	if !l.peer.Bee {
		return
	}
	if !s.svc.Off() {
		for _, line := range exceptLines(s.cfg.Server.SID, s.svc.SessionExcepts()) {
			l.send(line)
		}
		return
	}
	if from := s.links.exceptsFrom; from != "" {
		if r := s.links.servers[from]; r != nil && r.via != l {
			for _, line := range exceptLines(from, s.svc.LinkedExcepts()) {
				l.send(line)
			}
		}
	}
}

// syncExcepts sends our session exceptions to every BeeIRCd link when
// they changed (runs after services reload them).
func (s *Server) syncExcepts() {
	if s.svc.Off() {
		return
	}
	ex := s.svc.SessionExcepts()
	key := exceptsKey(ex)
	if key == s.links.exceptsSent {
		return
	}
	s.links.exceptsSent = key
	lines := exceptLines(s.cfg.Server.SID, ex)
	for o := range s.links.conns {
		if o.up && !o.closed && o.eos && o.peer.Bee {
			for _, line := range lines {
				o.send(line)
			}
		}
	}
}

// remoteExcepts is BEESESS from l (the link guard lets only the services
// server send it).
func (s *Server) remoteExcepts(l *linkConn, m irc.Message) {
	src := s.sourceServer(l, m.Source)
	if src == nil || len(m.Params) == 0 || !s.svc.Off() {
		return
	}
	switch strings.ToUpper(m.Params[0]) {
	case "START":
		l.exceptsIn = []store.SessionExcept{}
	case "ADD":
		if l.exceptsIn == nil || len(m.Params) < 4 || len(l.exceptsIn) >= 10000 {
			return
		}
		mask := strings.ToLower(m.Params[1])
		n, e1 := strconv.Atoi(m.Params[2])
		exp, e2 := strconv.ParseInt(m.Params[3], 10, 64)
		if e1 != nil || e2 != nil || n < 0 || mask == "" || strings.ContainsAny(mask, "@! ") {
			return
		}
		e := store.SessionExcept{Mask: mask, Max: n, SetBy: src.name}
		if exp > 0 {
			e.Expires = time.Unix(exp, 0)
		}
		if len(m.Params) > 4 {
			e.Reason = m.Params[4]
		}
		l.exceptsIn = append(l.exceptsIn, e)
	case "END":
		if l.exceptsIn == nil {
			return
		}
		ex := l.exceptsIn
		l.exceptsIn = nil
		s.svc.SetLinkedExcepts(ex)
		s.links.exceptsFrom = src.sid
		lines := exceptLines(src.sid, ex)
		for o := range s.links.conns {
			if o != l && o.up && !o.closed && o.eos && o.peer.Bee {
				for _, line := range lines {
					o.send(line)
				}
			}
		}
	}
}

package server

// Every line from a link passes here first. A linked
// server may only speak for itself, the servers behind it and their users
// (found by the rogue-server tests: a leaf could send messages, topics,
// kicks and modes as a user on the hub). Services commands (SVS*, a
// server's CHGHOST/CHGIDENT/CHGNAME) only come from the services server
// or the server it hangs off; a user's CHG*/SA* only from an IRC operator.

import (
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// servicesOnly are commands only services send.
var servicesOnly = map[string]bool{
	"SVSLOGIN": true, "SVSKILL": true, "SVSJOIN": true, "SVSPART": true,
	"SVSNICK": true, "SVSMODE": true, "SVS2MODE": true, "SVSNOOP": true,
	"BEESESS": true,
}

// operOnly are commands a user sends only as an IRC operator.
var operOnly = map[string]bool{
	"CHGHOST": true, "CHGIDENT": true, "CHGNAME": true, "SAJOIN": true, "SAPART": true,
	"SANICK": true, "SAQUIT": true, "NICKLOCK": true, "NICKUNLOCK": true, "TSCTL": true, "SDESC": true,
}

// linkSource finds who sent m on l: a server behind l, or a user of one
// (by UID or nick). ok false: nobody l may speak for.
func (s *Server) linkSource(l *linkConn, src string) (srv *remoteServer, u *state.User, ok bool) {
	if src == "" {
		r := s.links.servers[l.peer.SID]
		return r, nil, r != nil
	}
	if strings.EqualFold(src, s.cfg.Server.Name) || src == s.cfg.Server.SID {
		return nil, nil, false
	}
	if isUID(src) {
		u = s.net.UserByUID(src)
	} else if r := s.sourceServer(l, src); r != nil {
		return r, nil, true
	} else if !strings.Contains(src, ".") {
		u = s.net.UserByNick(src)
	}
	if u == nil || !s.behind(l, uidServer(u.UID)) {
		return nil, nil, false
	}
	return s.links.servers[uidServer(u.UID)], u, true
}

// fromServices says whether srv is the network's services server or the
// server it hangs off (BeeIRCd sends services changes from its own SID).
func (s *Server) fromServices(srv *remoteServer) bool {
	t := s.links.saslServer
	if t == "" || srv == nil {
		return false
	}
	svc := s.serverByName(t)
	return svc != nil && (srv == svc || srv.sid == svc.uplink)
}

// linkGate says whether to run m from l; a refused line is logged once
// per link and kind.
func (s *Server) linkGate(l *linkConn, m irc.Message) bool {
	switch m.Command {
	case "PING", "PONG", "ERROR":
		return true // the link itself
	}
	srv, u, ok := s.linkSource(l, m.Source)
	if !ok && m.Command == "BEEADMIN" && isUID(m.Source) && s.ours(m.Source) && s.fromServices(s.links.servers[l.peer.SID]) {
		return true // our own admin's AdminServ command, sent round through the services server
	}
	if !ok {
		if isUID(m.Source) && s.net.UserByUID(m.Source) == nil && !s.ours(m.Source) {
			return false // a user that just left (a KILL crossing): drop quietly
		}
		s.ignoreOnce(l, "spoof:"+m.Command, "refused %s from %s: not a server or user behind this link", m.Command, m.Source)
		return false
	}
	if servicesOnly[m.Command] && !s.fromServices(srv) {
		// A clash rename to the user's UID is how BeeIRCd settles a nick
		// collision; any server may send that one.
		if m.Command == "SVSNICK" && len(m.Params) >= 2 && m.Params[0] == m.Params[1] {
			return true
		}
		// InspIRCd sends a user's account (a SASL login done before it
		// connected) as METADATA after the UID: the same trust as the
		// account in an UnrealIRCd UID line, so its own server may.
		if m.Command == "SVSLOGIN" && l.bridge != nil && srv != nil && len(m.Params) >= 2 && uidServer(m.Params[1]) == srv.sid {
			return true
		}
		s.ignoreOnce(l, "svs:"+m.Command, "refused %s from %s: only services may send it", m.Command, m.Source)
		return false
	}
	// A server may KILL (collisions, server kills); a user only as an IRC
	// operator or a services bot.
	if m.Command == "KILL" && u != nil && !u.Modes['o'] && !u.Service && !s.fromServices(srv) {
		s.ignoreOnce(l, "oper:KILL", "refused KILL from %s: not an IRC operator", u.Nick)
		return false
	}
	if operOnly[m.Command] {
		switch {
		case u == nil && !s.fromServices(srv):
			s.ignoreOnce(l, "svs:"+m.Command, "refused %s from %s: only services may send it as a server", m.Command, m.Source)
			return false
		case u != nil && !u.Modes['o']:
			s.ignoreOnce(l, "oper:"+m.Command, "refused %s from %s: not an IRC operator", m.Command, u.Nick)
			return false
		}
	}
	return true
}

package server

// Server links - transport and handshake.
//
// A link is a TLS connection on the [link] port (incoming) or to a
// [[link.server]] host (outgoing). Both sides show a certificate; the
// other side's public key fingerprint must match its link block. The
// handshake is UnrealIRCd 6's (internal/link); once it is done we keep the
// server tree (SID, SQUIT, EOS), answer PING and measure lag. Users and
// channels are handled in link_burst.go and link_propagate.go; a command
// no part knows is ignored (logged once per command).
//
// Like clients, each link has a reader goroutine that hands lines to the
// loop and a writer goroutine that drains its send queue; the loop owns
// everything else.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fhazal/beeircd/internal/cloak"
	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/tlsutil"
	"github.com/fhazal/beeircd/internal/version"
)

// Link timings. UnrealIRCd's servers class usually pings every 60-90 s.
const (
	linkHandshakeTimeout  = 30 * time.Second
	linkPingIdle          = 60 * time.Second // PING after this long without a line
	linkPingTimeout       = 90 * time.Second // drop when the PONG takes longer
	linkPingWarn          = 30 * time.Second // tell opers the link is lagging
	linkDialTimeout       = 15 * time.Second
	linkRetryMin          = 30 * time.Second // after a failed connect, doubling
	linkRetryMax          = 5 * time.Minute
	linkMaxPending        = 32               // TLS handshakes in progress on the link port
	linkPortNoticeEvery   = 10 * time.Second // one failed-connection notice per address
	linkHandshakeTimedOut = "handshake timed out"
	linkMaxLine           = 64 << 10 // BIGLINES lines plus tags fit easily
	// linkMaxPreLines: lines a server may send before its handshake is
	// done (PASS, a few PROTOCTL, SERVER: about 10 in real use).
	linkMaxPreLines = 64
)

// linkRetryFirst is how soon we reconnect after a lost link (a variable
// for tests).
var linkRetryFirst = 10 * time.Second

// linkState is the loop's view of server links.
type linkState struct {
	cert    tls.Certificate
	fp      string // our link certificate's fingerprint
	ln      net.Listener
	conns   map[*linkConn]bool
	servers map[string]*remoteServer // by SID: every server behind a link
	// farAccept is who people on other servers let through their +g
	// (acceptor UID -> accepted UIDs); farTold when a sender last heard
	// about it (caller ID across links, usertools.go).
	farAccept map[string]map[string]bool
	farTold   map[string]time.Time
	retry     map[string]*linkRetry // by lower-case block name
	over      []*linkConn           // send queue overflowed, drop after this job
	debug     bool                  // BEEIRCD_LINK_DEBUG=1: log every link line
	// saslServer takes SASL for our clients when services are off here
	// (it sent MD saslmechlist); sasl are logins our services run for
	// clients on other servers, by UID.
	saslServer, saslMechs string
	sasl                  map[string]*saslSession
	// qlines are nick bans from other servers; qlineSent our own as last
	// sent, by folded mask.
	qlines    map[string]qline
	qlineSent map[string]*link.Ban
	// exceptsSent sums up the session exceptions we last sent (link_excepts.go);
	// exceptsFrom is the SID of the server whose list we use (services off).
	exceptsSent string
	exceptsFrom string
	stand       map[string]*Client    // stand-ins for people elsewhere (link_operserv.go)
	jupes       map[string]*jupe      // OperServ JUPE, by lower-case name
	noop        bool                  // NOOP: nobody may be an IRC operator here
	pending     atomic.Int32          // TLS handshakes running on the link port
	operBusy    map[string]*bool      // relayed /oper password checks running, by UID (link_oper.go)
	places      map[string]heardPlace // what servers said about their own place, by lower name (map_places.go)
	zone        string                // time zone for our own place, "" = the machine's (tests set it)
	ipPlace     *control.MapPlace     // where our IP address is (map_places.go), nil = not known
	ipAsked     bool                  // the lookup has started this run
	// remoteOpers: opers we granted on other servers, by UID (2g live changes).
	remoteOpers map[string]remoteGrant
}

type linkRetry struct {
	next    time.Time
	wait    time.Duration
	dialing bool
	lastErr string
}

// remoteServer is one server behind a link.
type remoteServer struct {
	name, sid, desc string
	uplink          string // SID it hangs off (ours for direct links)
	hops            int    // 1 = linked to us directly
	via             *linkConn
	synced          bool // sent EOS
	// What it runs, from the handshake (direct links) and SINFO.
	software          string
	protocol          int
	boot              time.Time
	umodes, chanmodes string
	sinfo             string // its SINFO line as we got it, to pass on
}

// linkConn is one server link, from TCP connect until it closes.
type linkConn struct {
	s         *Server
	conn      net.Conn
	out       bool   // we connected
	want      string // outgoing: the block's server name
	addr      string // remote IP:port
	hs        link.Handshake
	up        bool
	peer      link.Peer
	limit     int // send queue limit in bytes
	started   time.Time
	since     time.Time // link up since
	lastRecv  time.Time
	pingSent  time.Time
	lag       time.Duration
	lastPong  time.Time
	lagWarned bool          // opers were told it isn't answering PING
	synced    time.Duration // how long their burst took
	closed    bool
	ignored   map[string]bool       // commands not handled yet, logged once
	exceptsIn []store.SessionExcept // a BEESESS list coming in (START .. END), nil = none
	warned    bool                  // NETINFO mismatch reported
	codec     link.Codec            // reads and writes users and channels
	bridge    link.Bridge           // another protocol than ours on the wire (InspIRCd)
	fp        string                // the other side's certificate fingerprint
	eos       bool                  // their burst is complete
	netjoin   *netjoinBatch         // JOINs of their burst, for batch clients
	preLines  int                   // lines before the handshake was done
	denied    bool                  // the handshake refused it (not a broken connection)

	mu      sync.Mutex
	queue   []string
	queued  int
	closing bool
	over    bool
	notify  chan struct{}
}

// linkSetup loads (or makes) the link certificate and opens the link port
// on hubs and leaves.
func (s *Server) linkSetup() error {
	s.links.conns = map[*linkConn]bool{}
	s.links.servers = map[string]*remoteServer{}
	s.links.retry = map[string]*linkRetry{}
	if !s.cfg.Link.Linked() {
		return nil
	}
	cert, fp, err := link.LoadOrCreate(s.cfg.Link.Cert, s.cfg.Link.Key, s.cfg.Server.Name)
	if err != nil {
		return err
	}
	s.links.cert, s.links.fp = cert, fp
	s.links.debug = os.Getenv("BEEIRCD_LINK_DEBUG") == "1"
	ln, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Link.Address, strconv.Itoa(s.cfg.Link.Port)))
	if err != nil {
		return fmt.Errorf("link port: %w", err)
	}
	s.links.ln = ln
	s.log.Printf("link port %d open (TLS), our fingerprint %s", s.cfg.Link.Port, fp)
	return nil
}

// linkTLS is the TLS setup for links. Both sides show a certificate and
// nobody checks a CA: the fingerprint pinned in the link block is the
// check (like UnrealIRCd's spkifp).
func (s *Server) linkTLS(outgoing bool, host string) *tls.Config {
	c := &tls.Config{
		Certificates:       []tls.Certificate{s.links.cert},
		MinVersion:         tls.VersionTLS12,
		CipherSuites:       tlsutil.Ciphers12,
		InsecureSkipVerify: true, // pinned instead, see verifyPin
	}
	if outgoing {
		c.ServerName = host
	} else {
		c.ClientAuth = tls.RequireAnyClientCert
	}
	return c
}

// peerFingerprint is the fingerprint of the certificate the other side
// showed, "" without one.
func peerFingerprint(tc *tls.Conn) string {
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	return link.Fingerprint(certs[0])
}

func (s *Server) linkAcceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-time.After(100 * time.Millisecond):
				continue
			case <-s.done:
				return
			}
		}
		if s.links.pending.Add(1) > linkMaxPending {
			s.links.pending.Add(-1)
			conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.links.pending.Add(-1)
			tc := tls.Server(conn, s.linkTLS(false, ""))
			ctx, cancel := context.WithTimeout(context.Background(), linkDialTimeout)
			err := tc.HandshakeContext(ctx)
			cancel()
			if err != nil {
				s.log.Printf("link port: TLS with %s failed: %v", conn.RemoteAddr(), err)
				conn.Close()
				why := "TLS handshake failed: " + shortNetErr(err)
				if isTimeout(err) {
					why = fmt.Sprintf("TLS handshake timed out (%d seconds)", int(linkDialTimeout.Seconds()))
				}
				s.post(func() { s.linkPortFailed(conn.RemoteAddr(), why) })
				return
			}
			fp := peerFingerprint(tc)
			s.post(func() { s.newLink(tc, false, nil, fp) })
		}()
	}
}

// dialLink connects to a [[link.server]] block's host (off the loop).
func (s *Server) dialLink(b config.LinkServer) {
	defer s.wg.Done()
	addr := net.JoinHostPort(b.Host, strconv.Itoa(b.Port))
	ctx, cancel := context.WithTimeout(context.Background(), linkDialTimeout)
	defer cancel()
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err == nil {
		tc := tls.Client(conn, s.linkTLS(true, b.Host))
		if err = tc.HandshakeContext(ctx); err == nil {
			fp := peerFingerprint(tc)
			s.post(func() {
				r := s.links.retry[strings.ToLower(b.Name)]
				if r == nil || s.cfg.Link.Server(b.Name) == nil {
					tc.Close() // the block went (REHASH, SERVER DEL) while we dialed
					return
				}
				r.dialing = false
				s.newLink(tc, true, &b, fp)
			})
			return
		}
		conn.Close()
	}
	s.post(func() { s.linkDialFailed(b.Name, err) })
}

// linkPortFailed tells opers that a connection on the link port failed
// before its handshake started (TLS, or too many waiting), at most once per
// address every 10 seconds; the log has each one.
func (s *Server) linkPortFailed(addr net.Addr, why string) {
	ip := addr.String()
	if h, _, err := net.SplitHostPort(ip); err == nil {
		ip = h
	}
	key := "linkport:" + ip
	now := time.Now()
	if last, ok := s.noticeAt[key]; ok && now.Sub(last) < linkPortNoticeEvery {
		return
	}
	s.noticeAt[key] = now
	text := fmt.Sprintf("Server connection from %s failed: %s", ip, why)
	s.rpcLog(text, "link")
	s.snoticeOpers('l', text)
}

// isTimeout reports whether err is a dial or handshake running out of time.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

func (s *Server) linkDialFailed(name string, err error) {
	r := s.links.retry[strings.ToLower(name)]
	if r == nil {
		return // the block went while we dialed
	}
	r.dialing = false
	msg := err.Error()
	if isTimeout(err) {
		s.lnotice("CONNECT: Error connecting \x02%s\x02 (timeout of %d seconds)", name, int(linkDialTimeout.Seconds()))
	} else {
		s.lnotice("CONNECT: Error connecting \x02%s\x02: %s.", name, strings.TrimSuffix(shortNetErr(err), "."))
	}
	r.lastErr = msg
	r.wait = min(max(linkRetryMin, r.wait*2), linkRetryMax)
	r.next = time.Now().Add(r.wait)
}

// newLink starts the handshake on a connected TLS link.
func (s *Server) newLink(conn net.Conn, outgoing bool, b *config.LinkServer, fp string) {
	select {
	case <-s.done:
		conn.Close()
		return
	default:
	}
	if !outgoing {
		// Anyone can get this far (any certificate does for TLS): only a
		// few may wait in a handshake at once.
		waiting := 0
		for o := range s.links.conns {
			if !o.up && !o.out {
				waiting++
			}
		}
		if waiting >= linkMaxPending {
			s.log.Printf("link port: refused %s, %d handshakes are waiting already", conn.RemoteAddr(), waiting)
			conn.Close()
			s.linkPortFailed(conn.RemoteAddr(), fmt.Sprintf("%d handshakes are waiting already", waiting))
			return
		}
	}
	now := time.Now()
	limit := 20 << 20
	if b != nil {
		limit = b.SendQMB << 20
	}
	l := &linkConn{
		s: s, conn: conn, out: outgoing, addr: conn.RemoteAddr().String(),
		limit: limit, started: now, lastRecv: now,
		ignored: map[string]bool{}, notify: make(chan struct{}, 1),
	}
	if b != nil {
		l.want = b.Name
	}
	l.fp = fp
	if outgoing && b.Insp() {
		l.hs = link.NewInsp(s.linkLocal(), true, b, fp)
	} else {
		l.hs = link.NewUnreal(s.linkLocal(), outgoing, b, fp, s.linkSIDs)
	}
	s.links.conns[l] = true
	s.wg.Add(1)
	go l.writeLoop()
	if outgoing && fp != b.Fingerprint {
		// Before PASS: never send our password to a server that isn't the
		// one pinned in the block.
		s.dropLink(l, "its certificate fingerprint "+orStr(fp, "(none)")+" does not match the link block")
		return
	}
	if outgoing {
		ip := l.addr
		if h, _, err := net.SplitHostPort(ip); err == nil {
			ip = h
		}
		s.lnotice("Connection to \x02%s\x02[%s] started.", b.Name, ip)
	}
	go l.readLoop()
	for _, line := range l.hs.Start() {
		l.send(line)
	}
}

// linkLocal is what the handshake says about us.
// cloakHash is what NETINFO shows of our cloak keys: the checksum
// UnrealIRCd's module for the method shows, else a short hash of the
// secret.
func (s *Server) cloakHash() string {
	if s.cfg.KeyedCloak() && len(s.cfg.Cloak.Keys) == 3 {
		k := s.cfg.Cloak.Keys
		if s.cfg.InspCloak() {
			return cloak.InspChecksum([3]string{k[0], k[1], k[2]})
		}
		return cloak.UnrealChecksum([3]string{k[0], k[1], k[2]})
	}
	sum := sha256.Sum256([]byte("beeircd-cloak:" + s.cfg.Cloak.Secret))
	return hex.EncodeToString(sum[:8])
}

func (s *Server) linkLocal() link.Local {
	return link.Local{
		Name: s.cfg.Server.Name, SID: s.cfg.Server.SID, Description: s.cfg.Server.Description,
		Network: s.cfg.Server.Network, Version: version.Version,
		ChanModes: chanModesList + "," + chanModesKey + "," + chanModesParam + "," + chanModesFlags,
		UserModes: userModes, Prefix: "(" + s.rankModes() + ")" + s.rankPrefixes(),
		Casemapping: s.cfg.Server.Casemapping, Services: s.cfg.Services.On(),
		CloakHash: s.cloakHash(), Booted: s.created.Unix(), MaxGlobal: max(s.maxGlobal, s.maxLocal),
		Now:   func() int64 { return time.Now().Unix() },
		Known: s.linkKnown,
		Block: func(name string) *config.LinkServer {
			if b := s.cfg.Link.Server(name); b != nil {
				c := *b
				return &c
			}
			return nil
		},
	}
}

// linkKnown reports whether a SID or server name is on the network
// already, this server included.
func (s *Server) linkKnown(x string) bool {
	if x == s.cfg.Server.SID || strings.EqualFold(x, s.cfg.Server.Name) {
		return true
	}
	if si, ok := s.servicesInfo(); ok && (x == si.SID || strings.EqualFold(x, si.Name)) {
		return true
	}
	if s.jupeFor(x) != nil {
		return true
	}
	if s.links.servers[x] != nil {
		return true
	}
	return s.serverByName(x) != nil
}

func (s *Server) serverByName(name string) *remoteServer {
	for _, r := range s.links.servers {
		if strings.EqualFold(r.name, name) {
			return r
		}
	}
	return nil
}

// linkSIDs lists every SID we know besides our own (PROTOCTL SERVERS=).
func (s *Server) linkSIDs() []string {
	out := make([]string, 0, len(s.links.servers))
	for sid := range s.links.servers {
		out = append(out, sid)
	}
	sort.Strings(out)
	return out
}

// linkName is how notices name a link: the server once known, else the
// address.
func (l *linkConn) name() string {
	if l.peer.Name != "" {
		return l.peer.Name
	}
	if n := l.hs.Peer().Name; n != "" {
		return n
	}
	if l.want != "" {
		return l.want
	}
	return l.addr
}

// handleLinkLine runs one line from a link (on the loop).
func (s *Server) handleLinkLine(l *linkConn, line string) {
	if l.closed {
		return
	}
	l.lastRecv = time.Now()
	if s.links.debug {
		s.log.Printf("link %s <- %s", l.name(), debugLine(line))
	}
	if l.up && l.bridge != nil {
		run, reply := l.bridge.In(line)
		for _, r := range reply {
			l.sendWire(r)
		}
		for _, r := range run {
			if l.closed {
				return
			}
			if m, err := irc.Parse(r); err == nil {
				s.linkUpLine(l, m)
			}
		}
		return
	}
	m, err := irc.Parse(line)
	if err != nil {
		return
	}
	if !l.up {
		if l.preLines == 0 && !l.out && link.LooksInsp(m) {
			// An InspIRCd server connecting: its handshake, not UnrealIRCd's.
			l.hs = link.NewInsp(s.linkLocal(), false, nil, l.fp)
		}
		if l.preLines++; l.preLines > linkMaxPreLines {
			s.dropLink(l, fmt.Sprintf("more than %d lines before the handshake was done", linkMaxPreLines))
			return
		}
		out, err := l.hs.Handle(m)
		for _, o := range out {
			l.send(o)
		}
		if err != nil {
			l.denied = true
			s.dropLink(l, err.Error())
			return
		}
		if l.hs.Done() {
			s.linkUp(l)
		}
		return
	}
	s.linkUpLine(l, m)
}

// linkUpLine runs one line (in our dialect) from a link that is up.
func (s *Server) linkUpLine(l *linkConn, m irc.Message) {
	if !l.eos {
		s.netjoin = s.netjoinFor(l)
	}
	s.linkCommand(l, m)
	s.netjoin = nil
}

// linkUp runs when the handshake is done: the server joins the tree, we
// send our burst and tell the other links.
func (s *Server) linkUp(l *linkConn) {
	p := l.hs.Peer()
	l.peer = p
	if b, ok := l.hs.(link.Bridger); ok {
		l.bridge = b.Bridge()
	}
	if s.cfg.Link.Role == "leaf" {
		for o := range s.links.conns {
			if o != l && o.up {
				l.denied = true
				s.dropLink(l, fmt.Sprintf("%s is a leaf and is linked to %s already", s.cfg.Server.Name, o.peer.Name))
				return
			}
		}
	}
	now := time.Now()
	l.up, l.since, l.limit = true, now, p.Block.SendQMB<<20
	if l.limit == 0 {
		l.limit = 20 << 20
	}
	others := s.burstServers(l)
	s.links.servers[p.SID] = &remoteServer{name: p.Name, sid: p.SID, desc: p.Description, uplink: s.cfg.Server.SID, hops: 1, via: l,
		software: p.Software, protocol: p.Protocol}
	s.svc.LogServerJoin(p.Name, p.Description, s.cfg.Server.Name)
	if r := s.links.retry[strings.ToLower(p.Name)]; r != nil {
		r.wait, r.lastErr = 0, ""
	}
	dir := "they connected"
	if l.out {
		dir = "we connected"
	} else {
		s.lnotice("Verified server connection %s (%s)", p.Name, p.Description)
	}
	s.log.Printf("link with %s (%s, %s) is up: %s, %s", p.Name, p.SID, l.addr, orStr(p.Software, "unknown software"), dir)
	s.lnotice("Bursting to \x02%s\x02 (Authentication: %s).", p.Name, linkAuth(l.conn, p.Block.Password != ""))
	for _, line := range l.hs.Burst(others, s.burstBody(l)) {
		l.send(line)
	}
	for _, line := range s.operBurst(l) {
		l.send(line)
	}
	if p.Bee {
		for _, line := range s.sinfoBurst(l) {
			l.send(line)
		}
	}
	s.saslAnnounce(l)
	if t := s.saslTarget(); t != "" {
		if r := s.serverByName(t); r != nil && r.via != l {
			l.send(":" + r.sid + " MD client " + r.name + " saslmechlist :" + s.links.saslMechs)
		}
	}
	s.lnotice("Finished bursting to \x02%s\x02.", p.Name)
	s.linkBroadcast(l, fmt.Sprintf(":%s SID %s 2 %s :%s", s.cfg.Server.SID, p.Name, p.SID, p.Description))
}

// burstServers lists the servers to introduce to l: everyone not behind
// l, nearest first so every uplink comes before what hangs off it.
func (s *Server) burstServers(l *linkConn) []link.ServerInfo {
	var out []link.ServerInfo
	if si, ok := s.servicesInfo(); ok {
		out = append(out, si)
	}
	out = append(out, s.jupeInfos()...)
	for _, r := range s.links.servers {
		if r.via == l {
			continue
		}
		out = append(out, link.ServerInfo{Name: r.name, SID: r.sid, Description: r.desc, Uplink: r.uplink, Hops: r.hops, Synced: r.synced})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hops != out[j].Hops {
			return out[i].Hops < out[j].Hops
		}
		return out[i].SID < out[j].SID
	})
	return out
}

// linkBroadcast sends line to every link that is up except one.
func (s *Server) linkBroadcast(except *linkConn, line string) {
	for o := range s.links.conns {
		if o != except && o.up && !o.closed {
			o.send(line)
		}
	}
}

// sourceServer is the server a line came from: by SID or name, and only
// one behind l (a link can't speak for servers elsewhere).
func (s *Server) sourceServer(l *linkConn, src string) *remoteServer {
	r := s.links.servers[src]
	if r == nil {
		r = s.serverByName(src)
	}
	if r == nil || r.via != l {
		return nil
	}
	return r
}

// linkCommand runs one line from a link that is up.
func (s *Server) linkCommand(l *linkConn, m irc.Message) {
	param := func(i int) string {
		if i < len(m.Params) {
			return m.Params[i]
		}
		return ""
	}
	if !s.linkGate(l, m) {
		return
	}
	if s.relayedIn(l, m) {
		return
	}
	switch m.Command {
	case "PING":
		if dest := param(1); dest == "" || strings.EqualFold(dest, s.cfg.Server.Name) || dest == s.cfg.Server.SID {
			l.send(fmt.Sprintf(":%s PONG %s :%s", s.cfg.Server.SID, s.cfg.Server.Name, param(0)))
		}
	case "PONG":
		if !l.pingSent.IsZero() {
			// Never exactly 0 once measured (a coarse clock can say 0),
			// so "not measured yet" stays apart.
			l.lag = max(time.Since(l.pingSent), time.Microsecond)
			l.pingSent, l.lastPong = time.Time{}, time.Now()
			if l.lagWarned {
				l.lagWarned = false
				s.lnotice("Server \x02%s\x02 is responding to PING again (lag %d ms)", l.peer.Name, l.lag.Milliseconds())
			}
		}
	case "SID":
		s.linkSID(l, m)
	case "EOS":
		r := s.sourceServer(l, m.Source)
		if r == nil || r.synced {
			return
		}
		r.synced = true
		if r.sid == l.peer.SID {
			l.eos = true
			l.netjoin.end()
			l.synced = time.Since(l.since)
			s.lnotice("Received end of netburst from \x02%s\x02 (burst time: %d ms)", r.name, l.synced.Milliseconds())
			s.sendPlaces(l)
			s.sendExcepts(l)
		}
		s.linkBroadcast(l, ":"+r.sid+" EOS")
	case "SQUIT":
		s.linkSQUIT(l, m)
	case "ERROR":
		s.dropLink(l, closingReason(param(len(m.Params)-1)))
	case "NETINFO":
		s.linkNetinfo(l, m)
	case "MD":
		s.linkMD(l, m)
	case "SASL":
		s.linkSASL(l, m)
	case "WHOIS":
		s.remoteWhois(l, m)
	case "MOTD", "VERSION", "ADMIN", "TIME", "STATS", "TRACE":
		s.remoteQuery(l, m)
	case "TSCTL":
		s.remoteTsctl(l, m)
	case "ACCEPT":
		s.remoteAccept(l, m)
	case "SDESC":
		s.remoteSdesc(l, m)
	case "UNINVITE":
		s.remoteUninvite(l, m)
	case "SVSNOOP":
		s.remoteNoop(l, m)
	case "BEEADMIN":
		s.remoteAdmin(l, m)
	case "BEEOPER":
		s.remoteOper(l, m)
	case "BEEOPERR":
		s.operAnswered(l, m)
	case "BEEOPERLOOK":
		s.remoteOperLook(l, m)
	case "BEEPLACE":
		s.remotePlace(l, m.Source, m.Params)
	case "BEESESS":
		s.remoteExcepts(l, m)
	case "REPUTATION":
		s.remoteReputation(l, m)
	case "SINFO":
		s.linkSINFO(l, m)
	case "GLOBOPS":
		s.remoteGlobops(l, m)
	case "SENDUMODE":
		s.remoteSendUmode(l, m)
	case "SMOD", "SENDSNO", "SLOG", "SWHOIS", "BOTMOTD":
		// Server info, module lists and notices for opers: nothing to do,
		// and nothing worth a log line.
	default:
		if s.linkItem(l, m) {
			return
		}
		if !l.ignored[m.Command] {
			l.ignored[m.Command] = true
			s.log.Printf("link %s: %s not handled (skipped)", l.peer.Name, m.Command)
		}
	}
}

// linkSINFO is UnrealIRCd's ":sid SINFO boottime protocol umodes chanmodes
// nickchars :software": what a server runs, for the rpc server.* answers.
// It goes on to BeeIRCd links only.
func (s *Server) linkSINFO(l *linkConn, m irc.Message) {
	r := s.sourceServer(l, m.Source)
	if r == nil || len(m.Params) < 6 {
		return
	}
	if boot, err := strconv.ParseInt(m.Params[0], 10, 64); err == nil && boot > 0 {
		r.boot = time.Unix(boot, 0)
	}
	if n, err := strconv.Atoi(m.Params[1]); err == nil {
		r.protocol = n
	}
	r.umodes, r.chanmodes = irc.Truncate(m.Params[2], 64), irc.Truncate(m.Params[3], 200)
	r.software = irc.Truncate(m.Params[len(m.Params)-1], 80)
	r.sinfo = m.String()
	for o := range s.links.conns {
		if o != l && o.up && !o.closed && o.peer.Bee {
			o.send(r.sinfo)
		}
	}
}

// sinfoBurst is SINFO for us and every server not behind l whose SINFO we
// have, for a BeeIRCd link.
func (s *Server) sinfoBurst(l *linkConn) []string {
	mine := func(sid string) string {
		return fmt.Sprintf(":%s SINFO %d %d %s %s * :%s", sid, s.created.Unix(), link.UnrealProtocol,
			userModes, strings.Join([]string{chanModesList, chanModesKey, chanModesParam, chanModesFlags}, ","), version.String())
	}
	out := []string{mine(s.cfg.Server.SID)}
	if si, ok := s.servicesInfo(); ok {
		out = append(out, mine(si.SID)) // services run inside us
	}
	for _, r := range s.links.servers {
		if r.sinfo != "" && !s.behind(l, r.sid) {
			out = append(out, r.sinfo)
		}
	}
	return out
}

// linkSID is ":uplink SID name hops sid :description": a server behind l.
func (s *Server) linkSID(l *linkConn, m irc.Message) {
	if len(m.Params) < 4 {
		return
	}
	up := s.sourceServer(l, m.Source)
	name, sid, desc := m.Params[0], m.Params[2], m.Params[len(m.Params)-1]
	switch {
	case up == nil:
		s.dropLink(l, fmt.Sprintf("SID %s from an unknown server %s", sid, m.Source))
		return
	case !link.ValidSID(sid) || !config.ValidServerName(name):
		s.dropLink(l, fmt.Sprintf("bad SID line for %s %s", name, sid))
		return
	case s.linkKnown(sid) || s.linkKnown(name):
		// A loop or two servers with one name/SID: UnrealIRCd drops the
		// link that brought the second one.
		s.dropLink(l, fmt.Sprintf("Server Exists: %s (%s) is on the network already", name, sid))
		return
	}
	r := &remoteServer{name: name, sid: sid, desc: desc, uplink: up.sid, hops: up.hops + 1, via: l}
	s.links.servers[sid] = r
	s.svc.LogServerJoin(name, desc, up.name)
	s.linkBroadcast(l, fmt.Sprintf(":%s SID %s %d %s :%s", up.sid, name, r.hops+1, sid, desc))
	s.lnotice("Server \x02%s\x02 introduced server \x02%s\x02 (%s)", up.name, name, desc)
}

// linkSQUIT is ":source SQUIT name :reason".
func (s *Server) linkSQUIT(l *linkConn, m irc.Message) {
	if len(m.Params) < 1 {
		return
	}
	target, reason := m.Params[0], ""
	if len(m.Params) > 1 {
		reason = m.Params[len(m.Params)-1]
	}
	if s.squitJupe(l, target) {
		return
	}
	r := s.links.servers[target]
	if r == nil {
		r = s.serverByName(target)
	}
	switch {
	case r == nil && (strings.EqualFold(target, s.cfg.Server.Name) || target == s.cfg.Server.SID):
		s.dropLink(l, "they ended the link: "+reason)
		return
	case r == nil || r.via != l:
		return // not behind this link: stale, ignore like UnrealIRCd
	case r.sid == l.peer.SID:
		s.dropLink(l, "they ended the link: "+reason)
		return
	}
	gone, users := s.splitOff(r.sid, s.links.servers[r.uplink].nameOr(r.uplink), r.name, reason)
	s.linkBroadcast(l, fmt.Sprintf(":%s SQUIT %s :%s", r.uplink, r.name, reason))
	s.remoteSplit(r.name, s.links.servers[r.uplink].nameOr(r.uplink), reason, gone, users)
}

func (r *remoteServer) nameOr(fallback string) string {
	if r == nil {
		return fallback
	}
	return r.name
}

// netsplitDone is InspIRCd's line after a split: how many users and
// servers went (the split server counts).
func (s *Server) netsplitDone(servers, users int) {
	s.lnotice("Netsplit complete, lost \x02%d\x02 %s on \x02%d\x02 %s.", users, pluralS(users, "user"), servers, pluralS(servers, "server"))
}

// remoteSplit tells opers that name, behind uplink, split off.
func (s *Server) remoteSplit(name, uplink, reason string, servers, users int) {
	s.lnotice("Server \x02%s\x02 split from server \x02%s\x02 with reason: %s", name, uplink, reason)
	s.netsplitDone(servers, users)
}

// pluralS is "user" for 1, else "users" (the word alone).
func pluralS(n int, what string) string {
	if n == 1 {
		return what
	}
	return what + "s"
}

// countOf is "1 user", "86 users".
func countOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// splitOff removes a server and everything behind it, with the users on
// them (quit reason "near far"); it returns how many servers and users
// went. reason goes in the services log line.
func (s *Server) splitOff(sid, near, far, reason string) (servers, users int) {
	gone := map[string]bool{sid: true}
	for changed := true; changed; {
		changed = false
		for k, r := range s.links.servers {
			if !gone[k] && gone[r.uplink] {
				gone[k], changed = true, true
			}
		}
	}
	s.logSplit(gone, reason)
	users = s.quitSplit(gone, near, far)
	for k := range gone {
		delete(s.links.servers, k)
	}
	return len(gone), users
}

// logSplit posts a services log line for each server in gone, nearest
// first.
func (s *Server) logSplit(gone map[string]bool, reason string) {
	var rs []*remoteServer
	for sid := range gone {
		if r := s.links.servers[sid]; r != nil {
			rs = append(rs, r)
		}
	}
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].hops != rs[j].hops {
			return rs[i].hops < rs[j].hops
		}
		return rs[i].name < rs[j].name
	})
	for _, r := range rs {
		s.svc.LogServerSplit(r.name, r.desc, s.uplinkName(r.uplink), reason)
	}
}

// uplinkName is the name of the server with SID sid: this one or a linked
// one.
func (s *Server) uplinkName(sid string) string {
	if sid == s.cfg.Server.SID {
		return s.cfg.Server.Name
	}
	return s.links.servers[sid].nameOr(sid)
}

// linkNetinfo is "NETINFO maxglobal ts protocol cloakhash 0 0 0 :network".
// A different network name or cloak secret is worth a warning, not a
// refusal (UnrealIRCd does the same).
func (s *Server) linkNetinfo(l *linkConn, m irc.Message) {
	if len(m.Params) < 8 || l.warned {
		return
	}
	var why []string
	if net := m.Params[len(m.Params)-1]; net != s.cfg.Server.Network {
		why = append(why, fmt.Sprintf("its network name is %q, ours %q", net, s.cfg.Server.Network))
	}
	switch theirs := m.Params[3]; {
	case theirs == s.cloakHash():
	case !l.peer.Bee && strings.HasPrefix(theirs, "INSPMD5:") && !s.cfg.InspCloak():
		why = append(why, "it loads the cloak_inspircd module, so people get different cloaks there and bans on cloaks miss (set [cloak] method = \"cloak_inspircd\" with its three cloak-keys)")
	case !l.peer.Bee && !s.cfg.KeyedCloak():
		why = append(why, "UnrealIRCd makes its own cloaks, so people get different cloaks there and bans on cloaks miss (set [cloak] method = \"unreal\" with its three cloak-keys)")
	case s.cfg.KeyedCloak():
		why = append(why, "its cloak method or keys differ from ours, so the same person gets a different cloak there (the same method and the same three keys on every server)")
	default:
		why = append(why, "its [cloak] secret differs from ours, so the same person gets a different cloak there (set the same secret on every server)")
	}
	if len(why) > 0 {
		l.warned = true
		s.lnotice("\x02WARNING\x02: link with \x02%s\x02: %s", l.peer.Name, strings.Join(why, "; "))
	}
}

// dropLink ends a link: the other side gets ERROR, opers a notice, the
// rest of the network an SQUIT for everything behind it.
func (s *Server) dropLink(l *linkConn, reason string) {
	if l.closed {
		return
	}
	l.closed = true
	delete(s.links.conns, l)
	s.dropQlinesVia(l)
	s.operRelayLost(l)
	l.netjoin.end()
	l.send("ERROR :Closing Link: " + s.cfg.Server.Name + " (" + reason + ")")
	l.close()
	name := l.name()
	if r := s.links.retry[strings.ToLower(name)]; r != nil && l.up {
		r.next, r.wait = time.Now().Add(linkRetryFirst), 0
	}
	if !l.up {
		s.linkFailed(l, name, reason)
		return
	}
	behind := map[string]bool{}
	for sid, r := range s.links.servers {
		if r.via == l {
			behind[sid] = true
		}
	}
	s.logSplit(behind, reason)
	users := s.quitSplit(behind, s.cfg.Server.Name, l.peer.Name)
	for sid := range behind {
		delete(s.links.servers, sid)
	}
	gone := len(behind)
	s.linkBroadcast(nil, fmt.Sprintf(":%s SQUIT %s :%s", s.cfg.Server.SID, l.peer.Name, reason))
	s.lnotice("Server \x02%s\x02 split: %s", l.peer.Name, reason)
	s.netsplitDone(gone, users)
	s.lnotice("Connection to '\x02%s\x02' was established for %s", l.peer.Name, longDuration(time.Since(l.since)))
}

// linkFailed tells opers why a link ended before its handshake was done:
// our try to connect failed, they were refused, or their connection broke.
func (s *Server) linkFailed(l *linkConn, name, reason string) {
	switch {
	case l.out && reason == linkHandshakeTimedOut:
		s.lnotice("CONNECT: Error connecting \x02%s\x02 (timeout of %d seconds)", name, int(linkHandshakeTimeout.Seconds()))
	case l.out:
		s.lnotice("CONNECT: Error connecting \x02%s\x02: %s.", name, strings.TrimSuffix(reason, "."))
	case name == l.addr: // no server name yet: only the address
		ip := l.addr
		if h, _, err := net.SplitHostPort(ip); err == nil {
			ip = h
		}
		if l.denied {
			s.lnotice("Server connection from %s denied, %s", ip, reason)
		} else {
			s.lnotice("Server connection from %s failed: %s", ip, reason)
		}
	case l.denied:
		s.lnotice("Server connection from \x02%s\x02 denied, %s", name, reason)
	default:
		s.lnotice("Server connection from \x02%s\x02 failed: %s", name, reason)
	}
}

// closingReason is the reason in a peer's ERROR line without the
// "Closing Link: name (" wrapper, so the split notice reads "Server X
// split: Server updating" as InspIRCd's does. Other ERROR texts stay as
// they are; an empty one reads "closed the link".
func closingReason(text string) string {
	const prefix = "closing link:"
	if len(text) > len(prefix) && strings.EqualFold(text[:len(prefix)], prefix) {
		rest := strings.TrimSpace(text[len(prefix):])
		if i := strings.IndexByte(rest, '('); i >= 0 && strings.HasSuffix(rest, ")") {
			rest = rest[i+1 : len(rest)-1]
		}
		text = rest
	}
	if text = strings.TrimSpace(text); text == "" {
		return "closed the link"
	}
	return text
}

// orStr is a unless it is empty, else b.
func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// longDuration writes a duration the way InspIRCd's
// Duration::ToLongString does, every non-zero unit: "45 seconds",
// "15 minutes and 3 seconds", "1 week, 2 days, 3 hours and 5 minutes".
func longDuration(d time.Duration) string {
	secs := int64(d / time.Second)
	if secs <= 0 {
		return "0 seconds"
	}
	units := []struct {
		n    int64
		name string
	}{{365 * 24 * 3600, "year"}, {7 * 24 * 3600, "week"}, {24 * 3600, "day"}, {3600, "hour"}, {60, "minute"}, {1, "second"}}
	var parts []string
	for _, u := range units {
		if n := secs / u.n; n > 0 {
			parts = append(parts, countOf(int(n), u.name))
			secs -= n * u.n
		}
	}
	return config.JoinWords(parts)
}

// linkTick handles handshake timeouts, pings and autoconnect.
func (s *Server) linkTick(now time.Time) {
	for l := range s.links.conns {
		switch {
		case !l.up && now.Sub(l.started) > linkHandshakeTimeout:
			s.dropLink(l, linkHandshakeTimedOut)
		case l.up && l.pingSent.IsZero() && (now.Sub(l.lastRecv) > linkPingIdle ||
			// Lag: measured as soon as the link is synced, then every
			// linkPingIdle even when the link is busy, so it stays current.
			l.eos && (l.lastPong.IsZero() || now.Sub(l.lastPong) > linkPingIdle)):
			l.pingSent = time.Now()
			l.send("PING :" + s.cfg.Server.Name)
		case l.up && !l.pingSent.IsZero() && now.Sub(l.pingSent) > linkPingTimeout:
			s.dropLink(l, fmt.Sprintf("Ping timeout: %d seconds", int(now.Sub(l.lastRecv).Seconds())))
		case l.up && !l.pingSent.IsZero() && !l.lagWarned && now.Sub(l.pingSent) > linkPingWarn:
			l.lagWarned = true
			s.lnotice("Server \x02%s\x02 has not responded to PING for %d seconds, high latency.", l.peer.Name, int(now.Sub(l.pingSent).Seconds()))
		}
	}
	s.autoconnect(now)
}

// autoconnect dials [[link.server]] blocks with autoconnect that aren't
// linked. A leaf keeps to one uplink: it dials only while it has none.
func (s *Server) autoconnect(now time.Time) {
	if !s.cfg.Link.Linked() || s.links.ln == nil {
		return
	}
	busy := false // a leaf with a link up or a dial running
	for l := range s.links.conns {
		busy = busy || l.up || l.out
	}
	for _, r := range s.links.retry {
		busy = busy || r.dialing
	}
	for _, b := range s.cfg.Link.Servers {
		if !b.Autoconnect {
			continue
		}
		if s.cfg.Link.Role == "leaf" && busy {
			return
		}
		key := strings.ToLower(b.Name)
		r := s.links.retry[key]
		if r == nil {
			r = &linkRetry{}
			s.links.retry[key] = r
		}
		if r.dialing || now.Before(r.next) || s.linkKnown(b.Name) || s.linkPending(b.Name) {
			continue
		}
		r.dialing, busy = true, true
		r.next = now.Add(linkRetryMin)
		s.lnotice("AUTOCONNECT: Auto-connecting server \x02%s\x02", b.Name)
		s.wg.Add(1)
		go s.dialLink(b)
	}
}

// linkPending reports whether a handshake with name is running.
func (s *Server) linkPending(name string) bool {
	for l := range s.links.conns {
		if !l.up && strings.EqualFold(l.hs.Peer().Name, name) {
			return true
		}
	}
	return false
}

// reapLinks drops links whose send queue overflowed.
func (s *Server) reapLinks() {
	for len(s.links.over) > 0 {
		over := s.links.over
		s.links.over = nil
		for _, l := range over {
			s.dropLink(l, fmt.Sprintf("SendQ exceeded (%d MB)", l.limit>>20))
		}
	}
}

// linkRehash drops links whose block is gone after REHASH.
func (s *Server) linkRehash() {
	for l := range s.links.conns {
		if l.up && s.cfg.Link.Server(l.peer.Name) == nil {
			s.dropLink(l, "its link block was removed")
		}
	}
	for key := range s.links.retry {
		if s.cfg.Link.Server(key) == nil {
			delete(s.links.retry, key)
		}
	}
}

// closeLinks ends every link at shutdown.
func (s *Server) closeLinks(reason string) {
	if s.links.ln != nil {
		s.links.ln.Close()
	}
	for l := range s.links.conns {
		l.closed = true
		l.send("ERROR :Closing Link: " + s.cfg.Server.Name + " (" + reason + ")")
		l.close()
	}
}

// linkStatus is the Links part of `beeircd status`.
func (s *Server) linkStatus() []control.Link {
	if !s.cfg.Link.Linked() {
		return nil
	}
	var out []control.Link
	seen := map[string]bool{}
	for l := range s.links.conns {
		st := control.Link{Name: l.name(), Out: l.out}
		if l.up {
			st.State, st.SID, st.Since, st.LagMS, st.Software = "up", l.peer.SID, l.since, float64(l.lag)/float64(time.Millisecond), l.peer.Software
			for _, r := range s.links.servers {
				if r.via == l && r.sid != l.peer.SID {
					st.Behind++
				}
			}
		} else {
			st.State = "linking"
		}
		seen[strings.ToLower(st.Name)] = true
		out = append(out, st)
	}
	for _, b := range s.cfg.Link.Servers {
		if seen[strings.ToLower(b.Name)] {
			continue
		}
		st := control.Link{Name: b.Name, State: "down", Out: b.Autoconnect}
		if r := s.links.retry[strings.ToLower(b.Name)]; r != nil && b.Autoconnect {
			st.Error, st.Retry = r.lastErr, r.next
			if r.dialing {
				st.State = "connecting"
			}
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ---- link I/O ----

// send queues one line (on the loop).
func (l *linkConn) send(line string) {
	if l.bridge != nil && l.up {
		for _, w := range l.bridge.Out(line) {
			l.sendWire(w)
		}
		return
	}
	l.sendWire(line)
}

// sendWire queues a line as it goes on the wire.
func (l *linkConn) sendWire(line string) {
	if l.s.links.debug {
		l.s.log.Printf("link %s -> %s", l.name(), debugLine(line))
	}
	line = irc.CleanFraming(line) + crlf
	l.mu.Lock()
	if l.closing || l.over {
		l.mu.Unlock()
		return
	}
	if l.queued+len(line) > l.limit {
		l.over = true
		l.mu.Unlock()
		l.s.links.over = append(l.s.links.over, l)
		return
	}
	l.queue = append(l.queue, line)
	l.queued += len(line)
	l.mu.Unlock()
	select {
	case l.notify <- struct{}{}:
	default:
	}
}

func (l *linkConn) close() {
	l.mu.Lock()
	l.closing = true
	l.mu.Unlock()
	select {
	case l.notify <- struct{}{}:
	default:
	}
}

func (l *linkConn) writeLoop() {
	defer l.s.wg.Done()
	for {
		l.mu.Lock()
		for len(l.queue) == 0 && !l.closing {
			l.mu.Unlock()
			<-l.notify
			l.mu.Lock()
		}
		q := l.queue
		l.queue, l.queued = nil, 0
		closing := l.closing
		l.mu.Unlock()
		var buf []byte
		for _, line := range q {
			buf = append(buf, line...)
		}
		l.conn.SetWriteDeadline(time.Now().Add(60 * time.Second))
		if _, err := l.conn.Write(buf); err != nil {
			l.conn.Close()
			return
		}
		if closing {
			l.mu.Lock()
			empty := len(l.queue) == 0
			l.mu.Unlock()
			if empty {
				l.conn.Close()
				return
			}
		}
	}
}

func (l *linkConn) readLoop() {
	r := bufio.NewReaderSize(l.conn, linkMaxLine)
	for {
		b, err := r.ReadSlice('\n')
		if err != nil {
			reason := "Connection closed"
			switch {
			case errors.Is(err, bufio.ErrBufferFull):
				reason = "line too long"
			case !errors.Is(err, io.EOF):
				reason = "Read error: " + shortNetErr(err)
			}
			l.conn.Close()
			l.s.post(func() { l.s.dropLink(l, reason) })
			return
		}
		line := strings.TrimRight(string(b), "\r\n")
		if line == "" {
			continue
		}
		l.s.post(func() { l.s.handleLinkLineSafe(l, line) })
	}
}

// shortNetErr drops the "read tcp a->b:" part of a network error.
func shortNetErr(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}

// linkAuth is how a link was checked, for the "Bursting to" notice:
// "TLS certificate fingerprint and plaintext password, TLS 1.3
// TLS_AES_128_GCM_SHA256". Links are always TLS with the certificate
// pinned; the password is checked when the block has one.
func linkAuth(conn net.Conn, password bool) string {
	auth := "TLS certificate fingerprint"
	if password {
		auth += " and plaintext password"
	}
	if tc, ok := conn.(*tls.Conn); ok {
		st := tc.ConnectionState()
		auth += ", " + tls.VersionName(st.Version) + " " + tls.CipherSuiteName(st.CipherSuite)
	}
	return auth
}

package server

// /oper on a server whose services are off (a leaf). Oper
// entries live with the accounts on the services server, so the leaf
// asks it, over the TLS link, in BeeIRCd-only lines:
//
//	:<uid> BEEOPER <services sid> <name> <certfp|*> :<password>
//	    (older servers send no certfp; it is then taken as none)
//	:<sid> BEEOPERR <uid> OK :<json: account class flags title vhost swhois>
//	:<sid> BEEOPERR <uid> FAIL <numeric> :<text>
//	:<sid> BEEOPERR <uid> UPDATE :<json>      (the entry or class changed)
//	:<sid> BEEOPERR <uid> DEOPER :<reason>    (removed, disabled, host)
//
// The admin from beeircd.conf opers on a leaf with the leaf's own
// admin_password, and then asks only how they look in WHOIS:
//
//	:<uid> BEEOPERLOOK <services sid> <account>
//	:<sid> BEEOPERR <uid> LOOK :<json: account title vhost swhois>
//
// The services server checks the entry, the user's host and the password
// (with its lockout), as for /oper there. The leaf only takes an answer
// for a request it sent, from the link it sent it on.

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/store"
)

// operRelayWait is how long a relayed /oper may take before another try
// is allowed.
const operRelayWait = 15 * time.Second

// debugLine hides the password of a BEEOPER line in the link debug log.
func debugLine(line string) string {
	if f := strings.Fields(line); len(f) > 1 && f[1] == "BEEOPER" {
		if i := strings.Index(line, " :"); i >= 0 {
			return line[:i] + " :<password>"
		}
	}
	return line
}

// operRelay is a relayed /oper waiting for its answer.
type operRelay struct {
	via  *linkConn
	name string
	at   time.Time
}

// operGrant is what the services server sends back on success.
type operGrant struct {
	Account string   `json:"account"`
	Class   string   `json:"class,omitempty"`
	Flags   string   `json:"flags"`
	Title   string   `json:"title,omitempty"`
	Vhost   string   `json:"vhost,omitempty"`
	Swhois  []string `json:"swhois,omitempty"`
	// Reach is "network" for an entry with whole-network admin reach;
	// older servers leave it out, which means home.
	Reach string `json:"reach,omitempty"`
}

// operRelayTo sends c's /oper to the services server.
func (s *Server) operRelayTo(c *Client, name, pw string) {
	u := c.user
	target := s.saslTarget()
	var r *remoteServer
	if target != "" {
		r = s.serverByName(target)
	}
	if r == nil || r.via == nil || !r.via.peer.Bee {
		s.reply(c, irc.ErrNoOperHost, "No oper entry for you from this host (the services server isn't linked right now)")
		s.operFail('o', u, name, "the services server isn't linked")
		return
	}
	if c.operRelay != nil && time.Since(c.operRelay.at) < operRelayWait {
		s.stdReply(c, "FAIL", "OPER", "TRY_AGAIN", "Still checking your last /oper. Try again in a moment.", "")
		return
	}
	c.operRelay = &operRelay{via: r.via, name: name, at: time.Now()}
	fp := c.certfp
	if fp == "" {
		fp = "*"
	}
	r.via.send(":" + c.uid + " BEEOPER " + r.sid + " " + name + " " + fp + " :" + pw)
}

// remoteOper is BEEOPER on the services server (or on the way to it).
func (s *Server) remoteOper(l *linkConn, m irc.Message) {
	if len(m.Params) < 3 || !l.peer.Bee {
		return
	}
	target, name, pw := m.Params[0], m.Params[1], m.Params[len(m.Params)-1]
	certfp := ""
	if len(m.Params) >= 4 && m.Params[2] != "*" {
		certfp = strings.ToLower(m.Params[2])
	}
	_, svcSID, _ := s.cfg.ServicesServer()
	if target != s.cfg.Server.SID && target != svcSID {
		if r := s.links.servers[target]; r != nil && r.via != l && r.via != nil && r.via.peer.Bee {
			r.via.send(m.String())
		}
		return
	}
	uid := m.Source
	u := s.net.UserByUID(uid)
	if u == nil || s.ours(uid) || !s.behind(l, uidServer(uid)) || s.svc.Off() {
		return
	}
	fail := func(numeric, text, why string) {
		s.operAnswer(uid, "FAIL "+numeric+" :"+text)
		s.operFail('O', u, name, why)
	}
	a, err := s.store.AccountByNick(name)
	if err != nil {
		s.log.Printf("services database: %v", err)
		return
	}
	var o *store.Oper
	if a != nil {
		if o, err = s.operEntry(a); err != nil {
			s.log.Printf("services database: %v", err)
			return
		}
	}
	grant := func() {
		v := s.viewOf(o)
		s.operAnswer(uid, "OK :"+grantJSON(v, o.Account))
		if s.links.remoteOpers == nil {
			s.links.remoteOpers = map[string]remoteGrant{}
		}
		s.links.remoteOpers[uid] = remoteGrant{id: a.ID, class: v.class}
	}
	switch {
	case o == nil || !operHostOK(o, u):
		why := "they are connecting from the wrong user@host"
		if o == nil {
			why = "no account with that name exists"
		}
		fail(irc.ErrNoOperHost, "No oper entry for you from this host", why)
		return
	case o.Disabled != "":
		fail(irc.ErrNoOperHost, "Your oper entry is disabled: "+o.Disabled, "their oper account is disabled")
		return
	case len(o.CertFPs) > 0 && !certMatches(o.CertFPs, certfp):
		fail(irc.ErrNoOperHost, "No oper entry for you from this host", "they are using the wrong TLS client certificate")
		return
	case len(o.CertFPs) > 0 && o.PassHash == "":
		grant() // the certificate alone
		return
	case o.PassHash == "" && !s.outsideOpers():
		fail(irc.ErrNoOperHost, "No oper password is set for "+o.Account+" yet (/oper once on "+s.cfg.Server.Name+")", "no oper password is set yet")
		return
	}
	if s.links.operBusy == nil {
		s.links.operBusy = map[string]*bool{}
	}
	busy := s.links.operBusy[uid]
	if busy == nil {
		busy = new(bool)
		s.links.operBusy[uid] = busy
	}
	gone := func() bool { return s.net.UserByUID(uid) == nil }
	s.svc.CheckOper(busy, gone, operLockKey(a.ID), u.IP, a.Name, o.PassHash, pw, func(res services.PwResult) {
		if !*busy {
			delete(s.links.operBusy, uid)
		}
		switch res {
		case services.PwOK:
			grant()
		case services.PwLocked:
			fail(irc.ErrPasswdMismatch, "Too many wrong passwords. Try again in "+services.RoundUp(s.lockedFor(operLockKey(a.ID), u.IP)), "they tried too many wrong passwords")
		case services.PwBusy:
			s.operAnswer(uid, "FAIL NOTICE :Still checking your last password. Try again in a moment.")
		case services.PwDown:
			fail(irc.ErrPasswdMismatch, "The login server can't be reached right now. Try again in a moment.", "the login server can't be reached")
		default:
			fail(irc.ErrPasswdMismatch, "Password incorrect", "they specified the wrong password")
		}
	})
}

// remoteGrant is an oper this server granted to someone on another
// server, so entry changes can follow them there.
type remoteGrant struct {
	id    int64
	class string
}

func grantJSON(v operView, account string) string {
	b, _ := json.Marshal(operGrant{Account: account, Class: v.class, Flags: v.flags, Title: v.title, Vhost: v.vhost, Swhois: v.swhois, Reach: v.reach})
	return string(b)
}

// recheckRemoteOpers is recheckOpers for opers on other servers: those
// opered with account id (or, with class set, with that oper class) get
// the new flags or lose oper there.
func (s *Server) recheckRemoteOpers(id int64, class string) {
	for uid, g := range s.links.remoteOpers {
		if !(id != 0 && g.id == id) && !(class != "" && strings.EqualFold(g.class, class)) {
			continue
		}
		u := s.net.UserByUID(uid)
		if u == nil {
			delete(s.links.remoteOpers, uid)
			continue
		}
		// No check for +o here: right after /oper their +o may still be on
		// its way from their server, and dropping the grant then would
		// leave later changes behind for good. Their server ignores an
		// UPDATE or DEOPER for someone who isn't an oper there.
		var o *store.Oper
		if a, err := s.store.AccountByID(g.id); err == nil && a != nil {
			o, _ = s.operEntry(a)
		}
		why := ""
		switch {
		case o == nil:
			why = "Your oper entry was removed, so you are no longer an operator."
		case o.Disabled != "":
			why = "Your oper entry was disabled (" + o.Disabled + "), so you are no longer an operator."
		case !operHostOK(o, u):
			why = "Your oper entry no longer covers your host, so you are no longer an operator."
		}
		if why != "" {
			delete(s.links.remoteOpers, uid)
			s.operAnswer(uid, "DEOPER :"+why)
			s.sno('O', "%s on %s is no longer an operator: entry changed here", u.Nick, u.Server)
			continue
		}
		v := s.viewOf(o)
		s.links.remoteOpers[uid] = remoteGrant{id: g.id, class: v.class}
		s.operAnswer(uid, "UPDATE :"+grantJSON(v, o.Account))
	}
}

// operAnswer sends a BEEOPERR line towards uid's server.
func (s *Server) operAnswer(uid, rest string) {
	if r := s.links.servers[uidServer(uid)]; r != nil && r.via != nil {
		r.via.send(":" + s.cfg.Server.SID + " BEEOPERR " + uid + " " + rest)
	}
}

// operAnswered is BEEOPERR: the services server's answer to a relayed
// /oper (or one passing through to another server).
func (s *Server) operAnswered(l *linkConn, m irc.Message) {
	if len(m.Params) < 3 || !l.peer.Bee {
		return
	}
	uid := m.Params[0]
	if !s.ours(uid) {
		if r := s.links.servers[uidServer(uid)]; r != nil && r.via != l && r.via != nil && r.via.peer.Bee {
			r.via.send(m.String())
		}
		return
	}
	c := s.clients[uid]
	if c == nil || c.user == nil {
		return
	}
	if m.Params[1] == "LOOK" {
		s.operLookAnswered(c, l, m.Params[len(m.Params)-1])
		return
	}
	if kind := m.Params[1]; kind == "UPDATE" || kind == "DEOPER" {
		if c.operVia != l || !c.isOper() {
			return // not opered by that server: not its to change
		}
		var g operGrant
		switch {
		case kind == "DEOPER":
			s.deoper(c, m.Params[len(m.Params)-1])
		case json.Unmarshal([]byte(m.Params[len(m.Params)-1]), &g) == nil && g.Flags != "":
			flags, _ := cleanFlags(g.Flags)
			s.operUpView(c, &store.Oper{Account: g.Account}, operView{class: g.Class, flags: flags, title: g.Title, vhost: g.Vhost, swhois: g.Swhois, reach: cleanReach(g.Reach)})
			c.operVia = l
		}
		return
	}
	if c.operRelay == nil || c.operRelay.via != l {
		return
	}
	name := c.operRelay.name
	c.operRelay = nil
	u := c.user
	text := m.Params[len(m.Params)-1]
	switch {
	case m.Params[1] == "FAIL" && len(m.Params) >= 4 && m.Params[2] == "NOTICE":
		s.notice(c, "*** "+text)
	case m.Params[1] == "FAIL" && len(m.Params) >= 4:
		numeric := m.Params[2]
		if numeric != irc.ErrPasswdMismatch {
			numeric = irc.ErrNoOperHost
		}
		why := operFailWhy(text, s.cfg.Messages.PasswordText())
		if text == config.DefaultRejectPassword {
			text = s.cfg.Messages.PasswordText() // [messages] reject_password
		}
		s.reply(c, numeric, text)
		s.operFail('o', u, name, why)
	case m.Params[1] == "OK":
		var g operGrant
		if json.Unmarshal([]byte(text), &g) != nil || g.Flags == "" {
			return
		}
		if s.links.noop {
			s.reply(c, irc.ErrNoOperHost, "No IRC operators on this server for now (NOOP)")
			return
		}
		flags, _ := cleanFlags(g.Flags)
		o := &store.Oper{Account: g.Account}
		s.operUpView(c, o, operView{class: g.Class, flags: flags, title: g.Title, vhost: g.Vhost, swhois: g.Swhois, reach: cleanReach(g.Reach)})
		c.operVia = l
	}
}

// operRelayLost forgets relayed /opers that went out on l (the link went).
func (s *Server) operRelayLost(l *linkConn) {
	for _, c := range s.clients {
		if c.operRelay != nil && c.operRelay.via == l {
			c.operRelay = nil
			if c.user != nil {
				s.stdReply(c, "FAIL", "OPER", "TEMPORARILY_UNAVAILABLE", "Your /oper went unanswered: the link to the services server dropped. Try again when it is back.", "")
			}
		}
	}
}

// askOperLook asks the services server how the admin from beeircd.conf,
// opered here on a leaf, looks in WHOIS (their own oper entry there).
func (s *Server) askOperLook(c *Client, account string) {
	target := s.saslTarget()
	if target == "" || account == "" {
		return
	}
	r := s.serverByName(target)
	if r == nil || r.via == nil || !r.via.peer.Bee {
		return
	}
	c.operLookVia = r.via
	r.via.send(":" + c.uid + " BEEOPERLOOK " + r.sid + " " + account)
}

// remoteOperLook is BEEOPERLOOK on the services server: the title, WHOIS
// lines and vhost of account's oper entry, for its owner only. It grants
// nothing: the leaf already opered them with its own admin_password.
func (s *Server) remoteOperLook(l *linkConn, m irc.Message) {
	if len(m.Params) < 2 || !l.peer.Bee {
		return
	}
	target, name := m.Params[0], m.Params[1]
	_, svcSID, _ := s.cfg.ServicesServer()
	if target != s.cfg.Server.SID && target != svcSID {
		if r := s.links.servers[target]; r != nil && r.via != l && r.via != nil && r.via.peer.Bee {
			r.via.send(m.String())
		}
		return
	}
	uid := m.Source
	u := s.net.UserByUID(uid)
	if u == nil || s.ours(uid) || !s.behind(l, uidServer(uid)) || s.svc.Off() || !irc.EqualFold(u.Account, name) {
		return
	}
	a, err := s.store.AccountByNick(name)
	if err != nil || a == nil || !irc.EqualFold(a.Name, u.Account) {
		return
	}
	o, err := s.store.OperByAccount(a.ID)
	if err != nil || o == nil {
		return
	}
	v := s.viewOf(o)
	b, _ := json.Marshal(operGrant{Account: a.Name, Title: v.title, Vhost: v.vhost, Swhois: v.swhois})
	s.operAnswer(uid, "LOOK :"+string(b))
}

// operLookAnswered applies a LOOK answer to the leaf admin who asked for
// it: title and WHOIS lines from their entry, its vhost only when
// beeircd.conf names none. Flags and class stay as this server gave them.
func (s *Server) operLookAnswered(c *Client, l *linkConn, text string) {
	if c.operLookVia != l || !c.isOper() || c.operVia != nil {
		return
	}
	c.operLookVia = nil
	var g operGrant
	if json.Unmarshal([]byte(text), &g) != nil {
		return
	}
	title, lines, _ := readOperLook(operLook(g.Title, g.Swhois, nil))
	vhost := s.cfg.Services.AdminVhost
	if vhost == "" {
		vhost = strings.TrimSpace(g.Vhost)
	}
	s.operUpView(c, &store.Oper{Account: c.user.OperName}, operView{class: c.operClass, flags: c.operFlags, title: title, vhost: vhost, swhois: lines, reach: c.operReach})
}

package server

// Oper tools for a linked network: OperServ JUPE,
// NOOP and SERVER (the [[link.server]] blocks, L4), STATS UPLINK lines,
// and AdminServ on another server (/as server <name> ...).

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/version"
)

// ---- people on other servers using server-side commands ----

// standIn is a Client for someone on another server, for the commands
// the server runs itself (AdminServ, OperServ JUPE ...). Nothing is ever
// sent on it: lines it would get are passed back with flushStandIn.
func (s *Server) standIn(uid string) *Client {
	u := s.net.UserByUID(uid)
	if u == nil || s.ours(uid) {
		return nil
	}
	if s.links.stand == nil {
		s.links.stand = map[string]*Client{}
	}
	c := s.links.stand[uid]
	if c == nil || c.user != u {
		c = &Client{s: s, uid: uid, user: u, registered: true, caps: map[string]bool{}}
		s.links.stand[uid] = c
	}
	c.operFlags = host{s}.OperFlags(uid)
	c.operReach = s.reachOf(uid)
	lines := []string{}
	c.capture = &lines
	return c
}

// flushStandIn sends what a stand-in collected to the real person:
// numerics as numerics, notices as notices.
func (s *Server) flushStandIn(c *Client) {
	if c.capture == nil {
		return
	}
	lines := *c.capture
	c.capture = nil
	h := host{s}
	for _, line := range lines {
		m, err := irc.Parse(line)
		if err != nil || len(m.Params) == 0 {
			continue
		}
		switch {
		case len(m.Command) == 3 && m.Command[0] >= '0' && m.Command[0] <= '9':
			h.Numeric(c.uid, m.Command, m.Params[1:]...)
		case m.Command == "NOTICE":
			h.ServerNotice(c.uid, m.Params[len(m.Params)-1])
		}
	}
}

// forgetStandIns drops stand-ins of people who left.
func (s *Server) forgetStandIns() {
	for uid, c := range s.links.stand {
		if s.net.UserByUID(uid) != c.user {
			delete(s.links.stand, uid)
		}
	}
}

// runFor runs f for uid: our client, or a stand-in for someone elsewhere.
func (s *Server) runFor(uid string, f func(c *Client)) {
	if c := s.clients[uid]; c != nil {
		if c.user != nil {
			f(c)
		}
		return
	}
	c := s.standIn(uid)
	if c == nil {
		return
	}
	f(c)
	s.flushStandIn(c)
	s.forgetStandIns()
}

// ---- STATS UPLINK ----

// uplinkLines describes each link for OperServ STATS UPLINK.
func (s *Server) uplinkLines() []string {
	var out []string
	for _, st := range s.linkStatus() {
		switch st.State {
		case "up":
			line := fmt.Sprintf("Link %s (%s): up %s, lag %.0f ms, %s", st.Name, st.SID, durShort(time.Since(st.Since)), st.LagMS, orStr(st.Software, "unknown software"))
			if st.Behind > 0 {
				line += fmt.Sprintf(", %s behind it", plural(st.Behind, "server"))
			}
			out = append(out, line)
		default:
			line := fmt.Sprintf("Link %s: %s", st.Name, st.State)
			if st.Error != "" {
				line += " (" + st.Error + ")"
			}
			out = append(out, line)
		}
	}
	return out
}

func durShort(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return d.String()
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// ---- OperServ commands the server runs ----

func (s *Server) operServExtras() map[string]services.BotCommand {
	run := func(f func(*Server, *Client, []string)) func(uid string, args []string) {
		return func(uid string, args []string) { s.runFor(uid, func(c *Client) { f(s, c, args) }) }
	}
	return map[string]services.BotCommand{
		"JUPE": {Syntax: "JUPE <server> [reason] | JUPE LIST | JUPE DEL <server>", Short: "block a server name",
			Long: "JUPE <server> [reason]   splits the server if it is linked and puts a fake\n                         one in its place, so it can't link again\nJUPE LIST                the jupes\nJUPE DEL <server>        lift a jupe\nNeeds oper flag c (links).", Run: run(osJupe)},
		"NOOP": {Syntax: "NOOP SET|REVOKE <server>", Short: "no IRC operators on a server",
			Long: "NOOP SET <server>     everyone opered on that server loses it and nobody\n                      can /oper there until NOOP REVOKE\nNOOP REVOKE <server>  lifts it\nNeeds oper flag c (links).", Run: run(osNoop)},
		"SERVER": {Syntax: "SERVER LIST|ADD|SET|DEL|LINK|UNLINK ...", Short: "the servers we link with",
			Long: serverHelp, Run: run(func(s *Server, c *Client, args []string) { s.serverCmd(c, s.svcBot("OperServ"), args) })},
	}
}

// svcBot is a services bot by nick (nil when services are off here).
func (s *Server) svcBot(nick string) *state.User {
	u := s.net.UserByNick(nick)
	if u == nil || !u.Service {
		return nil
	}
	return u
}

// ---- JUPE ----

type jupe struct {
	name, sid, reason string
}

// freeSID finds a SID nobody uses, for a jupe.
func (s *Server) freeSID() string {
	for _, a := range "0123456789" {
		for _, b := range "JABCDEFGHIKLMNOPQRSTUVWXYZ" {
			for _, c := range "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
				sid := string([]rune{a, b, c})
				if !s.linkKnown(sid) {
					return sid
				}
			}
		}
	}
	return ""
}

func (s *Server) jupeFor(x string) *jupe {
	for _, j := range s.links.jupes {
		if strings.EqualFold(j.name, x) || j.sid == x {
			return j
		}
	}
	return nil
}

func osJupe(s *Server, c *Client, args []string) {
	bot := s.svcBot("OperServ")
	if !s.needFlag(c, bot, 'c') {
		return
	}
	say := func(format string, a ...any) { s.botReply(c, bot, fmt.Sprintf(format, a...)) }
	sub := strings.ToUpper(argAt(args, 0))
	switch {
	case sub == "LIST" || sub == "":
		if len(s.links.jupes) == 0 {
			say("No server is juped.")
			return
		}
		names := make([]string, 0, len(s.links.jupes))
		for _, j := range s.links.jupes {
			names = append(names, j.name+" ("+j.reason+")")
		}
		sort.Strings(names)
		for _, n := range names {
			say("%s", n)
		}
		return
	case sub == "DEL" && len(args) > 1:
		j := s.jupeFor(args[1])
		if j == nil {
			say("%s isn't juped.", args[1])
			return
		}
		delete(s.links.jupes, strings.ToLower(j.name))
		s.linkBroadcast(nil, fmt.Sprintf(":%s SQUIT %s :Jupe removed by %s", s.cfg.Server.SID, j.name, c.user.Nick))
		s.audit(c, bot, "JUPE DEL %s", j.name)
		s.sno('a', "%s lifted the jupe on %s", c.user.Nick, j.name)
		say("The jupe on %s is lifted.", j.name)
		return
	}
	name := args[0]
	reason := orStr(strings.Join(args[1:], " "), "No reason")
	si, svcOK := s.servicesInfo()
	switch {
	case !config.ValidServerName(name) || !strings.Contains(name, "."):
		say("%s isn't a server name.", name)
		return
	case strings.EqualFold(name, s.cfg.Server.Name) || svcOK && strings.EqualFold(name, si.Name):
		say("You can't jupe this server or its services.")
		return
	case s.jupeFor(name) != nil:
		say("%s is juped already.", name)
		return
	}
	if r := s.serverByName(name); r != nil {
		why := "Juped by " + c.user.Nick + ": " + reason
		if r.via != nil && r.sid == r.via.peer.SID {
			s.dropLink(r.via, why)
		} else if r.via != nil {
			r.via.send(fmt.Sprintf(":%s SQUIT %s :%s", s.cfg.Server.SID, r.name, why))
			gone, users := s.splitOff(r.sid, s.links.servers[r.uplink].nameOr(r.uplink), r.name, why)
			s.linkBroadcast(r.via, fmt.Sprintf(":%s SQUIT %s :%s", r.uplink, r.name, why))
			s.remoteSplit(r.name, s.links.servers[r.uplink].nameOr(r.uplink), why, gone, users)
		}
	}
	sid := s.freeSID()
	if sid == "" {
		say("No free server ID for the jupe.")
		return
	}
	if s.links.jupes == nil {
		s.links.jupes = map[string]*jupe{}
	}
	j := &jupe{name: name, sid: sid, reason: "JUPED by " + c.user.Nick + ": " + reason}
	s.links.jupes[strings.ToLower(name)] = j
	s.linkBroadcast(nil, fmt.Sprintf(":%s SID %s 2 %s :%s", s.cfg.Server.SID, j.name, j.sid, j.reason))
	s.linkBroadcast(nil, ":"+j.sid+" EOS")
	s.audit(c, bot, "JUPE %s %s", name, reason)
	s.sno('a', "%s juped %s: %s", c.user.Nick, name, reason)
	say("%s is juped.", name)
}

// jupeInfos are our jupes for a burst.
func (s *Server) jupeInfos() []link.ServerInfo {
	var out []link.ServerInfo
	for _, j := range s.links.jupes {
		out = append(out, link.ServerInfo{Name: j.name, SID: j.sid, Description: j.reason, Uplink: s.cfg.Server.SID, Hops: 1, Synced: true})
	}
	sort.Slice(out, func(i, k int) bool { return out[i].SID < out[k].SID })
	return out
}

// squitJupe is SQUIT for one of our jupes (an oper elsewhere removed it).
func (s *Server) squitJupe(l *linkConn, target string) bool {
	j := s.jupeFor(target)
	if j == nil {
		return false
	}
	delete(s.links.jupes, strings.ToLower(j.name))
	s.linkBroadcast(l, fmt.Sprintf(":%s SQUIT %s :Jupe removed", s.cfg.Server.SID, j.name))
	s.sno('a', "The jupe on %s was removed from %s", j.name, l.peer.Name)
	return true
}

// ---- NOOP ----

func osNoop(s *Server, c *Client, args []string) {
	bot := s.svcBot("OperServ")
	if !s.needFlag(c, bot, 'c') {
		return
	}
	say := func(format string, a ...any) { s.botReply(c, bot, fmt.Sprintf(format, a...)) }
	sub := strings.ToUpper(argAt(args, 0))
	if (sub != "SET" && sub != "REVOKE") || len(args) < 2 {
		say("Syntax: NOOP SET|REVOKE <server>")
		return
	}
	on := sub == "SET"
	name := args[1]
	switch {
	case strings.EqualFold(name, s.cfg.Server.Name):
		s.setNoop(on, c.user.Nick)
	default:
		r := s.serverByName(name)
		if r == nil || r.via == nil {
			say("%s isn't linked.", name)
			return
		}
		sign := "-"
		if on {
			sign = "+"
		}
		r.via.send(fmt.Sprintf(":%s SVSNOOP %s %s", s.svcSource(), r.name, sign))
		name = r.name
	}
	s.audit(c, bot, "NOOP %s %s", sub, name)
	if on {
		say("Nobody can be an IRC operator on %s now.", name)
	} else {
		say("IRC operators are back on %s.", name)
	}
}

// setNoop turns NOOP on or off here: opers lose it and /oper is refused.
func (s *Server) setNoop(on bool, by string) {
	if s.links.noop == on {
		return
	}
	s.links.noop = on
	if !on {
		s.sno('a', "%s lifted NOOP: /oper works again on %s", by, s.cfg.Server.Name)
		return
	}
	for c := range s.opers {
		s.deoper(c, "NOOP: nobody may be an IRC operator on this server for now.")
	}
	s.sno('a', "%s set NOOP: nobody may be an IRC operator on %s", by, s.cfg.Server.Name)
}

// remoteNoop is SVSNOOP <server> +|-.
func (s *Server) remoteNoop(l *linkConn, m irc.Message) {
	if len(m.Params) < 2 {
		return
	}
	if strings.EqualFold(m.Params[0], s.cfg.Server.Name) || m.Params[0] == s.cfg.Server.SID {
		by := m.Source
		if r := s.links.servers[by]; r != nil {
			by = r.name
		}
		s.setNoop(m.Params[1] == "+", by)
		return
	}
	if r := s.serverByName(m.Params[0]); r != nil && r.via != l && r.via != nil {
		r.via.send(m.String())
	}
}

// ---- SERVER: link blocks (L4) ----

const serverHelp = "SERVER LIST                       the link blocks and how each link is\n" +
	"SERVER ADD <name> <fingerprint> [host [port]]   a new [[link.server]] block\n" +
	"SERVER SET <name> HOST|PORT|FINGERPRINT|PASSWORD|AUTOCONNECT|SENDQ <value>\n" +
	"SERVER DEL <name>                 remove the block (drops the link)\n" +
	"SERVER LINK <name>                connect now\n" +
	"SERVER UNLINK <name> [reason]     end the link now (autoconnect tries again)\n" +
	"AdminServ also has: SERVER <name> STATUS and SERVER <name> <command>.\n" +
	"LIST, LINK and UNLINK need oper flag c, the rest flag a. Changes are saved\n" +
	"to beeircd.conf."

// serverCmd is OperServ SERVER (and AdminServ SERVER) for c; bot answers.
func (s *Server) serverCmd(c *Client, bot *state.User, args []string) {
	say := func(format string, a ...any) { s.botReply(c, bot, fmt.Sprintf(format, a...)) }
	if !s.needFlag(c, bot, 'c') {
		return
	}
	if !s.cfg.Link.Linked() {
		say("This server doesn't link ([link] role = standalone); set role hub or leaf and restart first.")
		return
	}
	sub := strings.ToUpper(argAt(args, 0))
	switch sub {
	case "", "LIST":
		st := s.linkStatus()
		if len(st) == 0 {
			say("No link blocks yet: SERVER ADD <name> <fingerprint> [host [port]]")
		}
		for _, l := range st {
			b := s.cfg.Link.Server(l.Name)
			where := "they connect to us"
			if b != nil && b.Host != "" {
				where = b.Host + ":" + strconv.Itoa(b.Port)
				if b.Autoconnect {
					where += ", autoconnect"
				}
			}
			if b == nil {
				where = "no block"
			}
			line := fmt.Sprintf("%s: %s (%s)", l.Name, l.State, where)
			if l.State == "up" {
				line = fmt.Sprintf("%s: up %s, lag %.0f ms (%s)", l.Name, durShort(time.Since(l.Since)), l.LagMS, where)
			}
			say("%s", line)
		}
		for _, j := range s.jupeInfos() {
			say("%s: juped (%s)", j.Name, j.Description)
		}
		return
	case "LINK":
		b := s.cfg.Link.Server(argAt(args, 1))
		switch {
		case b == nil:
			say("There is no link block for %s (SERVER LIST).", argAt(args, 1))
		case b.Host == "":
			say("%s connects to us; it has no host to connect to.", b.Name)
		case s.linkKnown(b.Name) || s.linkPending(b.Name):
			say("%s is linked or linking already.", b.Name)
		default:
			key := strings.ToLower(b.Name)
			r := s.links.retry[key]
			if r == nil {
				r = &linkRetry{}
				s.links.retry[key] = r
			}
			if r.dialing {
				say("Already connecting to %s.", b.Name)
				return
			}
			r.dialing, r.next = true, time.Now().Add(linkRetryMin)
			s.wg.Add(1)
			go s.dialLink(*b)
			s.audit(c, bot, "SERVER LINK %s", b.Name)
			say("Connecting to %s (%s:%d). Opers with +s see how it goes.", b.Name, b.Host, b.Port)
		}
		return
	case "UNLINK":
		name := argAt(args, 1)
		for l := range s.links.conns {
			if strings.EqualFold(l.name(), name) {
				why := orStr(strings.Join(args[min(2, len(args)):], " "), "unlinked by "+c.user.Nick)
				s.dropLink(l, why)
				s.audit(c, bot, "SERVER UNLINK %s %s", name, why)
				say("The link with %s is ended.", l.name())
				return
			}
		}
		say("%s isn't linked to this server.", name)
		return
	case "ADD", "SET", "DEL":
		if !s.needFlag(c, bot, 'a') {
			return
		}
		s.serverEdit(c, bot, sub, args[1:])
		return
	}
	say("Syntax: SERVER LIST|ADD|SET|DEL|LINK|UNLINK ... (/msg %s HELP SERVER)", orStr(nickOf(bot), "OperServ"))
}

func nickOf(u *state.User) string {
	if u == nil {
		return ""
	}
	return u.Nick
}

// serverEdit is SERVER ADD/SET/DEL: it rewrites the block in beeircd.conf
// and applies it like a REHASH would.
func (s *Server) serverEdit(c *Client, bot *state.User, sub string, args []string) {
	say := func(format string, a ...any) { s.botReply(c, bot, fmt.Sprintf(format, a...)) }
	if s.cfg.Path == "" {
		say("This server wasn't started from a config file, so link blocks can't be saved.")
		return
	}
	if len(args) == 0 {
		say("Syntax: SERVER %s <name> ...", sub)
		return
	}
	name := args[0]
	old := s.cfg.Link.Server(name)
	var b config.LinkServer
	switch sub {
	case "ADD":
		if old != nil {
			say("%s has a block already: SERVER SET %s ...", old.Name, old.Name)
			return
		}
		if len(args) < 2 {
			say("Syntax: SERVER ADD <name> <fingerprint> [host [port]]   (the fingerprint: beeircd link-info there, or ./unrealircd spkifp)")
			return
		}
		b = config.LinkServer{Name: name, Fingerprint: args[1], SendQMB: 20}
		if len(args) > 2 {
			b.Host, b.Port, b.Autoconnect = args[2], config.LinkPort, true
		}
		if len(args) > 3 {
			p, err := strconv.Atoi(args[3])
			if err != nil {
				say("%s isn't a port.", args[3])
				return
			}
			b.Port = p
		}
	case "SET":
		if old == nil {
			say("There is no link block for %s (SERVER LIST).", name)
			return
		}
		if len(args) < 3 {
			say("Syntax: SERVER SET <name> HOST|PORT|FINGERPRINT|PASSWORD|AUTOCONNECT|SENDQ <value>")
			return
		}
		b = *old
		value := strings.Join(args[2:], " ")
		switch strings.ToUpper(args[1]) {
		case "HOST":
			b.Host = value
			if strings.EqualFold(value, "OFF") {
				b.Host, b.Autoconnect = "", false
			} else if b.Port == 0 {
				b.Port = config.LinkPort
			}
		case "PORT", "SENDQ":
			n, err := strconv.Atoi(value)
			if err != nil || n <= 0 {
				say("%s isn't a number.", value)
				return
			}
			if strings.EqualFold(args[1], "PORT") {
				b.Port = n
			} else {
				b.SendQMB = n
			}
		case "FINGERPRINT":
			b.Fingerprint = value
		case "PASSWORD":
			b.Password = value
			if strings.EqualFold(value, "OFF") {
				b.Password = ""
			}
		case "AUTOCONNECT":
			on, ok := onOff(value)
			if !ok {
				say("AUTOCONNECT is ON or OFF.")
				return
			}
			b.Autoconnect = on
		default:
			say("Syntax: SERVER SET <name> HOST|PORT|FINGERPRINT|PASSWORD|AUTOCONNECT|SENDQ <value>")
			return
		}
	case "DEL":
		if old == nil {
			say("There is no link block for %s (SERVER LIST).", name)
			return
		}
		b = *old
	}
	if sub != "DEL" {
		if err := b.Check(s.cfg.Server.Name); err != nil {
			say("Not saved: %v", err)
			return
		}
	}
	fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		if sub == "DEL" {
			d.DelBlock("link.server", "name", b.Name)
			return nil
		}
		d.SetBlock("link.server", linkBlockKV(b))
		return nil
	})
	if err != nil {
		say("Not saved: %v", err)
		return
	}
	s.cfg.Link.Servers = fresh.Link.Servers
	s.linkRehash()
	what := sub + " " + b.Name
	if sub == "SET" {
		what += " " + strings.ToUpper(args[1])
	}
	s.audit(c, bot, "SERVER %s", what)
	s.sno('l', "%s changed the link blocks: SERVER %s", c.user.Nick, what)
	switch sub {
	case "ADD":
		say("Added the link block for %s. Saved to beeircd.conf.", b.Name)
	case "SET":
		say("Changed %s for %s. Saved to beeircd.conf.", strings.ToUpper(args[1]), b.Name)
	default:
		say("Removed the link block for %s. Saved to beeircd.conf.", b.Name)
	}
}

func linkBlockKV(b config.LinkServer) []config.KV {
	kv := []config.KV{{Key: "name", Value: config.Quote(b.Name)}}
	if b.Host != "" {
		kv = append(kv, config.KV{Key: "host", Value: config.Quote(b.Host)}, config.KV{Key: "port", Value: strconv.Itoa(b.Port)})
	}
	kv = append(kv, config.KV{Key: "fingerprint", Value: config.Quote(b.Fingerprint)})
	if b.Password != "" {
		kv = append(kv, config.KV{Key: "password", Value: config.Quote(b.Password)})
	}
	if b.Autoconnect {
		kv = append(kv, config.KV{Key: "autoconnect", Value: "true"})
	}
	if b.SendQMB != 0 && b.SendQMB != 20 {
		kv = append(kv, config.KV{Key: "sendq_mb", Value: strconv.Itoa(b.SendQMB)})
	}
	return kv
}

// ---- AdminServ on another server ----

// remoteAdminOK are the AdminServ commands /as server <name> may run
// elsewhere: live settings only (ports, restarts and link blocks need
// the shell there).
var remoteAdminOK = map[string]bool{"SHOW": true, "SET": true, "MOTD": true, "OPER": true, "CLASS": true,
	"HISTORY": true, "DIFF": true, "UNDO": true, "DNSBL": true, "STATUS": true}

// asServerOn is "/as server <name> <command ...>": run it on server name.
func (s *Server) asServerOn(c *Client, name string, args []string) {
	cmd := strings.ToUpper(argAt(args, 0))
	if cmd == "" {
		s.as(c, "Syntax: SERVER <name> STATUS | SERVER <name> <AdminServ command>")
		return
	}
	if !remoteAdminOK[cmd] {
		s.as(c, "%s can't be run on another server: ports, restarts and link blocks are changed there, in its shell.", cmd)
		return
	}
	if strings.EqualFold(name, s.cfg.Server.Name) {
		if cmd == "STATUS" {
			for _, line := range s.adminStatus() {
				s.as(c, "%s", line)
			}
			return
		}
		ac, ok := adminCommands()[cmd]
		if ok {
			ac.run(s, c, args[1:])
		}
		return
	}
	r := s.serverByName(name)
	switch {
	case r == nil || r.via == nil:
		s.as(c, "%s isn't linked.", name)
		return
	case !r.via.peer.Bee:
		s.as(c, "%s isn't a BeeIRCd server, so it has no AdminServ.", r.name)
		return
	}
	if cmd != "STATUS" && !c.can('a') {
		s.as(c, "You need oper flag a (admin) for that.")
		return
	}
	r.via.send(fmt.Sprintf(":%s BEEADMIN %s :%s", c.uid, r.sid, strings.Join(args, " ")))
	s.audit(c, s.adminServ, "SERVER %s %s", r.name, strings.Join(args, " "))
	s.as(c, "Sent to %s; its answer follows from there.", r.name)
}

// adminStatus is SERVER <name> STATUS here.
func (s *Server) adminStatus() []string {
	total, _, _ := s.net.PeopleCounts()
	lines := []string{
		fmt.Sprintf("%s: BeeIRCd %s, up %s, %d here, %d on the network", s.cfg.Server.Name, version.String(), durShort(time.Since(s.created)), s.localUsers(), total),
	}
	lines = append(lines, fmt.Sprintf("Role %s, outside admins %s, services %s", s.cfg.Link.Role, s.cfg.Link.OutsideAdmins, map[bool]string{true: "on", false: "off"}[s.cfg.Services.On()]))
	return append(lines, s.uplinkLines()...)
}

// remoteAdmin is BEEADMIN <sid> :<command> from an admin elsewhere.
func (s *Server) remoteAdmin(l *linkConn, m irc.Message) {
	if len(m.Params) < 2 || !l.peer.Bee {
		return
	}
	target, line := m.Params[0], m.Params[1]
	if target != s.cfg.Server.SID {
		if r := s.links.servers[target]; r != nil && r.via != l && r.via != nil && r.via.peer.Bee {
			r.via.send(m.String())
		}
		return
	}
	u := s.net.UserByUID(m.Source)
	if u == nil || !s.behind(l, uidServer(u.UID)) && !s.ours(u.UID) {
		return
	}
	local := s.ours(u.UID) // our own admin, sent round through the hub
	h := host{s}
	say := func(text string) { h.ServerNotice(u.UID, "["+s.cfg.Server.Name+" AdminServ] "+text) }
	args := strings.Fields(line)
	cmd := strings.ToUpper(argAt(args, 0))
	flags := h.OperFlags(u.UID)
	switch {
	case !remoteAdminOK[cmd]:
		say(cmd + " can't be run from another server.")
		return
	case strings.IndexByte(flags, 'a') < 0 && cmd != "STATUS":
		say("You need oper flag a (admin) for that.")
		return
	case strings.IndexByte(flags, 'a') < 0:
		say("STATUS is for admins (oper flag a).")
		return
	}
	if cmd == "STATUS" {
		for _, text := range s.adminStatus() {
			say(text)
		}
		return
	}
	if local {
		if c := s.clients[u.UID]; c != nil && c.user != nil {
			c.adminFrom = s.cfg.Server.Name
			s.log.Printf("AdminServ (via the hub) from %s: %s", u.Nick, line)
			adminCommands()[cmd].run(s, c, args[1:])
			c.adminFrom = ""
		}
		return
	}
	c := s.standIn(u.UID)
	if c == nil {
		return
	}
	if why := s.outsideRefusal(c); why != "" {
		c.capture = nil
		say(why)
		s.sno('a', "Refused outside AdminServ from %s (%s on %s): %s", u.Nick, orStr(u.Account, "no account"), u.Server, line)
		return
	}
	c.adminFrom = u.Server
	s.outsideNote(c, line)
	adminCommands()[cmd].run(s, c, args[1:])
	c.adminFrom = ""
	s.flushStandIn(c)
}

package server

// Live propagation. Every change goes through
// emit; after it is applied here, linkOut writes it for every other link.
// Lines from a link become the same events (emitFrom), so local delivery
// code doesn't change, and they travel on to the other links but never
// back. PRIVMSG/NOTICE/TAGMSG and numerics aren't events: they are routed
// to the server of their target.

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/state"
)

// linkOrigin is where the next emitted event came from: a link (it is
// not sent back there) and the source on that link's line; quiet events
// go to no link at all (the other servers make the same change
// themselves, like the quits of a split).
type linkOrigin struct {
	l     *linkConn
	src   string
	quiet bool
}

// emitFrom applies an event that arrived over l from src.
func (s *Server) emitFrom(l *linkConn, src string, ev state.Event) error {
	s.origin = &linkOrigin{l: l, src: src}
	return s.emit(ev)
}

// emitQuiet applies an event no link hears about.
func (s *Server) emitQuiet(ev state.Event) error {
	s.origin = &linkOrigin{quiet: true}
	return s.emit(ev)
}

// isUID reports whether x is a UID (9 characters, a SID first).
func isUID(x string) bool { return len(x) == 9 && link.ValidSID(x[:3]) }

// upLinks are the links that are up, except one.
func (s *Server) upLinks(except *linkConn) []*linkConn {
	var out []*linkConn
	for o := range s.links.conns {
		if o != except && o.up && !o.closed {
			out = append(out, o)
		}
	}
	return out
}

// linkOf is the link a user is reached through, nil for ours.
func (s *Server) linkOf(uid string) *linkConn {
	if r := s.links.servers[uidServer(uid)]; r != nil {
		return r.via
	}
	return nil
}

// beeLink reports whether uid is reached through a link to BeeIRCd.
func (s *Server) beeLink(uid string) bool {
	o := s.linkOf(uid)
	return o != nil && o.peer.Bee
}

// ---- out: events to links ----

// linkOut writes ev (already applied) for every link it should reach.
func (s *Server) linkOut(ev state.Event, org *linkOrigin) {
	if len(s.links.conns) == 0 || (org != nil && org.quiet) {
		return
	}
	var from *linkConn
	src := s.cfg.Server.SID
	if org != nil {
		from = org.l
		if isSID(org.src) {
			src = org.src
		}
	}
	if inv, ok := ev.(*state.Invite); ok {
		// Only the target's server needs it.
		if t := s.linkOf(inv.UID); t != nil && t != from && t.up && !t.closed {
			for _, line := range s.linkLines(t, ev, src, from) {
				t.send(line)
			}
		}
		return
	}
	for _, o := range s.upLinks(from) {
		for _, line := range s.linkLines(o, ev, src, from) {
			o.send(line)
		}
	}
}

func isSID(x string) bool { return len(x) == 3 && link.ValidSID(x) }

// ours reports whether uid is a user on this server.
// The services bots count as ours: their pseudo-server hangs off us.
func (s *Server) ours(uid string) bool {
	sid := uidServer(uid)
	if sid == s.cfg.Server.SID {
		return true
	}
	_, ssid, ok := s.cfg.ServicesServer()
	return ok && sid == ssid
}

// servicesInfo is the services pseudo-server, when there is one.
func (s *Server) servicesInfo() (link.ServerInfo, bool) {
	name, sid, ok := s.cfg.ServicesServer()
	// Not "synced" in the burst: its EOS follows the SASL announcement
	// (saslAnnounce), which is when UnrealIRCd looks for a SASL server.
	return link.ServerInfo{Name: name, SID: sid, Description: "BeeIRCd Services", Uplink: s.cfg.Server.SID, Hops: 1}, ok
}

// hopsOf is how far server sid is from us (1 = linked to us).
func (s *Server) hopsOf(sid string) int {
	if r := s.links.servers[sid]; r != nil {
		return r.hops
	}
	return 0
}

// srcOr is uid when it is a user, else the server source.
func srcOr(uid, server string) string {
	if uid != "" {
		return uid
	}
	return server
}

// linkLines writes one applied event for link o. src is the server it
// comes from (ours, or the one that sent it); from the link it came in on.
func (s *Server) linkLines(o *linkConn, ev state.Event, src string, from *linkConn) []string {
	cd := o.codecOf()
	switch e := ev.(type) {
	case *state.UserAdd:
		u := e.User
		sid := uidServer(u.UID)
		out := cd.User(s.linkUser(u, s.userHops(sid)), sid)
		if u.Away != "" {
			out = append(out, cd.Away(u.UID, u.Away))
		}
		return out
	case *state.UserQuit:
		if s.ours(e.UID) || from != nil {
			return cd.Encode(&link.Quit{UID: e.UID, Reason: e.Reason})
		}
		// A user elsewhere that we removed (services, a ban): a KILL.
		return []string{cd.Kill(s.cfg.Server.SID, e.UID, e.Reason)}
	case *state.NickChange:
		if !s.ours(e.UID) && from == nil {
			// We renamed someone elsewhere (services, a collision): their
			// server does it (SVSNICK) and tells everyone.
			return cd.Encode(&link.ForceNick{Source: s.cfg.Server.SID, UID: e.UID, Nick: e.Nick, TS: e.TS})
		}
		return cd.Encode(&link.Nick{UID: e.UID, Nick: e.Nick, TS: e.TS})
	case *state.Join:
		ch := s.net.Channel(e.Channel)
		if ch == nil || ch.Members[e.UID] == nil {
			return nil
		}
		lc := link.Channel{Name: ch.Name, TS: ch.TS, Args: map[byte]string{},
			Members: []link.Member{{UID: e.UID, Ranks: rankLetters(ch.Members[e.UID].Ranks)}}}
		if e.Created && !e.Burst {
			lc.Modes, lc.Args = s.channelModeArgs(ch)
		}
		return cd.Channel(lc, src)
	case *state.Part:
		return cd.Encode(&link.Part{UID: e.UID, Channel: e.Channel, Reason: e.Reason})
	case *state.Kick:
		return cd.Encode(&link.Kick{Source: srcOr(e.Source, src), Channel: e.Channel, UID: e.UID, Reason: e.Reason})
	case *state.Topic:
		return []string{cd.Topic(link.Topic{Channel: e.Channel, Text: e.Text, By: orStr(e.By, s.cfg.Server.Name), At: e.At.Unix()}, srcOr(e.Source, src))}
	case *state.ChannelMode:
		var items []link.ModeItem
		for _, c := range e.Changes {
			it := link.ModeItem{Add: c.Add, Mode: c.Mode, Arg: c.Arg}
			switch {
			case c.UID != "":
				it.Arg = c.UID
			case c.Mode == 'k' && !c.Add:
				it.Arg = orStr(c.Arg, "*")
			case !c.Add && c.Mode != 'b' && c.Mode != 'e' && c.Mode != 'I':
				it.Arg = "" // only lists and k need an argument to go off
			}
			items = append(items, it)
		}
		if len(items) == 0 {
			return nil
		}
		return cd.Encode(&link.Mode{Source: srcOr(e.Source, src), Channel: e.Channel, Items: items})
	case *state.UserMode:
		m := modeString(e.Changes)
		if m == "" {
			return nil
		}
		source := s.cfg.Server.SID
		if s.ours(e.UID) || from != nil && uidServer(e.UID) == src {
			source = e.UID // their own change: UMODE2
		} else if from != nil {
			source = src
		}
		return cd.Encode(&link.UMode{Source: source, UID: e.UID, Modes: m})
	case *state.Away:
		return []string{cd.Away(e.UID, e.Message)}
	case *state.Login:
		return cd.Encode(&link.Login{Source: src, UID: e.UID, Account: e.Account})
	case *state.HostChange:
		u := s.net.UserByUID(e.UID)
		if u == nil {
			return nil
		}
		source := src
		if s.ours(e.UID) && from == nil {
			source = e.UID
		}
		out := cd.Encode(&link.Host{Source: source, UID: e.UID, Host: u.Host})
		if e.Ident != "" {
			out = append(out, cd.Encode(&link.Ident{Source: src, UID: e.UID, Ident: u.Ident})...)
		}
		return out
	case *state.RealnameChange:
		source := src
		if s.ours(e.UID) && from == nil {
			source = e.UID
		}
		return cd.Encode(&link.Realname{Source: source, UID: e.UID, Realname: e.Realname})
	case *state.Invite:
		if e.Remove {
			if !o.peer.Bee {
				return nil // UNINVITE is ours and InspIRCd's; nothing to say to UnrealIRCd
			}
			return []string{":" + srcOr(e.Source, src) + " UNINVITE " + e.UID + " " + e.Channel}
		}
		return cd.Encode(&link.Invite{Source: srcOr(e.Source, src), UID: e.UID, Channel: e.Channel})
	}
	return nil // ChannelTS, Reveal: each server works those out itself
}

// channelModeArgs are ch's non-list modes and their arguments, for SJOIN.
func (s *Server) channelModeArgs(ch *state.Channel) (string, map[byte]string) {
	args := map[byte]string{}
	modes := link.SortedModes(ch.Modes)
	for i := 0; i < len(modes); i++ {
		switch m := modes[i]; {
		case m == 'k':
			args[m] = ch.Key
		case m == 'l':
			args[m] = strconv.Itoa(ch.Limit)
		case state.IsParamMode(m):
			args[m] = ch.Param(m)
		}
	}
	return modes, args
}

// modeString writes user mode changes as "+x-i".
func modeString(chg []state.ModeChange) string {
	var b strings.Builder
	sign := byte(0)
	for _, c := range chg {
		s := byte('-')
		if c.Add {
			s = '+'
		}
		if s != sign {
			b.WriteByte(s)
			sign = s
		}
		b.WriteByte(c.Mode)
	}
	return b.String()
}

// ---- in: live lines from a link ----

// userBehind is the user uid (or nick) when it is reached through l.
func (s *Server) userBehind(l *linkConn, x string) *state.User {
	u := s.userByUIDOrNick(x)
	if u == nil || s.linkOf(u.UID) != l {
		return nil
	}
	return u
}

// userByUIDOrNick finds a user by UID, else by nick.
func (s *Server) userByUIDOrNick(x string) *state.User {
	if isUID(x) {
		if u := s.net.UserByUID(x); u != nil {
			return u
		}
	}
	return s.net.UserByNick(x)
}

// sourceName is how a link source (SID or UID) shows to people: a server
// name or a nick.
func (s *Server) sourceName(src string) string {
	if r := s.links.servers[src]; r != nil {
		return r.name
	}
	if u := s.net.UserByUID(src); u != nil {
		return u.Nick
	}
	return s.cfg.Server.Name
}

// linkLive handles a live change from l; false when it isn't one.
func (s *Server) linkLive(l *linkConn, m irc.Message, item any) bool {
	switch it := item.(type) {
	case *link.Nick:
		s.remoteNick(l, m.Source, it)
	case *link.Quit:
		if u := s.userBehind(l, it.UID); u != nil {
			s.snoRemoteQuit(u, it.Reason)
			s.emitFrom(l, m.Source, &state.UserQuit{UID: u.UID, Reason: it.Reason})
		}
	case *link.Part:
		if u := s.userBehind(l, it.UID); u != nil {
			for _, name := range strings.Split(it.Channel, ",") {
				if ch := s.net.Channel(name); ch != nil && ch.Members[u.UID] != nil {
					s.emitFrom(l, m.Source, &state.Part{UID: u.UID, Channel: ch.Name, Reason: it.Reason})
				}
			}
		}
	case *link.Kick:
		t, ch := s.userByUIDOrNick(it.UID), s.net.Channel(it.Channel)
		if t != nil && ch != nil && ch.Members[t.UID] != nil {
			s.emitFrom(l, m.Source, &state.Kick{Source: s.userSource(it.Source), UID: t.UID, Channel: ch.Name, Reason: it.Reason})
		}
	case *link.Mode:
		s.remoteMode(l, it)
	case *link.UMode:
		s.remoteUMode(l, it)
	case *link.Login:
		if u := s.userByUIDOrNick(it.UID); u == nil {
			s.remoteLogin(l, m.String(), it.Target, it.UID, it.Account)
		} else if u.Account != it.Account {
			s.emitFrom(l, m.Source, &state.Login{UID: u.UID, Account: it.Account})
		}
	case *link.Host:
		if u := s.userByUIDOrNick(it.UID); u != nil && it.Host != "" && u.Host != it.Host {
			s.emitFrom(l, m.Source, &state.HostChange{UID: u.UID, Host: it.Host})
		}
	case *link.Ident:
		if u := s.userByUIDOrNick(it.UID); u != nil && it.Ident != "" && u.Ident != it.Ident {
			s.emitFrom(l, m.Source, &state.HostChange{UID: u.UID, Host: u.Host, Ident: it.Ident})
		}
	case *link.Realname:
		if u := s.userByUIDOrNick(it.UID); u != nil && u.Realname != it.Realname {
			s.emitFrom(l, m.Source, &state.RealnameChange{UID: u.UID, Realname: it.Realname})
		}
	case *link.Invite:
		t := s.userByUIDOrNick(it.UID)
		switch {
		case t == nil:
		case s.ours(t.UID):
			s.emitFrom(l, m.Source, &state.Invite{Source: s.userSource(it.Source), UID: t.UID, Channel: it.Channel})
		default:
			if o := s.linkOf(t.UID); o != nil && o != l {
				o.send(m.String()) // on towards the target
			}
		}
	case *link.ForceNick:
		s.remoteForceNick(l, m, it)
	case *link.Message:
		s.remoteMessage(l, m, it)
	case *link.Numeric:
		s.remoteNumeric(l, m, it)
	case *link.Ban:
		s.remoteBan(l, m, it)
	case *link.SpamFilter:
		s.remoteSpam(l, m, it)
	case *link.Bee:
		s.remoteBee(l, it)
	default:
		return false
	}
	return true
}

// userSource is src when it is a user on the network, else "" (a server).
func (s *Server) userSource(src string) string {
	if s.net.UserByUID(src) != nil {
		return src
	}
	return ""
}

// remoteNick is a nick change of a user behind l. A clash with someone
// else is settled like a burst collision (L5 or UnrealIRCd's rule).
func (s *Server) remoteNick(l *linkConn, src string, n *link.Nick) {
	u := s.userBehind(l, n.UID)
	if u == nil || u.Nick == n.Nick {
		return
	}
	nick := n.Nick
	if !irc.ValidNick(nick, 64) && nick != u.UID {
		l.send(l.codecOf().Kill(s.cfg.Server.SID, u.UID, "Bad nickname"))
		s.emitQuiet(&state.UserQuit{UID: u.UID, Reason: "Killed (" + s.cfg.Server.Name + " (Bad nickname))"})
		s.linkBroadcastKill(l, s.cfg.Server.SID, u.UID, "Bad nickname")
		return
	}
	if ex := s.net.UserByNick(nick); ex != nil && ex != u {
		in := &link.User{UID: u.UID, Nick: nick, NickTS: n.TS, Ident: u.TrueIdent(), RealHost: u.RealHost, Account: u.Account}
		keep, ok := s.collide(l, ex, in, u.Server)
		if !ok {
			// They lost under UnrealIRCd's rule: l got a KILL; the rest of
			// the network hears it too.
			s.emitQuiet(&state.UserQuit{UID: u.UID, Reason: "Killed (" + s.cfg.Server.Name + " (Nick collision))"})
			s.linkBroadcastKill(l, s.cfg.Server.SID, u.UID, "Nick collision")
			return
		}
		if !keep {
			nick = u.UID
		}
	}
	ts := n.TS
	if ts == 0 {
		ts = time.Now().Unix()
	}
	s.emitFrom(l, src, &state.NickChange{UID: u.UID, Nick: nick, TS: ts})
}

// remoteGlobops is oper chat from elsewhere (":uid GLOBOPS :text" from an
// oper, or from a server with the whole line "From nick: text"): the opers
// here with the G letter get "*** GLOBOPS: From <nick>: <text>", and the
// other links get it on.
func (s *Server) remoteGlobops(l *linkConn, m irc.Message) {
	if len(m.Params) == 0 || m.Params[len(m.Params)-1] == "" {
		return
	}
	text := m.Params[len(m.Params)-1]
	_, u, ok := s.linkSource(l, m.Source)
	if !ok {
		return
	}
	if u != nil {
		if !u.Modes['o'] {
			return
		}
		text = "From " + u.Nick + ": " + text
	}
	s.sno('G', "%s", text)
	for _, o := range s.upLinks(l) {
		if u == nil && !o.peer.Bee && o.bridge == nil {
			o.send(s.unrealGlobops(m.Source, text))
			continue
		}
		o.send(m.String())
	}
}

// unrealGlobops is a server's GLOBOPS "From nick: text" the way UnrealIRCd
// sends one: from the person (":uid GLOBOPS :text", shown there as "from
// nick: text") when nick is someone known, else ":sid SENDUMODE o :from
// nick: text"; a line without a nick goes as it is.
func (s *Server) unrealGlobops(src, text string) string {
	rest, ok := strings.CutPrefix(text, "From ")
	nick, msg, ok2 := strings.Cut(rest, ": ")
	if !ok || !ok2 || nick == "" || strings.ContainsAny(nick, " ") {
		return irc.Message{Source: src, Command: "GLOBOPS", Params: []string{text}, Trailing: true}.String()
	}
	if u := s.net.UserByNick(nick); u != nil {
		return irc.Message{Source: u.UID, Command: "GLOBOPS", Params: []string{msg}, Trailing: true}.String()
	}
	return irc.Message{Source: src, Command: "SENDUMODE", Params: []string{"o", "from " + nick + ": " + msg}, Trailing: true}.String()
}

// remoteSendUmode is UnrealIRCd's ":sid SENDUMODE o :from nick: text", how
// a GLOBOPS crosses its links. Only that form, from an oper (or a server or
// services bot) behind l, is oper chat; every other SENDUMODE is left alone.
func (s *Server) remoteSendUmode(l *linkConn, m irc.Message) {
	if l.peer.Bee || l.bridge != nil || len(m.Params) != 2 || strings.TrimPrefix(m.Params[0], "+") != "o" {
		return
	}
	rest, ok := strings.CutPrefix(m.Params[1], "from ")
	if !ok {
		return
	}
	name, text, ok := strings.Cut(rest, ": ")
	if !ok || name == "" || text == "" || strings.ContainsAny(name, " ") {
		return
	}
	if srv, u, ok := s.linkSource(l, name); ok && (srv != nil || u != nil) {
		if u != nil && u.Modes['o'] {
			s.remoteGlobops(l, irc.Message{Source: u.UID, Command: "GLOBOPS", Params: []string{text}, Trailing: true})
			return
		}
		if u == nil || u.Service {
			s.remoteGlobops(l, irc.Message{Source: uidServer(m.Source), Command: "GLOBOPS", Params: []string{"From " + name + ": " + text}, Trailing: true})
		}
	}
}

// linkBroadcastKill tells every link but one that uid was killed.
func (s *Server) linkBroadcastKill(except *linkConn, src, uid, reason string) {
	for _, o := range s.upLinks(except) {
		o.send(o.codecOf().Kill(src, uid, reason))
	}
}

// remoteForceNick is SVSNICK: services rename one of our users.
func (s *Server) remoteForceNick(l *linkConn, m irc.Message, f *link.ForceNick) {
	u := s.userByUIDOrNick(f.UID)
	switch {
	case u == nil || u.Nick == f.Nick:
	case !s.ours(u.UID):
		if o := s.linkOf(u.UID); o != nil && o != l {
			o.send(m.String())
		}
	case !irc.ValidNick(f.Nick, s.cfg.Limits.NickLen) && f.Nick != u.UID:
	case s.net.UserByNick(f.Nick) != nil && !irc.EqualFold(f.Nick, u.Nick):
	default:
		s.emit(&state.NickChange{UID: u.UID, Nick: f.Nick, TS: time.Now().Unix()})
	}
}

// remoteMode is a channel MODE from l.
func (s *Server) remoteMode(l *linkConn, m *link.Mode) {
	ch := s.net.Channel(m.Channel)
	if ch == nil || len(m.Items) == 0 {
		return
	}
	var chg []state.ModeChange
	for _, it := range m.Items {
		c := state.ModeChange{Add: it.Add, Mode: it.Mode, Arg: it.Arg}
		switch {
		case state.RankForMode(it.Mode) != 0 || strings.IndexByte("qaohv", it.Mode) >= 0:
			t := s.userByUIDOrNick(it.Arg)
			if t == nil || ch.Members[t.UID] == nil {
				continue
			}
			r := s.supportedRank(it.Mode)
			mode := byte(0)
			for _, ri := range state.Ranks {
				if ri.Rank == r {
					mode = ri.Mode
				}
			}
			if mode == 0 {
				continue
			}
			c.Mode, c.UID, c.Arg = mode, t.UID, t.Nick
		case it.Mode == 'b' || it.Mode == 'e' || it.Mode == 'I':
			if it.Arg == "" {
				continue
			}
		case !chanModeKnown(it.Mode):
			s.ignoreOnce(l, "cmode:"+string(it.Mode), "channel mode %c from %s is not one we have; skipped", it.Mode, l.peer.Name)
			continue
		case it.Mode == 'k' && !it.Add:
			c.Arg = ch.Key
		case !it.Add:
			c.Arg = ""
		}
		chg = append(chg, c)
	}
	if len(chg) == 0 {
		return
	}
	by := s.sourceName(m.Source)
	if u := s.net.UserByUID(m.Source); u != nil {
		by = u.Prefix()
	}
	s.emitFrom(l, m.Source, &state.ChannelMode{Source: s.userSource(m.Source), Channel: ch.Name, By: by, At: time.Now(), Changes: chg})
}

// remoteUMode is UMODE2/SVS2MODE/MODE on a user. A user's +x shows the
// cloak their server gave them (the UID line), -x their real host.
func (s *Server) remoteUMode(l *linkConn, m *link.UMode) {
	u := s.userByUIDOrNick(m.UID)
	if u == nil {
		return
	}
	if m.Login != nil && u.Account != m.Login.Account {
		s.emitFrom(l, m.Source, &state.Login{UID: u.UID, Account: m.Login.Account})
	}
	if strings.Trim(m.Modes, "+-") == "" {
		return
	}
	if s.ours(u.UID) {
		// Services elsewhere change one of ours (SVS2MODE +r, -o ...).
		s.svsMode(u, m.Modes)
		return
	}
	if s.linkOf(u.UID) != l && !isSID(m.Source) {
		return
	}
	var chg []state.ModeChange
	add := true
	for i := 0; i < len(m.Modes); i++ {
		switch c := m.Modes[i]; {
		case c == '+':
			add = true
		case c == '-':
			add = false
		case strings.IndexByte(userModes, c) >= 0:
			chg = append(chg, state.ModeChange{Add: add, Mode: c})
		}
	}
	if len(chg) == 0 {
		return
	}
	hadX := u.Modes['x']
	s.emitFrom(l, m.Source, &state.UserMode{UID: u.UID, Changes: chg})
	switch {
	case !hadX && u.Modes['x'] && u.Cloak != "" && u.Host == u.RealHost:
		s.emitQuiet(&state.HostChange{UID: u.UID, Host: u.Cloak})
	case hadX && !u.Modes['x'] && u.Host == u.Cloak:
		s.emitQuiet(&state.HostChange{UID: u.UID, Host: u.RealHost})
	}
}

// svsMode applies a mode change another server's services make to one
// of our users; the result travels on as UMODE2 from the user.
func (s *Server) svsMode(u *state.User, modes string) {
	var chg []state.ModeChange
	add := true
	for i := 0; i < len(modes); i++ {
		switch c := modes[i]; {
		case c == '+':
			add = true
		case c == '-':
			add = false
		case c == 'o' && add, c == 'z':
			// Nobody becomes an oper here from elsewhere; +z is TLS.
		case strings.IndexByte(userModes, c) >= 0:
			chg = append(chg, state.ModeChange{Add: add, Mode: c})
		}
	}
	if len(chg) > 0 {
		s.emit(&state.UserMode{UID: u.UID, Changes: chg})
	}
}

// ---- messages ----

// routeChannel sends a channel message on to every link with members of
// ch, except one. status is a prefix like "@" or "".
func (s *Server) routeChannel(except *linkConn, src string, ch *state.Channel, status, verb, text string, tags map[string]string) {
	if len(s.links.conns) == 0 {
		return
	}
	want := map[*linkConn]bool{}
	for uid := range ch.Members {
		if o := s.linkOf(uid); o != nil && o != except && o.up && !o.closed {
			want[o] = true
		}
	}
	for o := range want {
		for _, line := range o.codecOf().Encode(&link.Message{Source: src, Verb: verb, Target: status + ch.Name, Text: text, Tags: tags}) {
			o.send(line)
		}
	}
}

// routeUser sends a private message to t on another server.
func (s *Server) routeUser(src string, t *state.User, verb, text string, tags map[string]string) bool {
	o := s.linkOf(t.UID)
	if o == nil || !o.up || o.closed {
		return false
	}
	for _, line := range o.codecOf().Encode(&link.Message{Source: src, Verb: verb, Target: t.UID, Text: text, Tags: tags}) {
		o.send(line)
	}
	return true
}

// linkTags are the tags a message carries over a link: the client-only
// ones and its msgid.
func linkTags(tags map[string]string, msgid string) map[string]string {
	out := map[string]string{}
	for k, v := range tags {
		out[k] = v
	}
	if msgid != "" {
		out["msgid"] = msgid
	}
	return out
}

// remoteMessage delivers PRIVMSG/NOTICE/TAGMSG from l to people here and
// sends it on to other links that need it.
func (s *Server) remoteMessage(l *linkConn, raw irc.Message, m *link.Message) {
	from := s.net.UserByUID(m.Source)
	if from == nil && s.links.servers[m.Source] == nil {
		if u := s.net.UserByNick(m.Source); u != nil {
			from = u
		}
	}
	if from == nil && !isSID(m.Source) && s.serverByName(m.Source) == nil {
		return
	}
	if from != nil && m.Source != from.UID {
		// UnrealIRCd may name the sender by nick on channel messages; links
		// further on (InspIRCd) only take a UID, so pass it on as one.
		m.Source, raw.Source = from.UID, from.UID
	}
	msgid := raw.Tags["msgid"]
	if msgid == "" {
		msgid = s.newMsgID()
	}
	tags := clientTags(raw.Tags)
	build := func(to string) *outMsg {
		params := []string{to}
		if m.Verb != "TAGMSG" {
			params = append(params, m.Text)
		}
		var o *outMsg
		if from != nil {
			o = s.out(from, m.Verb, params...)
		} else {
			o = s.outFrom("", m.Verb, params...)
			o.msg.Source = s.sourceName(m.Source)
		}
		o.msg.Trailing = m.Verb != "TAGMSG"
		o.tags, o.msgid = tags, msgid
		if m.Verb == "TAGMSG" {
			o.needCap = "message-tags"
		}
		return o
	}
	target := m.Target
	switch {
	case strings.HasPrefix(target, "$"):
		// $mask: a global notice to everyone on matching servers.
		if irc.Match(target[1:], s.cfg.Server.Name) {
			o := build(target)
			for _, c := range s.clients {
				if c.user != nil {
					c.deliver(o)
				}
			}
		}
		for _, o := range s.upLinks(l) {
			o.send(raw.String())
		}
		return
	}
	status, name := "", target
	if len(name) > 1 && name[0] != '#' {
		if i := strings.IndexByte(name, '#'); i > 0 {
			status, name = name[:i], name[i:]
		}
	}
	if irc.IsChannel(name) {
		ch := s.net.Channel(name)
		if ch == nil {
			return
		}
		var min state.Rank
		if status != "" {
			min = state.RankForPrefix(status[len(status)-1])
		}
		o := build(status + ch.Name)
		for _, mem := range ch.Members {
			if !s.ours(mem.User.UID) || mem.User == from || mem.User.HasMode('d') {
				continue
			}
			if min != 0 && !mem.AtLeast(min) {
				continue
			}
			s.deliverTo(mem.User, o)
		}
		if status == "" && m.Verb != "TAGMSG" {
			s.recordHistory(ch, o)
			s.noteMsg(msgid, from, ch.Name)
		}
		if status == "" && m.Verb == "PRIVMSG" && from != nil {
			s.noteTalk(ch, from.UID)                // Hive Panel Spotlight
			s.svc.ChannelText(from.UID, ch, m.Text) // BotServ kickers for people on other servers
		}
		s.routeChannel(l, m.Source, ch, status, m.Verb, m.Text, linkTags(tags, msgid))
		return
	}
	t := s.userByUIDOrNick(name)
	if t == nil {
		return
	}
	if !s.ours(t.UID) {
		if o := s.linkOf(t.UID); o != nil && o != l && !s.farCallerBlocked(t, from, m.Verb == "PRIVMSG") {
			s.routeUser(m.Source, t, m.Verb, m.Text, linkTags(tags, msgid))
		}
		return
	}
	if from != nil && s.silenced(t, from) {
		return
	}
	if s.callerBlocked(t, from, m.Verb == "PRIVMSG") {
		return
	}
	if file, ok := dccFile(m.Text); ok && m.Verb != "TAGMSG" && s.dccSoftBlocked(from, t, file) {
		return
	}
	if s.svc.IsBot(t) {
		if m.Verb == "PRIVMSG" && from != nil {
			s.svc.Message(from.UID, t, m.Text)
		}
		return
	}
	if m.Verb != "TAGMSG" {
		s.noteMsg(msgid, from, t.Nick)
	}
	s.deliverTo(t, build(t.Nick))
}

// remoteNumeric is a numeric reply for someone here (or further on).
func (s *Server) remoteNumeric(l *linkConn, raw irc.Message, n *link.Numeric) {
	t := s.userByUIDOrNick(n.Params[0])
	if t == nil {
		return
	}
	if !s.ours(t.UID) {
		if o := s.linkOf(t.UID); o != nil && o != l {
			o.send(raw.String())
		}
		return
	}
	c := s.clientOf(t)
	if c == nil {
		return
	}
	p := append([]string{c.target()}, n.Params[1:]...)
	c.send(irc.Message{Source: s.sourceName(n.Source), Command: n.Code, Params: p, Trailing: len(p) > 1}.String())
}

// ---- to users elsewhere (services on the hub, KILL) ----

// sendRemote writes item for the link behind uid; false when uid is here
// or nowhere.
func (s *Server) sendRemote(uid string, item any) bool {
	o := s.linkOf(uid)
	if o == nil || !o.up || o.closed {
		return false
	}
	for _, line := range o.codecOf().Encode(item) {
		o.send(line)
	}
	return true
}

// killRemote removes a user on another server: KILL to every link.
func (s *Server) killRemote(u *state.User, by, reason string) {
	reason = unwrapKill(reason)
	src := s.cfg.Server.SID
	if v := s.net.UserByNick(by); v != nil {
		src = v.UID
	}
	s.sno('K', "Remote kill by %s: %s (%s)", by, snoRealMask(u), reason)
	s.linkBroadcastKill(nil, src, u.UID, reason)
	shown := fmt.Sprintf("Killed (%s (%s))", s.killedBy(by), reason)
	s.snoRemoteQuit(u, shown)
	s.emitQuiet(&state.UserQuit{UID: u.UID, Reason: shown})
}

package server

// SASL over server links, in UnrealIRCd 6's own
// format (src/modules/sasl.c), so a BeeIRCd leaf can log people in with
// the services on a BeeIRCd hub or with Anope, and a BeeIRCd services
// server answers UnrealIRCd leaves.
//
// The services server says it takes SASL with
//   :<sid> MD client <its name> saslmechlist :PLAIN,EXTERNAL
// A server with services off sends its client's AUTHENTICATE there:
//   :<us> SASL <services> <uid> H <host> <ip> <P|S>     (once)
//   :<us> SASL <services> <uid> S <mech> [certfp]       (the mechanism)
//   :<us> SASL <services> <uid> C <base64>              (each line)
//   :<us> SASL <services> <uid> D A                     (abort)
// and services answer with C (a challenge), M (mechanisms), D S / D F,
// and SVSLOGIN <server> <uid> <account> before D S.

import (
	"bytes"
	"encoding/base64"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/store"
)

// saslMechList is what our services accept.
const saslMechList = "PLAIN,EXTERNAL"

// saslWait is how long a client waits for services over a link.
const saslWait = 30 * time.Second

// saslSession is one login a services server runs for a client on
// another server.
type saslSession struct {
	from         *linkConn
	server       string // the client's server (name), where answers go
	host, ip     string
	mech, certfp string
	buf          strings.Builder
	busy         bool
	gone         bool
}

// saslAnnounce tells l that our services take SASL.
func (s *Server) saslAnnounce(l *linkConn) {
	if si, ok := s.servicesInfo(); ok {
		l.send(":" + si.SID + " MD client " + si.Name + " saslmechlist :" + saslMechList)
		l.send(":" + si.SID + " EOS")
	}
}

// linkMD reads the MD lines we use: which server takes SASL.
func (s *Server) linkMD(l *linkConn, m irc.Message) {
	if len(m.Params) < 3 || m.Params[0] != "client" {
		return
	}
	switch m.Params[2] {
	case "operclass", "bee-operflags", "bee-operlook":
		s.remoteOperMD(l, m)
		return
	case "saslmechlist":
	default:
		return
	}
	r := s.serverByName(m.Params[1])
	if r == nil {
		r = s.links.servers[m.Params[1]] // UnrealIRCd names it by SID in a burst
	}
	if r == nil || r.via != l {
		return
	}
	mechs := ""
	if len(m.Params) > 3 {
		mechs = m.Params[3]
	}
	if mechs == "" {
		if strings.EqualFold(s.links.saslServer, r.name) {
			s.links.saslServer, s.links.saslMechs = "", ""
		}
	} else {
		s.links.saslServer, s.links.saslMechs = r.name, mechs
	}
	s.linkBroadcast(l, m.String())
}

// saslTarget is the server our clients log in with, "" when none is
// linked.
func (s *Server) saslTarget() string {
	if t := s.links.saslServer; t != "" && s.serverByName(t) != nil {
		return t
	}
	return ""
}

// saslRelay is AUTHENTICATE on a server with services off: the lines go
// to the services server and its answers come back in linkSASL.
func (s *Server) saslRelay(c *Client, arg string) {
	target := s.saslTarget()
	if target == "" {
		c.resetSASL()
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed: services are unavailable right now")
		return
	}
	o := s.serverByName(target).via
	send := func(mode, data string) {
		o.send(":" + s.cfg.Server.SID + " SASL " + target + " " + c.uid + " " + mode + " " + data)
	}
	if arg == "*" {
		if c.saslMech != "" {
			send("D", "A")
		}
		c.resetSASL()
		s.reply(c, irc.ErrSaslAborted, "SASL authentication aborted")
		return
	}
	if c.saslMech == "" {
		c.saslMech = strings.ToUpper(arg)
		secure := "P"
		if c.tls {
			secure = "S"
		}
		send("H", c.host+" "+irc.DisplayIP(c.ip)+" "+secure)
		mech := c.saslMech
		if c.certfp != "" {
			mech += " " + c.certfp
		}
		send("S", mech)
		c.saslSeq++
		seq := c.saslSeq
		time.AfterFunc(saslWait, func() {
			s.post(func() {
				if !c.closed && c.saslMech != "" && c.saslSeq == seq {
					send("D", "A")
					c.resetSASL()
					s.reply(c, irc.ErrSaslFail, "SASL authentication failed: services did not answer")
				}
			})
		})
		return
	}
	if len(arg) > saslChunk {
		send("D", "A")
		c.resetSASL()
		s.reply(c, irc.ErrSaslTooLong, "SASL message too long")
		return
	}
	send("C", arg)
}

// linkSASL is a SASL line from l: for our services, for one of our
// clients, or passing through.
func (s *Server) linkSASL(l *linkConn, m irc.Message) {
	if len(m.Params) < 4 {
		return
	}
	target, uid, mode, data := m.Params[0], m.Params[1], m.Params[2], m.Params[3]
	si, svcOK := s.servicesInfo()
	switch {
	case svcOK && (strings.EqualFold(target, si.Name) || target == si.SID),
		!svcOK && !s.svc.Off() && (strings.EqualFold(target, s.cfg.Server.Name) || target == s.cfg.Server.SID):
		s.saslServe(l, m.Source, uid, mode, data, m.Params[4:])
	case strings.EqualFold(target, s.cfg.Server.Name) || target == s.cfg.Server.SID || s.ours(uid):
		s.saslAnswer(uid, mode, data)
	default:
		if r := s.serverByName(target); r != nil && r.via != l {
			r.via.send(m.String())
		} else if r := s.links.servers[target]; r != nil && r.via != l {
			r.via.send(m.String())
		}
	}
}

// saslAnswer passes the services server's answer to our client.
func (s *Server) saslAnswer(uid, mode, data string) {
	c := s.clients[uid]
	if c == nil || c.closed || c.saslMech == "" {
		return
	}
	if s.authRelayAnswer(c, mode, data) {
		return
	}
	switch mode {
	case "C":
		c.send("AUTHENTICATE " + data)
	case "M":
		s.reply(c, irc.RplSaslMechs, data, "are available SASL mechanisms")
	case "D":
		c.resetSASL()
		switch data {
		case "S":
			s.reply(c, irc.RplSaslSuccess, "SASL authentication successful")
		case "A":
			s.reply(c, irc.ErrSaslAborted, "SASL authentication aborted")
		default:
			s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
		}
		s.tryRegister(c)
	}
}

// remoteLogin is SVSLOGIN for someone not on the network yet: one of our
// clients logging in during connect, or one further along.
func (s *Server) remoteLogin(l *linkConn, line string, target, uid, account string) {
	if c := s.clients[uid]; c != nil && !c.registered {
		if account == "" {
			c.saslAccount = nil
			return
		}
		c.saslAccount = &store.Account{Name: account}
		mask := c.target() + "!" + orStr(c.ident, "*") + "@" + c.host
		s.reply(c, irc.RplLoggedIn, mask, account, "You are now logged in as "+account)
		return
	}
	if r := s.serverByName(target); r != nil && r.via != l {
		r.via.send(line)
	} else if r := s.links.servers[target]; r != nil && r.via != l {
		r.via.send(line)
	}
}

// saslServe runs a login for a client on another server (our services).
func (s *Server) saslServe(l *linkConn, from, uid, mode, data string, extra []string) {
	if s.links.sasl == nil {
		s.links.sasl = map[string]*saslSession{}
	}
	ss := s.links.sasl[uid]
	src := s.cfg.Server.SID
	if si, ok := s.servicesInfo(); ok {
		src = si.SID
	}
	server := from
	if r := s.links.servers[from]; r != nil {
		server = r.name
	}
	reply := func(mode, data string) { l.send(":" + src + " SASL " + server + " " + uid + " " + mode + " " + data) }
	done := func(ok bool) {
		if ss != nil {
			ss.gone = true
		}
		delete(s.links.sasl, uid)
		if ok {
			reply("D", "S")
		} else {
			reply("D", "F")
		}
	}
	switch mode {
	case "H":
		ss = &saslSession{from: l, server: server}
		if len(extra) > 0 {
			ss.host, ss.ip = data, extra[0]
		}
		s.links.sasl[uid] = ss
		return
	case "S":
		if ss == nil {
			ss = &saslSession{from: l, server: server}
			s.links.sasl[uid] = ss
		}
		ss.mech = strings.ToUpper(data)
		if len(extra) > 0 {
			ss.certfp = extra[0]
		}
		if ss.mech != "PLAIN" && ss.mech != "EXTERNAL" {
			reply("M", saslMechList)
			done(false)
			return
		}
		reply("C", "+")
		return
	case "D":
		if ss != nil {
			ss.gone = true
		}
		delete(s.links.sasl, uid)
		return
	case "C":
	default:
		return
	}
	if ss == nil || ss.mech == "" || ss.busy {
		done(false)
		return
	}
	if data != "+" {
		ss.buf.WriteString(data)
	}
	if ss.buf.Len() > saslMax {
		done(false)
		return
	}
	if len(data) == saslChunk {
		return // more is coming
	}
	raw, err := base64.StdEncoding.DecodeString(ss.buf.String())
	ss.buf.Reset()
	who := ss.host + " (" + ss.ip + ") on " + server
	login := func(a *store.Account) {
		if u := s.net.UserByUID(uid); u != nil {
			s.svc.Login(uid, a) // on the network already: a normal login
		} else {
			l.send(":" + src + " SVSLOGIN " + server + " " + uid + " " + a.Name)
		}
		done(true)
	}
	if ss.mech == "EXTERNAL" {
		authz := string(raw)
		a := s.store.AccountByCert(ss.certfp)
		switch {
		case err != nil || ss.certfp == "":
			done(false)
		case a == nil || authz != "" && !irc.EqualFold(authz, a.Name) || a.Suspended(time.Now()):
			s.svc.LogSASLExternal(who, "", ss.certfp, false)
			done(false)
		default:
			s.svc.LogSASLExternal(who, a.Name, ss.certfp, true)
			login(a)
		}
		return
	}
	parts := bytes.Split(raw, []byte{0})
	if err != nil || len(parts) != 3 || len(parts[1]) == 0 {
		done(false)
		return
	}
	authz, authc, pw := string(parts[0]), string(parts[1]), string(parts[2])
	if authz != "" && !irc.EqualFold(authz, authc) {
		done(false)
		return
	}
	a, err := s.store.AccountByNick(authc)
	if err == nil && a == nil && s.svc.OutsideCreates(authc) {
		s.svc.OutsideLogin(&ss.busy, func() bool { return ss.gone || l.closed }, authc, ss.ip, pw, func(made *store.Account, r services.PwResult) {
			if ss.gone || l.closed {
				return
			}
			if r == services.PwOK {
				login(made)
				return
			}
			done(false)
		})
		return
	}
	if err != nil || a == nil || a.Suspended(time.Now()) {
		done(false)
		return
	}
	s.svc.CheckLogin(&ss.busy, func() bool { return ss.gone || l.closed }, a, ss.ip, pw, func(r services.PwResult) {
		if ss.gone || l.closed {
			return
		}
		if r == services.PwOK {
			login(a)
			return
		}
		done(false)
	})
}

package server

// Services over links besides SASL
// (link_sasl.go): SVSJOIN/SVSPART both ways.

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/state"
)

// svcSource is the source for lines our services send: their
// pseudo-server, or this server.
func (s *Server) svcSource() string {
	if si, ok := s.servicesInfo(); ok {
		return si.SID
	}
	return s.cfg.Server.SID
}

// svsJoinRemote asks the server of a user elsewhere to join them.
func (s *Server) svsJoinRemote(uid, channel string) {
	if o := s.linkOf(uid); o != nil {
		o.send(":" + s.svcSource() + " SVSJOIN " + uid + " " + channel)
	}
}

// remoteSvsJoin is SVSJOIN: join our user (no bans or keys checked, as
// on UnrealIRCd), or pass it to the user's server.
func (s *Server) remoteSvsJoin(l *linkConn, m irc.Message, j *link.SvsJoin) {
	u := s.userByUIDOrNick(j.UID)
	if u == nil {
		return
	}
	c := s.clientOf(u)
	if c == nil {
		if o := s.linkOf(u.UID); o != nil && o != l {
			o.send(m.String())
		}
		return
	}
	for _, name := range strings.Split(j.Channel, ",") {
		if !irc.ValidChannel(name, s.cfg.Limits.ChannelLen) {
			continue
		}
		if ch := s.net.Channel(name); ch != nil && ch.Members[u.UID] != nil {
			continue
		}
		if s.emit(&state.Join{UID: u.UID, Channel: name, TS: time.Now().Unix()}) != nil {
			continue
		}
		if ch := s.net.Channel(name); ch != nil {
			if ch.Topic != "" {
				s.sendTopic(c, ch)
			}
			s.joinNames(c, ch)
		}
	}
}

// remoteSvsPart is SVSPART: part our user, or pass it on.
func (s *Server) remoteSvsPart(l *linkConn, m irc.Message, p *link.SvsPart) {
	u := s.userByUIDOrNick(p.UID)
	if u == nil {
		return
	}
	if s.clientOf(u) == nil {
		if o := s.linkOf(u.UID); o != nil && o != l {
			o.send(m.String())
		}
		return
	}
	for _, name := range strings.Split(p.Channel, ",") {
		if ch := s.net.Channel(name); ch != nil && ch.Members[u.UID] != nil {
			s.emit(&state.Part{UID: u.UID, Channel: ch.Name, Reason: p.Reason})
		}
	}
}

// ---- oper status over links ----

// operMD writes uid's oper class (UnrealIRCd MD operclass) and, for
// BeeIRCd, the flags; empty values clear them.
func operMD(o *linkConn, src, uid, class, flags, look string) []string {
	var out []string
	if o.bridge != nil && class != "" { // InspIRCd: the rank for OPERTYPE
		title, _, _ := readOperLook(look)
		out = append(out, mdLine(src, uid, "bee-opertype", o.s.operRank(class, title)))
	}
	out = append(out, mdLine(src, uid, "operclass", class))
	if o.peer.Bee {
		out = append(out, mdLine(src, uid, "bee-operflags", flags), mdLine(src, uid, "bee-operlook", look))
	}
	return out
}

// operLook packs an oper's WHOIS title and extra lines for MD
// bee-operlook, so every BeeIRCd server shows them the same; "" = none.
// tag is the [server] oper_tag of the oper's own server (nil = not known,
// so the server showing the WHOIS uses its own).
func operLook(title string, swhois []string, tag *string) string {
	return operLookReach(title, swhois, tag, "")
}

// operLookReach is operLook with the oper's admin reach too ("network"
// or "" for home).
func operLookReach(title string, swhois []string, tag *string, reach string) string {
	reach = cleanReach(reach)
	if title == "" && len(swhois) == 0 && tag == nil && reach == "" {
		return ""
	}
	for {
		b, _ := json.Marshal(operLookData{Title: title, Lines: swhois, Tag: tag, Reach: reach})
		if len(b) <= 380 || len(swhois) == 0 {
			return string(b)
		}
		swhois = swhois[:len(swhois)-1] // one line must fit a link line
	}
}

type operLookData struct {
	Title string   `json:"t,omitempty"`
	Lines []string `json:"s,omitempty"`
	Tag   *string  `json:"g,omitempty"` // oper_tag; older servers leave it out
	// Reach is "network" for an admin whose AdminServ powers count on
	// other servers too; older servers leave it out, which means home.
	Reach string `json:"r,omitempty"`
}

// ownLook is operLook for an oper of this server, with our oper_tag.
func (s *Server) ownLook(title string, swhois []string, reach string) string {
	tag := s.cfg.Server.OperTag
	return operLookReach(title, swhois, &tag, reach)
}

// readOperReach is the admin reach in an operLook value: "network" or ""
// (home, also when the value is from an older server).
func readOperReach(value string) string {
	var d operLookData
	if value == "" || json.Unmarshal([]byte(value), &d) != nil {
		return ""
	}
	return cleanReach(d.Reach)
}

// readOperLook is operLook read back from another server, kept short and
// free of control bytes.
func readOperLook(value string) (title string, lines []string, tag *string) {
	var d operLookData
	if value == "" || json.Unmarshal([]byte(value), &d) != nil {
		return "", nil, nil
	}
	clean := func(t string) string {
		t = strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return -1
			}
			return r
		}, t)
		return irc.Truncate(strings.TrimSpace(t), 150)
	}
	for _, l := range d.Lines {
		if l = clean(l); l != "" && len(lines) < 5 {
			lines = append(lines, l)
		}
	}
	if d.Tag != nil {
		t := irc.Truncate(clean(*d.Tag), 30)
		tag = &t
	}
	return clean(d.Title), lines, tag
}

func mdLine(src, uid, key, value string) string {
	if value == "" {
		return ":" + src + " MD client " + uid + " " + key
	}
	return ":" + src + " MD client " + uid + " " + key + " :" + value
}

// operRank is an oper's rank as WHOIS words it, without "is a": their
// own title, else their class's, else "IRC Operator". InspIRCd gets it
// as the oper type ("Network Administrator").
func (s *Server) operRank(class, title string) string {
	if title == "" {
		// UnrealIRCd's classes too: netadmin-with-override is a
		// netadmin, locop a helper (as in flagsForClass).
		base := strings.TrimSuffix(strings.ToLower(class), "-with-override")
		if base == "locop" {
			base = "helper"
		}
		if oc, ok := s.cfg.Class(class); ok {
			title = oc.Title
		} else if oc, ok := s.cfg.Class(base); ok {
			title = oc.Title
		}
	}
	for _, a := range []string{"is a ", "is an ", "is the "} {
		if len(title) > len(a) && strings.EqualFold(title[:len(a)], a) {
			title = title[len(a):]
			break
		}
	}
	if title = strings.TrimSpace(title); title == "" {
		return "IRC Operator"
	}
	return title
}

// linkOperInfo tells every link but except about uid's oper status.
func (s *Server) linkOperInfo(except *linkConn, uid, class, flags, look string) {
	for o := range s.links.conns {
		if o != except && o.up && !o.closed {
			for _, line := range operMD(o, s.cfg.Server.SID, uid, class, flags, look) {
				o.send(line)
			}
		}
	}
}

// resendOperLooks tells the other servers how our opers look again, after
// oper_tag changed.
func (s *Server) resendOperLooks() {
	for c := range s.opers {
		if c.user != nil {
			s.linkOperInfo(nil, c.uid, c.operClass, c.operFlags, s.ownLook(c.operTitle, c.operSwhois, c.operReach))
		}
	}
}

// operBurst is the oper status of everyone not behind l.
func (s *Server) operBurst(l *linkConn) []string {
	var out []string
	for c := range s.opers {
		if c.user != nil {
			out = append(out, operMD(l, s.cfg.Server.SID, c.uid, c.operClass, c.operFlags, s.ownLook(c.operTitle, c.operSwhois, c.operReach))...)
		}
	}
	for _, u := range s.net.Users() {
		if u.OperClass+u.OperFlags != "" && !s.ours(u.UID) && !s.behind(l, uidServer(u.UID)) {
			out = append(out, operMD(l, s.cfg.Server.SID, u.UID, u.OperClass, u.OperFlags, operLookReach(u.OperTitle, u.OperSwhois, u.OperTag, u.OperReach))...)
		}
	}
	return out
}

// remoteOperMD is MD operclass / bee-operflags for a user behind l.
// UnrealIRCd sends only the class: its usual names get the matching
// flags here (netadmin, admin, globop, locop; "-with-override" too).
func (s *Server) remoteOperMD(l *linkConn, m irc.Message) {
	uid, key := m.Params[1], m.Params[2]
	u := s.net.UserByUID(uid)
	if u == nil || !s.behind(l, uidServer(uid)) {
		return
	}
	value := ""
	if len(m.Params) > 3 {
		value = m.Params[3]
	}
	wasOper := u.OperClass+u.OperFlags != ""
	switch key {
	case "operclass":
		u.OperClass = value
		if !l.peer.Bee {
			u.OperFlags = s.flagsForClass(value)
		}
	case "bee-operflags":
		u.OperFlags, _ = cleanFlags(value)
	case "bee-operlook":
		u.OperTitle, u.OperSwhois, u.OperTag = readOperLook(value)
		u.OperReach = s.trustedReach(l, u, value)
		// Passed on with the reach we trust, never the one we were sent.
		m = irc.Message{Source: m.Source, Command: m.Command, Params: []string{"client", uid, key,
			operLookReach(u.OperTitle, u.OperSwhois, u.OperTag, u.OperReach)}}
		if m.Params[3] == "" {
			m.Params = m.Params[:3]
		}
	}
	if !wasOper && u.OperClass+u.OperFlags != "" && !u.Service && s.serverSynced(uidServer(uid)) {
		s.sno('O', "From %s: %s", u.Server, snoOperUp(snoWho(u), s.operRank(u.OperClass, u.OperTitle), ""))
	}
	for o := range s.links.conns {
		if o != l && o.up && !o.closed && (key == "operclass" || o.peer.Bee) {
			if o.bridge != nil && key == "operclass" && value != "" {
				o.send(mdLine(s.cfg.Server.SID, uid, "bee-opertype", s.operRank(value, u.OperTitle)))
			}
			o.send(m.String())
		}
	}
}

// flagsForClass is what an oper class from another server may do here:
// ours when we have that class, else UnrealIRCd's default names.
func (s *Server) flagsForClass(name string) string {
	if name == "" {
		return ""
	}
	base := strings.TrimSuffix(strings.ToLower(name), "-with-override")
	if base == "locop" {
		base = "helper"
	}
	if oc, ok := s.cfg.Class(base); ok {
		f, _ := cleanFlags(oc.Flags)
		return f
	}
	return ""
}

// ---- remote WHOIS ----

// whoisElsewhere sends "WHOIS server nick" (or "WHOIS nick nick") to the
// server named, when that is another one; false = answer here.
func (s *Server) whoisElsewhere(c *Client, where, nick string) bool {
	var sid, target string
	if r := s.serverByName(where); r != nil {
		sid, target = r.sid, r.sid
	} else if u := s.net.UserByNick(where); u != nil && !s.ours(u.UID) {
		sid, target = uidServer(u.UID), u.UID
	}
	r := s.links.servers[sid]
	if r == nil || r.via == nil {
		return false
	}
	r.via.send(":" + c.uid + " WHOIS " + target + " :" + nick)
	return true
}

// remoteWhois is WHOIS from someone on another server: answer when it is
// for us, else pass it on towards the server asked.
func (s *Server) remoteWhois(l *linkConn, m irc.Message) {
	if len(m.Params) < 2 {
		return
	}
	asker := s.net.UserByUID(m.Source)
	if asker == nil || !s.behind(l, uidServer(asker.UID)) {
		return
	}
	target, nick := m.Params[0], strings.SplitN(m.Params[1], ",", 2)[0]
	sid := target
	if len(target) == 9 {
		sid = uidServer(target)
	} else if u := s.net.UserByNick(target); u != nil && !strings.Contains(target, ".") {
		sid = uidServer(u.UID) // UnrealIRCd names the target by nick
		if s.ours(u.UID) {
			sid = s.cfg.Server.SID
		}
	} else if r := s.serverByName(target); r != nil {
		sid = r.sid
	} else if strings.EqualFold(target, s.cfg.Server.Name) {
		sid = s.cfg.Server.SID
	}
	if si, ok := s.servicesInfo(); ok && (sid == si.SID || strings.EqualFold(target, si.Name)) {
		sid = s.cfg.Server.SID // our services server: we answer
	}
	if sid != s.cfg.Server.SID {
		if r := s.links.servers[sid]; r != nil && r.via != l {
			r.via.send(m.String())
		}
		return
	}
	h := host{s}
	reply := func(code string, p ...string) { h.Numeric(asker.UID, code, p...) }
	u := s.net.UserByNick(nick)
	if u == nil {
		reply(irc.ErrNoSuchNick, nick, "No such nick/channel")
		reply(irc.RplEndOfWhois, nick, "End of /WHOIS list.")
		return
	}
	// A stand-in for the asker: what they may see is what their own
	// server says (oper flags), nothing is ever sent to it.
	stand := &Client{uid: asker.UID, user: asker, caps: map[string]bool{"multi-prefix": true}}
	if asker.Modes['o'] {
		stand.operFlags = asker.OperFlags
		if stand.operFlags == "" {
			stand.operFlags = "o"
		}
	}
	s.whoisOne(stand, u, reply)
}

// ---- nick bans (SQLINE) and realname bans (SNLINE) over links ----

// qline is a nick ban from another server (UnrealIRCd TKL Q). Our own
// SQLINEs are the services' FORBID NICK list.
type qline struct {
	mask, reason, setBy string
	setAt, expires      int64
	via                 *linkConn
}

// qlineFor finds a nick ban from another server that matches nick.
func (s *Server) qlineFor(nick string) (qline, bool) {
	now := time.Now().Unix()
	for _, q := range s.links.qlines {
		if (q.expires == 0 || q.expires > now) && irc.Match(q.mask, nick) {
			return q, true
		}
	}
	return qline{}, false
}

func qlineBan(src string, add bool, mask, setBy, reason string, setAt, expires int64) *link.Ban {
	return &link.Ban{Source: src, Add: add, Type: link.BanQline, User: "*", Host: mask, SetBy: orStr(setBy, "services"),
		SetAt: setAt, Expires: expires, Reason: orStr(reason, "No reason")}
}

// ourQlines are the services' nick forbids as Q-lines, by mask.
func (s *Server) ourQlines() map[string]*link.Ban {
	out := map[string]*link.Ban{}
	if s.svc.Off() {
		return out
	}
	for _, f := range s.svc.NickForbids() {
		var exp int64
		if !f.Expires.IsZero() {
			exp = f.Expires.Unix()
		}
		out[irc.Fold(f.Name)] = qlineBan(s.svcSource(), true, f.Name, f.SetBy, f.Reason, f.SetAt.Unix(), exp)
	}
	return out
}

// syncQlines sends what changed in our nick forbids to every link.
func (s *Server) syncQlines() {
	now := s.ourQlines()
	var lines []*link.Ban
	for k, b := range now {
		if _, sent := s.links.qlineSent[k]; !sent {
			lines = append(lines, b)
		}
	}
	for k, b := range s.links.qlineSent {
		if _, still := now[k]; !still {
			off := *b
			off.Add = false
			lines = append(lines, &off)
		}
	}
	s.links.qlineSent = now
	for _, b := range lines {
		for o := range s.links.conns {
			if o.up && !o.closed {
				for _, line := range o.codecOf().Encode(b) {
					o.send(line)
				}
			}
		}
	}
}

// qlineBurst is every nick ban for a new link: ours and those from links
// other than l.
func (s *Server) qlineBurst(l *linkConn) []string {
	cd := l.codecOf()
	var out []string
	if s.links.qlineSent == nil {
		s.links.qlineSent = s.ourQlines()
	}
	for _, b := range s.links.qlineSent {
		out = append(out, cd.Encode(b)...)
	}
	for _, q := range s.links.qlines {
		if q.via != l {
			out = append(out, cd.Encode(qlineBan(s.cfg.Server.SID, true, q.mask, q.setBy, q.reason, q.setAt, q.expires))...)
		}
	}
	return out
}

// remoteQline is TKL Q from l: kept (and enforced at NICK) and passed on.
func (s *Server) remoteQline(l *linkConn, raw irc.Message, b *link.Ban) {
	if s.links.qlines == nil {
		s.links.qlines = map[string]qline{}
	}
	key := irc.Fold(b.Host)
	if b.Add && strings.Trim(b.Host, "*?") == "" {
		s.ignoreOnce(l, "qline-everyone", "refused a nick ban (Q-line) that matches every nick: %q", b.Host)
		return
	}
	if b.Add {
		s.links.qlines[key] = qline{mask: b.Host, reason: b.Reason, setBy: b.SetBy, setAt: b.SetAt, expires: b.Expires, via: l}
	} else {
		delete(s.links.qlines, key)
	}
	for _, o := range s.upLinks(l) {
		o.send(raw.String())
	}
}

// dropQlinesVia forgets nick bans that came over l (it split).
func (s *Server) dropQlinesVia(l *linkConn) {
	for k, q := range s.links.qlines {
		if q.via == l {
			delete(s.links.qlines, k)
		}
	}
}

package server

import (
	"fmt"
	"time"
)

// loopStats times every piece of work the loop runs (one command, one
// timer tick, one finished password check). Everything waits while the
// loop is busy, so these numbers are the server's lag. OperServ STATS shows
// them.
type loopStats struct {
	count   uint64
	total   time.Duration
	slowest time.Duration
	buckets [16]uint64 // one per edge in loopBuckets, plus "slower"
}

// loopBuckets are the upper edges of the histogram, for percentiles.
var loopBuckets = []time.Duration{
	10 * time.Microsecond, 25 * time.Microsecond, 50 * time.Microsecond, 100 * time.Microsecond,
	250 * time.Microsecond, 500 * time.Microsecond, time.Millisecond, 2 * time.Millisecond,
	5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond,
	100 * time.Millisecond, 250 * time.Millisecond, time.Second,
}

func (l *loopStats) add(d time.Duration) {
	l.count++
	l.total += d
	if d > l.slowest {
		l.slowest = d
	}
	i := 0
	for i < len(loopBuckets) && d > loopBuckets[i] {
		i++
	}
	l.buckets[i]++
}

// percentile returns the bucket edge under which share (0 to 1) of all
// work finished; the last bucket reports the slowest seen.
func (l *loopStats) percentile(share float64) time.Duration {
	if l.count == 0 {
		return 0
	}
	need := uint64(float64(l.count)*share + 0.5)
	var seen uint64
	for i, n := range l.buckets {
		seen += n
		if seen >= need {
			if i < len(loopBuckets) {
				return loopBuckets[i]
			}
			break
		}
	}
	return l.slowest
}

func (l *loopStats) average() time.Duration {
	if l.count == 0 {
		return 0
	}
	return l.total / time.Duration(l.count)
}

// summary is one line for STATS.
func (l *loopStats) summary() string {
	return fmt.Sprintf("avg %s, 99%% under %s, slowest %s (%d runs)",
		ms(l.average()), ms(l.percentile(0.99)), ms(l.slowest), l.count)
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
}

package server

// Servers place themselves on the network map. A server's place
// is its owner's [[map.place]] for it, else the city of its time zone
// (tzplace: Asia/Kuala_Lumpur is Kuala Lumpur; UTC says nothing). Nothing
// is looked up online. BeeIRCd servers tell each other their own place:
//
//	:<sid> BEEPLACE <server> <lat> <lon> <from> :<place name>
//
// from is "ip" (its IP address, asked of ipinfo.io once), "tz" (its time
// zone) or "owner" (its owner placed it). Sent to
// BeeIRCd links only, when a link has synced and when a place changes;
// passed on like other server lines. A [[map.place]] here always wins over
// what a server says about itself.

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/tzplace"
	"github.com/fhazal/beeircd/internal/version"
)

// heardPlace is what a server said about its own place.
type heardPlace struct {
	sid  string
	p    control.MapPlace
	from string // "tz" or "owner"
}

var localZone = sync.OnceValue(tzplace.Local)

// selfPlace is where this server says it is.
func (s *Server) selfPlace() (control.MapPlace, string, bool) {
	if p := s.cfg.Map.Place(s.cfg.Server.Name); p != nil {
		return control.MapPlace{Server: s.cfg.Server.Name, Name: p.Name, Lat: p.Lat, Lon: p.Lon}, "owner", true
	}
	if ip := s.links.ipPlace; ip != nil && s.cfg.FindPlaceByIP() {
		p := *ip
		p.Server = s.cfg.Server.Name
		return p, "ip", true
	}
	zone := s.links.zone // set by tests; else the machine's
	if zone == "" {
		zone = localZone()
	}
	if tp, ok := tzplace.Lookup(zone); ok {
		return control.MapPlace{Server: s.cfg.Server.Name, Name: tp.Name, Lat: tp.Lat, Lon: tp.Lon}, "tz", true
	}
	return control.MapPlace{}, "", false
}

func placeLine(sid string, p control.MapPlace, from string) string {
	f := func(v float64) string { return strconv.FormatFloat(math.Round(v*1e4)/1e4, 'f', -1, 64) }
	return ":" + sid + " BEEPLACE " + p.Server + " " + f(p.Lat) + " " + f(p.Lon) + " " + from + " :" + p.Name
}

// sendPlaces gives a BeeIRCd link that just synced our place and the ones
// we heard from servers not behind it.
func (s *Server) sendPlaces(l *linkConn) {
	if !l.peer.Bee {
		return
	}
	if p, from, ok := s.selfPlace(); ok {
		l.send(placeLine(s.cfg.Server.SID, p, from))
	}
	for _, h := range s.links.places {
		if r := s.links.servers[h.sid]; r != nil && r.via != l {
			l.send(placeLine(h.sid, h.p, h.from))
		}
	}
}

// announcePlace tells every BeeIRCd link where we are now.
func (s *Server) announcePlace() {
	p, from, ok := s.selfPlace()
	if !ok {
		return
	}
	line := placeLine(s.cfg.Server.SID, p, from)
	for o := range s.links.conns {
		if o.up && !o.closed && o.eos && o.peer.Bee {
			o.send(line)
		}
	}
}

// remotePlace is BEEPLACE from a link: a server behind it says where it is.
func (s *Server) remotePlace(l *linkConn, source string, params []string) {
	if len(params) < 5 {
		return
	}
	src := s.sourceServer(l, source)
	if src == nil || !strings.EqualFold(src.name, params[0]) {
		return // a server only places itself
	}
	lat, e1 := strconv.ParseFloat(params[1], 64)
	lon, e2 := strconv.ParseFloat(params[2], 64)
	from, name := params[3], strings.Join(strings.Fields(params[4]), " ")
	if e1 != nil || e2 != nil || math.IsNaN(lat) || math.IsNaN(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180 ||
		(from != "tz" && from != "owner" && from != "ip") || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 60 {
		return
	}
	if s.links.places == nil {
		s.links.places = map[string]heardPlace{}
	}
	s.links.places[strings.ToLower(src.name)] = heardPlace{sid: src.sid, from: from,
		p: control.MapPlace{Server: src.name, Name: name, Lat: lat, Lon: lon}}
	line := placeLine(src.sid, s.links.places[strings.ToLower(src.name)].p, from)
	for o := range s.links.conns {
		if o != l && o.up && !o.closed && o.eos && o.peer.Bee {
			o.send(line)
		}
	}
}

// mapPlaces is every place the map can show: our owner's [[map.place]]
// first, then what servers said about themselves, then our own time zone.
func (s *Server) mapPlaces() []control.MapPlace {
	out := make([]control.MapPlace, 0, len(s.cfg.Map.Places)+len(s.links.places)+1)
	have := map[string]bool{}
	for _, p := range s.cfg.Map.Places {
		out = append(out, control.MapPlace{Server: p.Server, Name: p.Name, Lat: p.Lat, Lon: p.Lon})
		have[strings.ToLower(p.Server)] = true
	}
	for k, h := range s.links.places {
		if !have[k] {
			p := h.p
			p.From = fromWords[h.from]
			out = append(out, p)
			have[k] = true
		}
	}
	if !have[strings.ToLower(s.cfg.Server.Name)] {
		if p, from, ok := s.selfPlace(); ok && from != "owner" {
			p.From = fromWords[from]
			out = append(out, p)
		}
	}
	return out
}

var fromWords = map[string]string{"tz": "its time zone", "owner": "its owner", "ip": "its IP address (ipinfo.io)"}

// placeLookupURL is asked where this server's own IP address is ("" =
// never; the tests set that). Only the server's own address goes out:
// the request carries no other.
var placeLookupURL = "https://ipinfo.io/json"

// ipPlaceFile keeps the answer, so a server asks once a month at most.
const ipPlaceKeep = 30 * 24 * time.Hour

type ipPlaceCache struct {
	At   time.Time `json:"at"`
	Name string    `json:"name"`
	Lat  float64   `json:"lat"`
	Lon  float64   `json:"lon"`
}

func (s *Server) ipPlaceFile() string {
	if s.cfg.Services.Database == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.cfg.Services.Database), "map-place.json")
}

// startPlaceLookup finds where this server is from its IP, once: from the
// kept answer when it is fresh, else by asking ipinfo.io. Not when the
// owner placed the server or turned it off ([server] find_place_by_ip).
func (s *Server) startPlaceLookup() {
	if placeLookupURL == "" || os.Getenv("BEEIRCD_NO_PLACE_LOOKUP") == "1" || !s.cfg.FindPlaceByIP() || s.cfg.Map.Place(s.cfg.Server.Name) != nil || s.links.ipAsked {
		return
	}
	s.links.ipAsked = true
	file, url := s.ipPlaceFile(), placeLookupURL
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		p, err := lookupIPPlace(file, url, time.Now())
		s.post(func() {
			if err != nil {
				s.log.Printf("network map: no place from the IP address (%v); the time zone is used", err)
				return
			}
			s.links.ipPlace = p
			s.announcePlace()
		})
	}()
}

// lookupIPPlace reads the kept answer or asks url. The place is rounded
// to 0.1 degree (about 10 km): a city, never a street.
func lookupIPPlace(file, url string, now time.Time) (*control.MapPlace, error) {
	if file != "" {
		if b, err := os.ReadFile(file); err == nil {
			var c ipPlaceCache
			if json.Unmarshal(b, &c) == nil && now.Sub(c.At) < ipPlaceKeep && c.Name != "" {
				return &control.MapPlace{Name: c.Name, Lat: c.Lat, Lon: c.Lon}, nil
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "BeeIRCd/"+version.Version+" (network map)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &placeErr{"ipinfo.io answered " + resp.Status}
	}
	var in struct {
		City, Region, Country, Loc string
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&in); err != nil {
		return nil, err
	}
	la, lo, ok := strings.Cut(in.Loc, ",")
	lat, e1 := strconv.ParseFloat(strings.TrimSpace(la), 64)
	lon, e2 := strconv.ParseFloat(strings.TrimSpace(lo), 64)
	if !ok || e1 != nil || e2 != nil || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return nil, &placeErr{"no place in the answer"}
	}
	name := in.City
	for _, n := range []string{in.Region, in.Country} {
		if name == "" {
			name = n
		}
	}
	name = strings.Join(strings.Fields(name), " ")
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 60 || strings.ContainsAny(name, "\"\\") {
		name = ""
	}
	if name == "" {
		name = "Here"
	}
	p := &control.MapPlace{Name: name, Lat: math.Round(lat*10) / 10, Lon: math.Round(lon*10) / 10}
	if file != "" {
		if b, err := json.Marshal(ipPlaceCache{At: now, Name: p.Name, Lat: p.Lat, Lon: p.Lon}); err == nil {
			tmp := file + ".part"
			if os.WriteFile(tmp, b, 0o600) == nil {
				os.Rename(tmp, file)
			}
		}
	}
	return p, nil
}

type placeErr struct{ s string }

func (e *placeErr) Error() string { return e.s }

// samePlace reports whether two [[map.place]] entries (or none) agree.
func samePlace(a, b *config.MapPlace) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

type modeChange struct {
	add  bool
	mode byte
	arg  string
}

// formatModes turns changes into "+o-v" and its arguments.
func formatModes(changes []modeChange) []string {
	var b strings.Builder
	var args []string
	sign := byte(0)
	for _, ch := range changes {
		s := byte('-')
		if ch.add {
			s = '+'
		}
		if s != sign {
			b.WriteByte(s)
			sign = s
		}
		b.WriteByte(ch.mode)
		if ch.arg != "" {
			args = append(args, ch.arg)
		}
	}
	return append([]string{b.String()}, args...)
}

func (s *Server) cmdMode(c *Client, m irc.Message) {
	if irc.IsChannel(m.Params[0]) {
		s.channelMode(c, m)
	} else {
		s.userMode(c, m)
	}
}

func (s *Server) userMode(c *Client, m irc.Message) {
	u := c.user
	if !irc.EqualFold(m.Params[0], u.Nick) {
		if s.net.UserByNick(m.Params[0]) == nil {
			s.reply(c, irc.ErrNoSuchNick, m.Params[0], "No such nick/channel")
		} else {
			s.reply(c, irc.ErrUsersDontMatch, "Can't change mode for other users")
		}
		return
	}
	if len(m.Params) < 2 {
		s.replyBare(c, irc.RplUModeIs, u.ModeString())
		return
	}
	// Like InspIRCd 4: someone who isn't an oper is told why +s is refused.
	denied := !c.isOper() && addsUserMode(m.Params[1], 's')
	unknown := s.setUserModes(c, u.UID, m.Params[1], m.Params[2:]...)
	if denied {
		s.reply(c, irc.ErrNoPrivileges, "Permission Denied - Only operators may set user mode s")
	}
	if unknown {
		s.reply(c, irc.ErrUModeUnknownFlag, "Unknown MODE flag")
	}
}

// addsUserMode reports whether the mode string modes ("+iw-x") sets mode.
func addsUserMode(modes string, mode byte) bool {
	add := true
	for i := 0; i < len(modes); i++ {
		switch modes[i] {
		case '+':
			add = true
		case '-':
			add = false
		case mode:
			if add {
				return true
			}
		}
	}
	return false
}

// setUserModes changes c's user modes as the MODE command allows (+o only
// ever goes; +s needs an oper; +r is for services), sent by srcUID (the
// user, or OperServ for UMODE). +s takes the snomask change from args
// when there is one, like InspIRCd. It reports an unknown mode letter.
func (s *Server) setUserModes(c *Client, srcUID, modeStr string, args ...string) bool {
	u := c.user
	// cur is the modes as they will be; the event changes the real ones.
	cur := make(map[byte]bool, len(u.Modes))
	for k, v := range u.Modes {
		cur[k] = v
	}
	add, unknown, deopered := true, false, false
	sno, snoSet := c.snomask, false // the snomask as it will be, and whether +s/-s touched it
	if sno == "" && cur['s'] {
		sno = snomaskDefault
	}
	var changes []state.ModeChange
	flip := func(mc byte, on bool) {
		setFlag(cur, mc, on)
		changes = append(changes, state.ModeChange{Add: on, Mode: mc})
	}
	for i := 0; i < len(modeStr); i++ {
		mc := modeStr[i]
		switch mc {
		case '+':
			add = true
		case '-':
			add = false
		case 'i', 'w':
			if cur[mc] != add {
				flip(mc, add)
			}
		case 'o':
			if !add && cur['o'] { // anyone may drop oper, nobody may take it here
				flip('o', false)
				for _, m := range []byte("s" + operOnlyModes) {
					if cur[m] {
						flip(m, false)
					}
				}
				deopered = true
				if cur['h'] && !s.svc.IsHelper(u.Account) {
					flip('h', false) // an oper's +h goes with oper, a listed helper's stays
				}
			}
		case 'B', 'd', 'D', 'R', 'T', 'p', 'Z', 'g', 'G':
			if cur[mc] != add {
				flip(mc, add)
			}
		case 'H', 'W':
			// Opers only (UnrealIRCd): hide oper status, see who WHOISes you.
			if cur[mc] != add && (!add || c.isOper() && !deopered) {
				flip(mc, add)
			}
		case 'q':
			// Unkickable: opers with flag a only (UnrealIRCd self:unkickablemode).
			if cur[mc] != add && (!add || c.can('a') && !deopered) {
				flip(mc, add)
			}
		case 'h':
			// Helper (HelpServ): opers, people on HelpServ's helper list,
			// or services setting it.
			if cur['h'] != add && (!add || c.isOper() && !deopered || s.svc.IsHelper(u.Account) || s.isServiceUID(srcUID)) {
				flip('h', add)
			}
		case 'z':
			// Set by the server for TLS connections; nobody changes it.
		case 's':
			// Server notices (snomask.go). +s without letters gives the
			// default mask when none is set; +s <letters> changes the
			// mask ("+cq-k", or "cqk" to add); an empty mask is -s.
			if !add {
				if cur['s'] {
					flip('s', false)
				}
				sno, snoSet = "", true
				continue
			}
			change, has := "", false
			if len(args) > 0 {
				change, has, args = args[0], true, args[1:]
			}
			if !c.isOper() || deopered {
				continue
			}
			switch {
			case has:
				sno = applySnomask(sno, change)
			case sno == "":
				sno = snomaskDefault
			}
			snoSet = true
			if (sno != "") != cur['s'] {
				flip('s', sno != "")
			}
		case 'x':
			if s.cfg.CloakEnabled() && cur['x'] != add {
				flip('x', add)
			}
		case 'r':
			// Only services set it; ignored when asked for.
		default:
			unknown = true
		}
	}
	if len(changes) > 0 {
		s.emit(&state.UserMode{Source: srcUID, UID: u.UID, Changes: changes})
	}
	if deopered {
		c.operFlags, c.operTitle, c.operAccount, c.operSwhois, c.operClass = "", "", 0, nil, ""
		u.OperClass, u.OperName = "", ""
		c.snomask = ""
		delete(s.opers, c)
		c.noLag.Store(false)
		s.showOperVhost(c, "")
		s.sno('o', "%s logged out of their server operator account.", snoWho(u))
	} else if snoSet {
		c.snomask = sno
		if sno != "" {
			s.replySnomask(c)
		}
	}
	if s.cfg.CloakEnabled() && !s.svc.VHostOn(c.uid) && c.operVhost == "" { // a HostServ or oper vhost stays over +x/-x
		host := u.RealHost
		if u.Modes['x'] {
			host = s.cloakFor(u)
		}
		s.setHost(c, host)
	}
	return unknown
}

func setFlag(m map[byte]bool, f byte, on bool) {
	if on {
		m[f] = true
	} else {
		delete(m, f)
	}
}

func (s *Server) channelMode(c *Client, m irc.Message) {
	u := c.user
	ch := s.net.Channel(m.Params[0])
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, m.Params[0], "No such channel")
		return
	}
	mem := ch.Member(u)
	if len(m.Params) < 2 {
		modes, params := ch.ModeString(mem != nil)
		s.replyBare(c, irc.RplChannelModeIs, append([]string{ch.Name, modes}, params...)...)
		s.replyBare(c, irc.RplCreationTime, ch.Name, strconv.FormatInt(ch.TS, 10))
		return
	}
	var rank state.Rank
	if mem != nil {
		rank = mem.Top()
	}
	s.applyChannelModes(c, u, ch, rank, m.Params[1], m.Params[2:])
}

// applyChannelModes carries out a mode string on ch for src, who holds
// srcRank (OperServ passes servicesRank). Errors go to c.
func (s *Server) applyChannelModes(c *Client, src *state.User, ch *state.Channel, srcRank state.Rank, modes string, args []string) {
	next := func() (string, bool) {
		if len(args) == 0 {
			return "", false
		}
		a := args[0]
		args = args[1:]
		return a, true
	}
	// can reports whether src's rank allows a mode change that needs need.
	denied := false
	can := func(need state.Rank) bool {
		if srcRank >= need {
			return true
		}
		denied = true
		return false
	}
	var out []state.ModeChange // checked here, applied by the event
	adds := map[byte]int{}     // list entries added so far, for the list limit
	add, used := true, 0
	now := time.Now()
	for i := 0; i < len(modes); i++ {
		mc := modes[i]
		switch {
		case mc == '+':
			add = true
		case mc == '-':
			add = false
		case mc == 'b' || mc == 'e' || mc == 'I':
			arg, ok := next()
			if !ok {
				if (mc == 'b' && !(s.cfg.Channels.HideBans && !c.isOper())) || srcRank >= state.RankHalfop {
					s.sendList(c, ch, mc)
				} else {
					denied = true
				}
				continue
			}
			if !can(state.RankHalfop) || used >= maxModeParams {
				continue
			}
			used++
			mask, valid := irc.NormalizeBan(arg)
			if !valid && irc.BanTooLong(arg) {
				s.reply(c, irc.ErrInvalidModeParam, ch.Name, string(mc), arg, "Ban mask is too long")
				continue
			}
			if !valid {
				s.reply(c, irc.ErrInvalidModeParam, ch.Name, string(mc), arg, "Invalid ban mask or unknown extban (/HELP EXTBANS lists them)")
				continue
			}
			if !irc.ExtbanAllowed(mc, mask) {
				s.reply(c, irc.ErrInvalidModeParam, ch.Name, string(mc), arg, "This extban can't be used in +"+string(mc)+" (/HELP EXTBANS)")
				continue
			}
			if g := groupOfMask(mask); add && g != "" && !s.cfg.GroupKnown(g) {
				s.reply(c, irc.ErrInvalidModeParam, ch.Name, string(mc), arg, "There is no security group "+g+" on this server")
				continue
			}
			if add {
				if len(ch.Lists[mc])+adds[mc] >= maxListEntries {
					s.reply(c, irc.ErrBanListFull, ch.Name, mask, "Channel list is full")
					continue
				}
				adds[mc]++
			}
			out = append(out, state.ModeChange{Add: add, Mode: mc, Arg: mask})
		case state.RankForMode(mc) != 0:
			arg, ok := next()
			if !ok {
				continue
			}
			rank := state.RankForMode(mc)
			if !s.rankEnabled(rank) {
				s.reply(c, irc.ErrUnknownMode, string(mc), "is unknown mode char to me for "+ch.Name)
				continue
			}
			if used >= maxModeParams {
				continue
			}
			used++
			t := s.net.UserByNick(arg)
			if t == nil {
				s.reply(c, irc.ErrNoSuchNick, arg, "No such nick/channel")
				continue
			}
			tm := ch.Member(t)
			if tm == nil {
				s.reply(c, irc.ErrUserNotInChannel, t.Nick, ch.Name, "They aren't on that channel")
				continue
			}
			self := t == src && !add
			if !self && !can(rankNeeded(rank)) {
				continue
			}
			// Owners and admins are protected: only an owner may take
			// status from them.
			if !add && !self && tm.AtLeast(state.RankAdmin) && srcRank < state.RankOwner {
				denied = true
				continue
			}
			out = append(out, state.ModeChange{Add: add, Mode: mc, Arg: t.Nick, UID: t.UID})
		case mc == 'k':
			arg, ok := next()
			if add && !ok {
				continue
			}
			if !can(state.RankOp) {
				continue
			}
			if add {
				key := irc.CleanKey(arg)
				if key == "" || key == ch.Key {
					continue
				}
				out = append(out, state.ModeChange{Add: true, Mode: 'k', Arg: key})
			} else {
				out = append(out, state.ModeChange{Mode: 'k'})
			}
		case mc == 'l':
			var arg string
			if add {
				var ok bool
				if arg, ok = next(); !ok {
					continue
				}
			}
			if !can(state.RankOp) {
				continue
			}
			if add {
				n, err := strconv.Atoi(arg)
				if err != nil || n <= 0 || (ch.Modes['l'] && n == ch.Limit) {
					continue
				}
				out = append(out, state.ModeChange{Add: true, Mode: 'l', Arg: strconv.Itoa(n)})
			} else {
				out = append(out, state.ModeChange{Mode: 'l'})
			}
		case state.IsParamMode(mc):
			var arg string
			if add {
				var ok bool
				if arg, ok = next(); !ok {
					continue
				}
			}
			if !can(state.RankOp) {
				continue
			}
			if !add {
				out = append(out, state.ModeChange{Mode: mc})
				continue
			}
			norm, why := s.checkParamMode(ch.Name, mc, arg)
			if why != "" {
				s.reply(c, irc.ErrInvalidModeParam, ch.Name, string(mc), arg, why)
				continue
			}
			out = append(out, state.ModeChange{Add: true, Mode: mc, Arg: norm})
		case strings.IndexByte(halfopFlagModes, mc) >= 0, strings.IndexByte(opFlagModes, mc) >= 0:
			need := state.RankOp
			if strings.IndexByte(halfopFlagModes, mc) >= 0 {
				need = state.RankHalfop
			}
			if !can(need) {
				continue
			}
			out = append(out, state.ModeChange{Add: add, Mode: mc})
		case mc == 'O' || mc == 'P':
			// Oper-only (+O) and permanent (+P) channels, like UnrealIRCd:
			// only opers set or remove them. When a service acts for
			// someone (ChanServ MODE SET), that person must be an oper too;
			// a service on its own (no asker) may.
			if c != nil && !c.isOper() || c == nil && !src.Service {
				if c != nil {
					s.reply(c, irc.ErrNoPrivileges, "Permission Denied - only IRC operators may set +"+string(mc))
				}
				continue
			}
			out = append(out, state.ModeChange{Add: add, Mode: mc})
		case mc == 'r' || mc == 'Z':
			// Only ChanServ sets +r; +Z follows +z by itself.
		default:
			s.reply(c, irc.ErrUnknownMode, string(mc), "is unknown mode char to me for "+ch.Name)
		}
	}
	if denied {
		if srcRank == state.RankHalfop {
			s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You need a higher channel status for that")
		} else {
			s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You're not channel operator")
		}
	}
	if len(out) == 0 {
		return
	}
	ev := &state.ChannelMode{Source: src.UID, Channel: ch.Name, By: src.Nick, At: now, Changes: out}
	s.emit(ev) // ChanServ looks at the result (MLOCK, SECURE) afterwards
}

// rankNeeded is the rank needed to give or take rank r from someone else,
// following UnrealIRCd: owners give ~ and &, ops give @ and %, halfops +.
func rankNeeded(r state.Rank) state.Rank {
	switch r {
	case state.RankOwner, state.RankAdmin:
		return state.RankOwner
	case state.RankOp, state.RankHalfop:
		return state.RankOp
	}
	return state.RankHalfop
}

// servicesRank is what services and OperServ act with: above everyone.
const servicesRank = state.RankOwner << 1

func (s *Server) sendList(c *Client, ch *state.Channel, list byte) {
	item, end, endText := irc.RplBanList, irc.RplEndOfBanList, "End of Channel Ban List"
	switch list {
	case 'e':
		item, end, endText = irc.RplExceptList, irc.RplEndOfExcept, "End of Channel Exception List"
	case 'I':
		item, end, endText = irc.RplInviteList, irc.RplEndOfInvite, "End of Channel Invite List"
	}
	for _, e := range ch.Lists[list] {
		s.replyBare(c, item, ch.Name, e.Mask, e.SetBy, strconv.FormatInt(e.SetAt.Unix(), 10))
	}
	s.reply(c, end, ch.Name, endText)
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// MONITOR (IRCv3): a client keeps a list of nicks and hears when one comes
// online or goes away. The list lives on the connection only. Events
// drive it, so remote users count the same once servers link.

const monitorMax = 100

func init() {
	commands["MONITOR"] = command{1, false, (*Server).cmdMonitor}
}

func (s *Server) cmdMonitor(c *Client, m irc.Message) {
	switch strings.ToUpper(m.Params[0]) {
	case "+":
		if len(m.Params) < 2 {
			s.reply(c, irc.ErrNeedMoreParams, "MONITOR", "Not enough parameters")
			return
		}
		var online, offline, full []string
		for _, nick := range strings.Split(m.Params[1], ",") {
			if nick == "" || !irc.ValidNick(nick, s.cfg.Limits.NickLen) {
				continue
			}
			key := irc.Fold(nick)
			if _, have := c.monitor[key]; !have {
				if len(c.monitor) >= monitorMax {
					full = append(full, nick)
					continue
				}
				if c.monitor == nil {
					c.monitor = make(map[string]string)
				}
				c.monitor[key] = nick
				s.indexWatch(c, key)
			}
			if u := s.net.UserByNick(nick); u != nil {
				online = append(online, u.Prefix())
			} else {
				offline = append(offline, nick)
			}
		}
		s.monitorReply(c, irc.RplMonOnline, online)
		s.monitorReply(c, irc.RplMonOffline, offline)
		if len(full) > 0 {
			s.replyBare(c, irc.ErrMonListFull, strconv.Itoa(monitorMax), strings.Join(full, ","), "Monitor list is full.")
		}
	case "-":
		if len(m.Params) < 2 {
			s.reply(c, irc.ErrNeedMoreParams, "MONITOR", "Not enough parameters")
			return
		}
		for _, nick := range strings.Split(m.Params[1], ",") {
			s.unwatch(c, irc.Fold(nick))
		}
	case "C":
		for key := range c.monitor {
			s.unwatch(c, key)
		}
	case "L":
		var list []string
		for _, nick := range c.monitor {
			list = append(list, nick)
		}
		s.monitorReply(c, irc.RplMonList, list)
		s.reply(c, irc.RplEndOfMonList, "End of MONITOR list")
	case "S":
		var online, offline []string
		for _, nick := range c.monitor {
			if u := s.net.UserByNick(nick); u != nil {
				online = append(online, u.Prefix())
			} else {
				offline = append(offline, nick)
			}
		}
		s.monitorReply(c, irc.RplMonOnline, online)
		s.monitorReply(c, irc.RplMonOffline, offline)
	default:
		s.reply(c, irc.ErrUnknownCommand, "MONITOR", "Unknown MONITOR subcommand")
	}
}

// monitorReply sends targets in as few lines as fit.
func (s *Server) monitorReply(c *Client, code string, targets []string) {
	for len(targets) > 0 {
		line, n := "", 0
		for n < len(targets) && len(line)+len(targets[n])+1 < 400 {
			if line != "" {
				line += ","
			}
			line += targets[n]
			n++
		}
		if n == 0 {
			n, line = 1, targets[0]
		}
		s.reply(c, code, line)
		targets = targets[n:]
	}
}

func (s *Server) unwatch(c *Client, key string) {
	if _, ok := c.monitor[key]; !ok {
		return
	}
	delete(c.monitor, key)
	s.unindexWatch(c, key)
}

// indexWatch notes that c wants to hear about the nick key (MONITOR or
// WATCH); unindexWatch drops it once neither list has the nick.
func (s *Server) indexWatch(c *Client, key string) {
	w := s.watchers[key]
	if w == nil {
		w = make(map[*Client]bool)
		s.watchers[key] = w
	}
	w[c] = true
}

func (s *Server) unindexWatch(c *Client, key string) {
	if _, ok := c.monitor[key]; ok {
		return
	}
	if _, ok := c.watch[key]; ok {
		return
	}
	if w := s.watchers[key]; w != nil {
		delete(w, c)
		if len(w) == 0 {
			delete(s.watchers, key)
		}
	}
}

// monitorDrop forgets everything a closing client watched.
func (s *Server) monitorDrop(c *Client) {
	for key := range c.monitor {
		s.unwatch(c, key)
	}
	s.watchDrop(c)
}

// monitorOnline and monitorOffline tell the watchers of a nick.
func (s *Server) monitorOnline(u *state.User) {
	key := irc.Fold(u.Nick)
	for c := range s.watchers[key] {
		if _, ok := c.monitor[key]; ok {
			s.reply(c, irc.RplMonOnline, u.Prefix())
		}
		if _, ok := c.watch[key]; ok {
			s.reply(c, rplLogon, u.Nick, u.Ident, u.Host, strconv.FormatInt(u.NickTS, 10), "logged online")
		}
	}
}

func (s *Server) monitorOffline(nick, ident, host string) {
	key := irc.Fold(nick)
	for c := range s.watchers[key] {
		if _, ok := c.monitor[key]; ok {
			s.reply(c, irc.RplMonOffline, nick)
		}
		if _, ok := c.watch[key]; ok {
			s.reply(c, rplLogoff, nick, ident, host, strconv.FormatInt(time.Now().Unix(), 10), "logged offline")
		}
	}
}

// monitorPrepare runs before ev changes the network and returns what tells
// watchers afterwards.
func (s *Server) monitorPrepare(ev state.Event) func() {
	if len(s.watchers) == 0 {
		return nil
	}
	switch e := ev.(type) {
	case *state.UserAdd:
		return func() {
			if u := s.net.UserByUID(e.User.UID); u != nil && !u.Service {
				s.monitorOnline(u)
			}
		}
	case *state.UserQuit:
		if u := s.net.UserByUID(e.UID); u != nil {
			nick, ident, host := u.Nick, u.Ident, u.Host
			return func() { s.monitorOffline(nick, ident, host) }
		}
	case *state.NickChange:
		if u := s.net.UserByUID(e.UID); u != nil && !irc.EqualFold(u.Nick, e.Nick) {
			old, ident, host := u.Nick, u.Ident, u.Host
			return func() {
				s.monitorOffline(old, ident, host)
				if nu := s.net.UserByUID(e.UID); nu != nil {
					s.monitorOnline(nu)
				}
			}
		}
	}
	return nil
}

package server

import (
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// IRCv3 draft/multiline: a client sends several lines as one message in
// a BATCH. They are checked and delivered once, as one message: in a
// batch to clients with draft/multiline (and batch), as separate lines to
// everyone else and to other servers.

const (
	multilineCap = "draft/multiline"
	concatTag    = "draft/multiline-concat"
	mlMaxBytes   = 4096
	mlMaxLines   = 24
)

// mlPart is one line of a multiline message; concat lines join the line
// before them without a line break.
type mlPart struct {
	text   string
	concat bool
}

// mlIn is a multiline batch a client is sending.
type mlIn struct {
	id, target, verb string
	tags             map[string]string // client tags, from the BATCH line
	parts            []mlPart
	bytes            int
	label            string // labeled-response label of the BATCH + line
	bad              string // a FAIL code once the batch is broken
	badCtx           []string
}

// mlOut is the multiline message being delivered (on the loop, while
// message runs for it).
type mlOut struct {
	parts    []mlPart
	combined string // the text as message saw it
}

// partsFor is what to deliver for text: the parts as sent, or text's
// lines when a check changed it (the +G censor).
func (m *mlOut) partsFor(text string) []mlPart {
	if text == m.combined {
		return m.parts
	}
	var out []mlPart
	for _, l := range strings.Split(text, "\n") {
		out = append(out, mlPart{text: l})
	}
	return out
}

func joinParts(parts []mlPart) string {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 && !p.concat {
			b.WriteByte('\n')
		}
		b.WriteString(p.text)
	}
	return b.String()
}

func (s *Server) batchFail(c *Client, code string, params ...string) {
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: append([]string{"BATCH", code}, params...), Trailing: true}.String())
}

// cmdBatch is BATCH +id draft/multiline <target> and BATCH -id.
func (s *Server) cmdBatch(c *Client, m irc.Message) {
	ref := m.Params[0]
	switch {
	case strings.HasPrefix(ref, "+") && len(ref) > 1:
		if len(m.Params) < 3 || m.Params[1] != multilineCap || !c.caps[multilineCap] {
			s.batchFail(c, "UNKNOWN_TYPE", m.Param(1), "This batch type isn't supported")
			return
		}
		if c.mlIn != nil {
			s.batchFail(c, "MULTILINE_INVALID", "A multiline batch is open already")
			c.mlIn = nil
			return
		}
		c.mlIn = &mlIn{id: ref[1:], target: m.Params[2], tags: clientTags(m.Tags)}
	case strings.HasPrefix(ref, "-") && len(ref) > 1:
		in := c.mlIn
		if in == nil || in.id != ref[1:] {
			s.batchFail(c, "MULTILINE_INVALID", "No such batch is open")
			return
		}
		c.mlIn = nil
		if in.label != "" && c.capture == nil {
			held := []string{}
			c.capture = &held
			s.multilineDone(c, in)
			if c.capture != nil {
				c.capture = nil
				s.flushLabeled(c, in.label, held)
			}
			return
		}
		s.multilineDone(c, in)
	default:
		s.batchFail(c, "MULTILINE_INVALID", "Invalid batch reference")
	}
}

// multilineLine takes one line of c's open batch.
func (s *Server) multilineLine(c *Client, m irc.Message) {
	in := c.mlIn
	if in.bad != "" {
		return
	}
	if m.Command != "PRIVMSG" && m.Command != "NOTICE" {
		in.bad, in.badCtx = "MULTILINE_INVALID", []string{"Only PRIVMSG and NOTICE may be in a multiline batch"}
		return
	}
	if in.verb == "" {
		in.verb = m.Command
	} else if in.verb != m.Command {
		in.bad, in.badCtx = "MULTILINE_INVALID", []string{"PRIVMSG and NOTICE can't be mixed"}
		return
	}
	if len(m.Params) < 2 || irc.Fold(m.Params[0]) != irc.Fold(in.target) {
		in.bad, in.badCtx = "MULTILINE_INVALID_TARGET", []string{in.target, m.Param(0), "Every line must go to the batch's target"}
		return
	}
	_, concat := m.Tags[concatTag]
	text := m.Params[1]
	if concat && text == "" {
		in.bad, in.badCtx = "MULTILINE_INVALID", []string{"A concat line can't be blank"}
		return
	}
	if len(in.parts) > 0 && !concat {
		in.bytes++ // the line break
	}
	in.bytes += len(text)
	in.parts = append(in.parts, mlPart{text: text, concat: concat})
	switch {
	case len(in.parts) > mlMaxLines:
		in.bad, in.badCtx = "MULTILINE_MAX_LINES", []string{strconv.Itoa(mlMaxLines), "Too many lines"}
	case in.bytes > mlMaxBytes:
		in.bad, in.badCtx = "MULTILINE_MAX_BYTES", []string{strconv.Itoa(mlMaxBytes), "Too many bytes"}
	}
}

// multilineDone sends a finished batch as one message.
func (s *Server) multilineDone(c *Client, in *mlIn) {
	if in.bad != "" {
		s.batchFail(c, in.bad, in.badCtx...)
		return
	}
	if len(in.parts) == 0 || strings.TrimSpace(joinParts(in.parts)) == "" {
		s.batchFail(c, "MULTILINE_INVALID", "The message is empty")
		return
	}
	if strings.Contains(in.target, ",") {
		s.batchFail(c, "MULTILINE_INVALID_TARGET", in.target, in.target, "One target only")
		return
	}
	combined := joinParts(in.parts)
	// The spam filter sees the whole message once, lines joined by a
	// space (concat lines without one), as if it had come in one line.
	check := irc.Message{Command: in.verb, Params: []string{in.target, strings.ReplaceAll(combined, "\n", " ")}}
	if !s.spamCheck(c, &check) {
		return
	}
	s.ml = &mlOut{parts: in.parts, combined: combined}
	defer func() { s.ml = nil }()
	s.message(c, irc.Message{Command: in.verb, Params: []string{in.target, combined}, Tags: in.tags}, in.verb)
}

// mlLines are the lines o (a multiline message) gives c: a batch for
// multiline clients, plain lines (blank ones left out) for others.
func (c *Client) mlLines(o *outMsg) []string {
	plain := *o
	plain.multi, plain.built = nil, 0
	if c.caps[multilineCap] && c.caps["batch"] {
		c.s.batchSeq++
		id := "m" + strconv.FormatUint(c.s.batchSeq, 36)
		target := o.msg.Params[0]
		open := plain
		open.msg = irc.Message{Source: o.msg.Source, Command: "BATCH", Params: []string{"+" + id, multilineCap, target}}
		out := []string{c.build(&open)}
		for _, p := range o.multi {
			line := irc.Message{Source: o.msg.Source, Command: o.msg.Command, Params: []string{target, p.text}, Trailing: true}.String()
			if p.concat {
				line = addTag(line, concatTag, "")
			}
			out = append(out, addTag(line, "batch", id))
		}
		return append(out, irc.Message{Source: o.msg.Source, Command: "BATCH", Params: []string{"-" + id}}.String())
	}
	var out []string
	first := true
	for _, p := range o.multi {
		if p.text == "" {
			continue
		}
		l := plain
		l.msg.Params = []string{o.msg.Params[0], p.text}
		if !first {
			l.msgid = "" // one message, one ID: the first line carries it
		}
		first = false
		out = append(out, c.build(&l))
	}
	return out
}

// mlTexts are the lines of a multiline message for other servers,
// history and services (blank ones left out), or just text.
func (s *Server) mlTexts(text string) []string {
	if s.ml == nil {
		return []string{text}
	}
	var out []string
	for _, p := range s.ml.partsFor(text) {
		if p.text != "" {
			out = append(out, p.text)
		}
	}
	return out
}

// mlRouteChannel is routeChannel for each line of a multiline message.
func (s *Server) mlRouteChannel(src string, ch *state.Channel, status, verb, text string, tags map[string]string, msgid string) {
	for i, t := range s.mlTexts(text) {
		id := msgid
		if i > 0 {
			id = s.newMsgID()
		}
		s.routeChannel(nil, src, ch, status, verb, t, linkTags(tags, id))
	}
}

// mlRouteUser is routeUser for each line of a multiline message.
func (s *Server) mlRouteUser(src string, t *state.User, verb, text string, tags map[string]string, msgid string) {
	for i, line := range s.mlTexts(text) {
		id := msgid
		if i > 0 {
			id = s.newMsgID()
		}
		s.routeUser(src, t, verb, line, linkTags(tags, id))
	}
}

// mlRead follows a client's multiline batches as its lines are read, so
// flood control counts a batch once: the BATCH + line pays, the lines in
// it (up to the batch limit) don't.
type mlRead struct {
	id   string
	left int
}

// free reports whether line is a line of the open batch that costs
// nothing.
func (b *mlRead) free(line string) bool {
	if !strings.HasPrefix(line, "@") && !strings.HasPrefix(line, "BATCH ") && !strings.HasPrefix(line, "batch ") {
		return false
	}
	m, err := irc.Parse(line)
	if err != nil {
		return false
	}
	if strings.EqualFold(m.Command, "BATCH") && len(m.Params) > 0 {
		ref := m.Params[0]
		switch {
		case strings.HasPrefix(ref, "+") && len(m.Params) > 1 && m.Params[1] == multilineCap:
			b.id, b.left = ref[1:], mlMaxLines
		case strings.HasPrefix(ref, "-") && ref[1:] == b.id && b.id != "":
			b.id = ""
			return true
		}
		return false
	}
	if b.id == "" || b.left <= 0 || m.Tags["batch"] != b.id {
		return false
	}
	b.left--
	return true
}

package server

import (
	"fmt"
	"strings"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// allFlags are the oper flags, in the order they are shown.
const allFlags = "abcghks"

var flagNames = map[byte]string{
	'a': "admin",
	'b': "bots",
	'c': "links",
	'g': "global",
	'h': "hosts",
	'k': "kill",
	's': "services",
}

// can reports whether c is an oper with flag f.
func (c *Client) can(f byte) bool { return strings.IndexByte(c.operFlags, f) >= 0 }

// isOper reports whether c is an oper.
func (c *Client) isOper() bool { return c.operFlags != "" }

// cleanFlags keeps known flags once each, in the usual order. bad is the
// first unknown letter, or 0.
func cleanFlags(in string) (string, byte) {
	var b strings.Builder
	for i := 0; i < len(allFlags); i++ {
		if strings.IndexByte(in, allFlags[i]) >= 0 {
			b.WriteByte(allFlags[i])
		}
	}
	for i := 0; i < len(in); i++ {
		if strings.IndexByte(allFlags, in[i]) < 0 {
			return b.String(), in[i]
		}
	}
	return b.String(), 0
}

func describeFlags(flags string) string {
	var parts []string
	for i := 0; i < len(flags); i++ {
		parts = append(parts, flagNames[flags[i]])
	}
	return flags + " (" + strings.Join(parts, ", ") + ")"
}

// isAdminAccount reports whether a is the admin named in beeircd.conf.
func (s *Server) isAdminAccount(a *store.Account) bool {
	name := s.cfg.Services.Admin
	if name == "" || a == nil {
		return false
	}
	if irc.EqualFold(a.Name, name) {
		return true
	}
	owner, err := s.store.AccountByNick(name)
	return err == nil && owner != nil && owner.ID == a.ID
}

// operEntry returns a's oper entry. The admin from beeircd.conf always has
// every flag, from any host, with the password from beeircd.conf.
func (s *Server) operEntry(a *store.Account) (*store.Oper, error) {
	if s.isAdminAccount(a) {
		o := &store.Oper{AccountID: a.ID, Account: a.Name, Class: "netadmin", Flags: allFlags,
			Vhost: s.cfg.Services.AdminVhost, Hosts: s.adminHosts(), PassHash: s.cfg.Services.AdminPassword}
		if !s.svc.Off() {
			// The services server's admin owns the network.
			o.Reach = store.ReachNetwork
		}
		// Their own entry, when they have one, still says how they look:
		// title, WHOIS lines, and the vhost when beeircd.conf names none.
		if own, err := s.store.OperByAccount(a.ID); err == nil && own != nil {
			o.Title, o.Swhois = own.Title, own.Swhois
			if o.Vhost == "" {
				o.Vhost = own.Vhost
			}
		}
		return o, nil
	}
	return s.store.OperByAccount(a.ID)
}

// operLockKey keeps wrong oper passwords apart from wrong NickServ ones.
func operLockKey(id int64) int64 { return -id }

func (s *Server) operUp(c *Client, o *store.Oper) {
	s.operUpView(c, o, s.viewOf(o))
	if s.svc.Off() && o.AccountID == 0 {
		// The admin from beeircd.conf on a leaf: their own entry (title,
		// WHOIS lines, vhost) is on the services server, so ask for it.
		s.askOperLook(c, o.Account)
	}
}

// operUpView opers c up with v; o names the entry (its account). On a
// leaf v comes from the services server (o.AccountID 0: no account here).
func (s *Server) operUpView(c *Client, o *store.Oper, v operView) {
	u := c.user
	was, wasReach := c.operFlags, c.operReach
	c.operFlags, c.operTitle, c.operAccount, c.operSwhois, c.operClass = v.flags, v.title, o.AccountID, v.swhois, v.class
	c.operReach = v.reach
	u.OperClass, u.OperName = v.class, o.Account // ~O: and ~oper: bans
	s.opers[c] = true
	c.noLag.Store(true)
	s.showOperVhost(c, v.vhost)
	if u.Modes['o'] {
		if was != v.flags {
			s.notice(c, "*** Your oper flags are now "+describeFlags(v.flags))
		}
		if wasReach != v.reach {
			s.notice(c, "*** Your admin reach is now "+s.reachWords(v.reach))
		}
		// Also when only the title, the WHOIS lines or the reach changed.
		s.linkOperInfo(nil, u.UID, v.class, v.flags, s.ownLook(v.title, v.swhois, v.reach))
		return
	}
	c.snomask = snomaskDefault
	s.emit(&state.UserMode{UID: u.UID, Changes: umodes(true, "os")})
	s.linkOperInfo(nil, u.UID, v.class, v.flags, s.ownLook(v.title, v.swhois, v.reach))
	s.reply(c, irc.RplYoureOper, "You are now an IRC operator")
	s.replySnomask(c)
	if v.class != "" {
		s.notice(c, "*** Oper class "+v.class+": "+describeFlags(v.flags))
	} else {
		s.notice(c, "*** Oper flags: "+describeFlags(v.flags))
	}
	s.sno('o', "%s", snoOperUp(snoWho(u), s.operRank(v.class, v.title), o.Account))
	s.svc.SendOperNews(c.uid)
	s.operExtras(c)
}

// deoper takes oper status away. why "" means quietly.
func (s *Server) deoper(c *Client, why string) {
	u := c.user
	if u == nil || !c.isOper() && !u.Modes['o'] {
		return
	}
	c.operFlags, c.operTitle, c.operAccount, c.operSwhois, c.operClass = "", "", 0, nil, ""
	c.operReach = ""
	u.OperClass, u.OperName = "", ""
	c.operVia = nil
	c.snomask = ""
	delete(s.opers, c)
	c.noLag.Store(false)
	s.showOperVhost(c, "")
	gone := "os"
	for _, m := range []byte(operOnlyModes) {
		if u.Modes[m] {
			gone += string(m)
		}
	}
	s.emit(&state.UserMode{UID: u.UID, Changes: umodes(false, gone)})
	s.linkOperInfo(nil, u.UID, "", "", "")
	if why != "" {
		s.notice(c, "*** "+why)
	}
	s.sno('o', "%s logged out of their server operator account.", snoWho(u))
}

// recheckOpers runs after the oper entry of account id changed: everyone
// opered with it gets the new flags, or loses oper when the entry is gone
// or no longer covers their host.
func (s *Server) recheckOpers(id int64) {
	var o *store.Oper
	if a, err := s.store.AccountByID(id); err == nil && a != nil {
		o, _ = s.operEntry(a)
	}
	for _, c := range s.clients {
		if c.user == nil || c.operAccount != id {
			continue
		}
		switch {
		case o == nil:
			s.deoper(c, "Your oper entry was removed, so you are no longer an operator.")
		case o.Disabled != "":
			s.deoper(c, "Your oper entry was disabled ("+o.Disabled+"), so you are no longer an operator.")
		case !operHostOK(o, c.user):
			s.deoper(c, "Your oper entry no longer covers your host, so you are no longer an operator.")
		default:
			s.operUp(c, o)
		}
	}
	s.recheckRemoteOpers(id, "")
}

// sno sends a server notice with letter to the opers whose snomask has
// it, and writes it to the log.
func (s *Server) sno(letter byte, format string, a ...any) {
	text := fmt.Sprintf(format, a...)
	s.log.Print(text)
	s.snoOnly(letter, text)
}

// snoOnly sends a server notice with letter without logging it (for
// things the log already has).
func (s *Server) snoOnly(letter byte, text string) {
	s.rpcLog(text, snoSubsystem(letter))
	s.snoticeOpers(letter, text)
}

// lnotice is a server notice about a server link (letter l), worded like
// InspIRCd 4's, with server names in bold (\x02). The log and the admin
// API get it without the bold, the admin API under its link subsystem.
func (s *Server) lnotice(format string, a ...any) {
	text := fmt.Sprintf(format, a...)
	plain := strings.ReplaceAll(text, "\x02", "")
	s.log.Print(plain)
	s.rpcLog(plain, "link")
	s.snoticeOpers('l', text)
}

// snoticeOpers sends text to the opers with +s whose snomask has letter.
func (s *Server) snoticeOpers(letter byte, text string) {
	for c := range s.opers {
		if c.wantsSno(letter) {
			s.notice(c, "*** "+snoCategory(letter)+": "+text)
		}
	}
}

// needFlag checks that c is an oper with flag f, answering as sv (or with a
// numeric when sv is nil).
func (s *Server) needFlag(c *Client, sv *state.User, f byte) bool {
	if c.can(f) {
		return true
	}
	if sv == nil {
		if c.isOper() {
			s.reply(c, irc.ErrNoPrivileges, fmt.Sprintf("Permission denied: you need oper flag %c", f))
		} else {
			s.reply(c, irc.ErrNoPrivileges, "Permission denied: you're not an IRC operator")
		}
		return false
	}
	s.botReply(c, sv, fmt.Sprintf("You need oper flag %c (%s) for that.", f, flagNames[f]))
	return false
}

// /OPER <name> <oper password>: name is the oper's registered nick, the
// password is their own oper password (not the NickServ one).
func (s *Server) cmdOper(c *Client, m irc.Message) {
	u := c.user
	name, pw := m.Params[0], m.Params[1]
	// Like UnrealIRCd: already opered is answered before any password work,
	// so it costs nothing and never counts as a failed attempt.
	if u.Modes['o'] {
		as := ""
		if a, _ := s.store.AccountByID(c.operAccount); a != nil {
			as = "as " + a.Name
			if c.operClass != "" {
				as += ", class " + c.operClass
			}
			as = " (" + as + ")"
		}
		s.stdReply(c, "FAIL", "OPER", "ALREADY_OPER", "You are already an IRC operator"+as+". To oper again, de-oper first: /mode "+u.Nick+" -o", "")
		return
	}
	if s.links.noop {
		s.reply(c, irc.ErrNoOperHost, "No IRC operators on this server for now (NOOP)")
		return
	}
	a, err := s.store.AccountByNick(name)
	if err != nil {
		s.log.Printf("services database: %v", err)
		return
	}
	var o *store.Oper
	if a == nil {
		a, o = s.leafAdmin(u, name)
	}
	if a == nil && s.svc.Off() {
		s.operRelayTo(c, name, pw) // the entries are on the services server
		return
	}
	if a != nil && o == nil {
		if o, err = s.operEntry(a); err != nil {
			s.log.Printf("services database: %v", err)
			return
		}
	}
	if a == nil && s.cfg.Services.Admin != "" && irc.EqualFold(name, s.cfg.Services.Admin) {
		// A fresh install: the admin from beeircd.conf has no account yet,
		// and "from this host" sent people to check their hosts.
		s.reply(c, irc.ErrNoOperHost, "No account "+s.cfg.Services.Admin+" yet: register it with NickServ (and log in), then /oper again")
		s.operFail('o', u, name, "no account with that name exists")
		return
	}
	if o == nil || !operHostOK(o, u) {
		s.reply(c, irc.ErrNoOperHost, "No oper entry for you from this host")
		if o == nil {
			s.operFail('o', u, name, "no account with that name exists")
		} else {
			s.operFail('o', u, o.Account, "they are connecting from the wrong user@host")
		}
		return
	}
	if o.Disabled != "" {
		s.reply(c, irc.ErrNoOperHost, "Your oper entry is disabled: "+o.Disabled)
		s.operFail('o', u, o.Account, "their oper account is disabled")
		return
	}
	if len(o.CertFPs) > 0 {
		if !certMatches(o.CertFPs, u.CertFP) {
			s.reply(c, irc.ErrNoOperHost, "No oper entry for you from this host")
			s.operFail('o', u, o.Account, "they are using the wrong TLS client certificate")
			return
		}
		if o.PassHash == "" { // the certificate alone, like UnrealIRCd's certfp blocks
			s.operUp(c, o)
			return
		}
	}
	if o.PassHash == "" && !s.outsideOpers() {
		s.firstOperPassword(c, a, o, pw)
		return
	}
	s.svc.CheckOper(&c.pwBusy, func() bool { return c.closed }, operLockKey(a.ID), c.ip, a.Name, o.PassHash, pw, func(r services.PwResult) {
		switch r {
		case services.PwOK:
			s.operUp(c, o)
		case services.PwLocked:
			s.reply(c, irc.ErrPasswdMismatch, "Too many wrong passwords. Try again in "+services.RoundUp(s.lockedFor(operLockKey(a.ID), c.ip)))
		case services.PwBusy:
			s.stdReply(c, "FAIL", "OPER", "TRY_AGAIN", "Still checking your last password. Try again in a moment.", "")
		case services.PwDown:
			s.reply(c, irc.ErrPasswdMismatch, "The login server can't be reached right now. Try again in a moment.")
			s.operFail('o', u, o.Account, "the login server can't be reached")
		default:
			s.reply(c, irc.ErrPasswdMismatch, s.cfg.Messages.PasswordText())
			s.operFail('o', u, o.Account, "they specified the wrong password")
		}
	})
}

// leafAdmin is the admin's oper entry on a server whose services are off
// (a leaf): accounts live on the services server, so there is none here
// to look up. The admin from beeircd.conf may still /oper with its
// admin_password, once logged in (on the services server) to the account
// of that name.
func (s *Server) leafAdmin(u *state.User, name string) (*store.Account, *store.Oper) {
	admin := s.cfg.Services.Admin
	if !s.svc.Off() || admin == "" || s.cfg.Services.AdminPassword == "" ||
		!strings.EqualFold(name, admin) || !strings.EqualFold(u.Account, admin) {
		return nil, nil
	}
	a := &store.Account{Name: admin}
	return a, &store.Oper{Account: admin, Class: "netadmin", Flags: allFlags,
		Vhost: s.cfg.Services.AdminVhost, Hosts: s.adminHosts(), PassHash: s.cfg.Services.AdminPassword}
}

// firstOperPassword handles /oper for an entry without a password. Only
// the admin from beeircd.conf, identified to their account, may set it this
// way; everyone else gets theirs from AdminServ.
func (s *Server) firstOperPassword(c *Client, a *store.Account, o *store.Oper, pw string) {
	if !s.isAdminAccount(a) {
		s.reply(c, irc.ErrNoOperHost, "No oper password is set for "+o.Account+" yet")
		s.notice(c, "*** An admin sets it: /as oper "+o.Account+" set password <password>")
		return
	}
	// Without admin_hosts anyone could register the admin's nick first and
	// set the password: then it must be in the config.
	if len(s.cfg.Services.AdminHosts) == 0 {
		s.reply(c, irc.ErrNoOperHost, "No oper password is set for "+o.Account+" yet")
		s.notice(c, "*** Put the admin's oper password in beeircd.conf: [services] admin_password from `beeircd mkpasswd`, then rehash. "+
			"(With admin_hosts set, a first /oper from those hosts may set it instead.)")
		s.operFail('o', c.user, o.Account, "admin_password is empty and admin_hosts is not set")
		return
	}
	if s.accountID(c) != a.ID {
		s.reply(c, irc.ErrNoOperHost, "No oper password is set for "+o.Account+" yet")
		s.notice(c, "*** Identify to "+a.Name+" first; your first /oper then sets the admin oper password.")
		return
	}
	if len(pw) < minOperPassword {
		s.stdReply(c, "FAIL", "OPER", "WEAK_PASSWORD", fmt.Sprintf("Pick an oper password of at least %d characters, different from your NickServ one.", minOperPassword), "")
		return
	}
	s.hashPassword(c, pw, func(hash string) {
		if err := s.saveAdminPassword(hash); err != nil {
			s.log.Printf("saving the admin oper password: %v", err)
			s.stdReply(c, "FAIL", "OPER", "INTERNAL_ERROR", "Couldn't save the oper password to beeircd.conf: "+err.Error(), "")
			return
		}
		o.PassHash = hash
		s.notice(c, "*** Your oper password is set and saved to beeircd.conf. Use it with /oper from now on.")
		s.operUp(c, o)
	})
}

const minOperPassword = 8

// saveAdminPassword writes the admin's oper password hash to beeircd.conf.
func (s *Server) saveAdminPassword(hash string) error {
	if s.cfg.Path == "" {
		return fmt.Errorf("the server wasn't started from a config file")
	}
	fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		d.Set("services", "admin_password", config.Quote(hash))
		return nil
	})
	if err != nil {
		return err
	}
	s.cfg.Services.AdminPassword = fresh.Services.AdminPassword
	return nil
}

// /KILL <nick> [reason]
func (s *Server) cmdKill(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'k') {
		return
	}
	t := s.net.UserByNick(m.Params[0])
	if t == nil {
		s.reply(c, irc.ErrNoSuchNick, m.Params[0], "No such nick/channel")
		return
	}
	if t.Service {
		s.reply(c, irc.ErrCantKillServer, "You can't kill a service")
		return
	}
	reason := m.Param(1)
	if reason == "" {
		reason = "No reason"
	}
	s.killUser(t, c.user.Nick, reason)
}

// killUser disconnects u, as by is the oper or service doing it.
func (s *Server) killUser(u *state.User, by, reason string) {
	tc := s.clientOf(u)
	reason = irc.Truncate(unwrapKill(reason), s.cfg.Limits.KickLen)
	if tc == nil {
		if s.linkOf(u.UID) != nil {
			s.svc.LogKill(u, by, reason)
			s.killRemote(u, by, reason)
		}
		return
	}
	s.svc.LogKill(u, by, reason)
	src, shown := by, s.killedBy(by)
	if shown != by {
		src = s.cfg.Server.Name // [messages] hide_killed_by: not the oper
	}
	tc.send(irc.Message{Source: src, Command: "KILL", Params: []string{u.Nick, reason}, Trailing: true}.String())
	s.sno('k', "Local kill by %s: %s (%s)", by, snoRealMask(u), reason)
	s.quit(tc, "Killed ("+shown+" ("+reason+"))")
}

// unwrapKill strips any "Killed (<by> (" ... "))" wrappers a KILL reason
// already carries (InspIRCd sends them on), so it is wrapped only once.
func unwrapKill(reason string) string {
	for strings.HasPrefix(reason, "Killed (") && strings.HasSuffix(reason, "))") {
		inner := reason[len("Killed (") : len(reason)-2]
		i := strings.Index(inner, " (")
		if i < 0 {
			break
		}
		reason = inner[i+2:]
	}
	return reason
}

// /WALLOPS <text> goes to everyone with +w.
func (s *Server) cmdWallops(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'g') {
		return
	}
	line := irc.Message{Source: c.user.Prefix(), Command: "WALLOPS", Params: []string{m.Params[0]}, Trailing: true}.String()
	for _, oc := range s.clients {
		if oc.user != nil && oc.user.Modes['w'] {
			oc.send(line)
		}
	}
}

// /GLOBOPS <text> is oper chat: everyone with the g notice letter here gets
// "*** GLOBOPS: From <nick>: <text>", and the other servers get it as
// letter G.
func (s *Server) cmdGlobops(c *Client, m irc.Message) {
	if !s.needOper(c) {
		return
	}
	text := strings.Join(m.Params, " ")
	s.sno('g', "From %s: %s", c.user.Nick, text)
	s.linkBroadcast(nil, irc.Message{Source: c.uid, Command: "GLOBOPS", Params: []string{text}, Trailing: true}.String())
}

// sessions counts the connections from ip.
func (s *Server) sessions(ip string) int { return s.perIP[ip] }

// outsideOpers reports whether oper passwords are asked from the outside
// login source ([auth] opers).
func (s *Server) outsideOpers() bool { return s.cfg.Auth.On() && s.cfg.Auth.Opers }

// hashPassword hashes pw off the loop for c and calls done with the hash.
func (s *Server) hashPassword(c *Client, pw string, done func(hash string)) {
	if c.pwBusy {
		s.stdReply(c, "FAIL", "*", "TRY_AGAIN", "Still busy with your last password. Try again in a moment.", "")
		return
	}
	s.svc.HashSecret(&c.pwBusy, func() bool { return c.closed }, pw, func(h string, err error) {
		if err != nil {
			s.log.Printf("hashing a password: %v", err)
			s.stdReply(c, "FAIL", "*", "INTERNAL_ERROR", "Something went wrong on the server. Please try again in a moment.", "")
			return
		}
		done(h)
	})
}

package server

import (
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// Oper classes. What an oper may do and how they look is their
// class (an [[operclass]] or a built-in one) with the entry's own extras on
// top: more flags, and a title, vhost or swhois lines of its own.

// operView is an oper entry as it applies: class plus entry.
type operView struct {
	class  string
	flags  string
	title  string
	vhost  string
	swhois []string
	reach  string // store.ReachNetwork or "" (home)
}

// cleanReach keeps only the reach values there are: network, else home.
func cleanReach(r string) string {
	if r == store.ReachNetwork {
		return r
	}
	return ""
}

// viewOf works out what entry o gives.
func (s *Server) viewOf(o *store.Oper) operView {
	v := operView{class: o.Class, flags: o.Flags, title: o.Title, vhost: o.Vhost, swhois: o.Swhois, reach: cleanReach(o.Reach)}
	if o.Class != "" {
		if oc, ok := s.cfg.Class(o.Class); ok {
			v.class = oc.Name
			v.flags = oc.Flags + o.Flags
			if v.title == "" {
				v.title = oc.Title
			}
			if v.vhost == "" {
				v.vhost = oc.Vhost
			}
			if len(v.swhois) == 0 {
				v.swhois = oc.Swhois
			}
		}
	}
	v.flags, _ = cleanFlags(v.flags)
	return v
}

// operHostOK reports whether u connects from a host on the oper entry:
// user@host masks with globs or CIDR, against the real host, the IP and
// the shown host.
func operHostOK(o *store.Oper, u *state.User) bool {
	for _, m := range o.Hosts {
		if irc.MatchUserHost(m, u.TrueIdent(), u.RealHost, u.IP, u.Host) {
			return true
		}
	}
	return false
}

// adminHosts are where the config admin may /oper from ("*@*" when
// admin_hosts is empty).
func (s *Server) adminHosts() []string {
	var out []string
	for _, h := range s.cfg.Services.AdminHosts {
		if m, ok := operMask(h); ok {
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return []string{"*@*"}
	}
	return out
}

// whoisOperText is the 313 line: a title in UnrealIRCd's form ("is a
// Network Administrator") as it is, an older short title in brackets.
func whoisOperText(title string) string {
	switch {
	case title == "":
		return "is an IRC Operator"
	case strings.HasPrefix(strings.ToLower(title), "is "):
		return title
	}
	return "is an IRC Operator (" + title + ")"
}

// operRank is an oper's one rank line in WHOIS and the lines of their own
// that follow it. An oper without a title whose first own line
// reads like one ("is the Network Overwatch") has that as their rank, and
// a line that only repeats the rank is left out. tag, the [server] oper_tag
// of the oper's own server, like "(IRCop)", comes after the rank.
func operRank(title string, swhois []string, tag string) (rank string, own []string) {
	if title == "" && len(swhois) > 0 && strings.HasPrefix(strings.ToLower(swhois[0]), "is ") {
		title, swhois = swhois[0], swhois[1:]
	}
	rank = whoisOperText(title)
	for _, l := range swhois {
		if !strings.EqualFold(strings.TrimSpace(l), rank) {
			own = append(own, l)
		}
	}
	if tag != "" {
		rank += " " + tag
	}
	return rank, own
}

// showOperVhost puts the oper vhost on c, or takes an old one off.
func (s *Server) showOperVhost(c *Client, vhost string) {
	u := c.user
	switch {
	case vhost != "" && vhost != u.Host:
		c.operVhost = vhost
		s.emit(&state.HostChange{UID: u.UID, Host: vhost})
		s.reply(c, irc.RplHostHidden, vhost, "is now your displayed host")
	case vhost != "":
		c.operVhost = vhost
	case c.operVhost != "":
		c.operVhost = ""
		s.svc.RestoreHost(c.uid)
	}
}

// coversOper reports whether c holds every flag oper entry o gives, so it
// may change or remove the entry (or put it back with UNDO). Otherwise c
// is told why not.
func (s *Server) coversOper(c *Client, o *store.Oper) bool {
	eff := s.viewOf(o).flags
	for i := 0; i < len(eff); i++ {
		if !c.can(eff[i]) {
			s.as(c, "You can't change %s: they have flag %c and you don't.", o.Account, eff[i])
			return false
		}
	}
	// Network reach is above home reach: only network admins (or the
	// owner) change an entry that has it.
	if o.Network() && c.operReach != store.ReachNetwork && !s.isOwner(c) {
		s.as(c, "You can't change %s: their admin reach is the whole network and yours isn't.", o.Account)
		return false
	}
	return true
}

// certMatches reports whether fp (the user's TLS client certificate
// fingerprint) is one of fps.
func certMatches(fps []string, fp string) bool {
	if fp == "" {
		return false
	}
	for _, f := range fps {
		if strings.EqualFold(f, fp) {
			return true
		}
	}
	return false
}

// certFPs reads up to 5 SHA-256 fingerprints (hex, colons allowed) into
// lower-case hex.
func certFPs(words []string) ([]string, bool) {
	var out []string
	for _, w := range words {
		fp := strings.ToLower(strings.ReplaceAll(w, ":", ""))
		if len(fp) != 64 || strings.Trim(fp, "0123456789abcdef") != "" {
			return nil, false
		}
		out = append(out, fp)
	}
	return out, len(out) > 0 && len(out) <= 5
}

package server

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
)

// Oper tools other servers have: SAKICK, SAQUIT, CLEARCHAN, NICKLOCK,
// NICKUNLOCK, SETIDLE, CHECK, TLINE and ALLTIME (InspIRCd), TRACE, TSCTL,
// SDESC and JUMPSERVER (UnrealIRCd).

const (
	rplRedir        = "010"
	rplTraceOper    = "204"
	rplTraceUser    = "205"
	rplTraceServer  = "206"
	rplTraceEnd     = "262"
	rplCheck        = "802"
	rplIdleTimeSet  = "944"
	rplNickLockOff  = "945"
	errNickNotLock  = "946"
	rplNickLockOn   = "947"
	errInvalidIdle  = "948"
	maxServerDesc   = 50
	clearChanBanFor = time.Hour
)

func init() {
	for name, cmd := range map[string]command{
		"SAKICK":     {2, false, (*Server).cmdSakick},
		"SAQUIT":     {2, false, (*Server).cmdSaquit},
		"CLEARCHAN":  {1, false, (*Server).cmdClearchan},
		"NICKLOCK":   {2, false, (*Server).cmdNicklock},
		"NICKUNLOCK": {1, false, (*Server).cmdNickunlock},
		"SETIDLE":    {1, false, (*Server).cmdSetidle},
		"TRACE":      {0, false, (*Server).cmdTrace},
		"CHECK":      {1, false, (*Server).cmdCheck},
		"TLINE":      {1, false, (*Server).cmdTline},
		"TSCTL":      {0, false, (*Server).cmdTsctl},
		"ALLTIME":    {0, false, (*Server).cmdAlltime},
		"SDESC":      {1, false, (*Server).cmdSdesc},
		"JUMPSERVER": {0, false, (*Server).cmdJumpserver},
	} {
		commands[name] = cmd
	}
	for name, lines := range map[string][]string{
		"SAKICK":     {"SAKICK <#channel> <nick> [reason]", "Kicks someone from a channel as the server, whatever their status there (opers, flag a)."},
		"SAQUIT":     {"SAQUIT <nick> <reason>", "Makes someone quit with the reason you give, as if they left by themselves (opers, flag a)."},
		"CLEARCHAN":  {"CLEARCHAN <#channel> [KICK|KILL|G|Z] [reason]", "Empties a channel: everyone but you, IRC operators and services is kicked (the default), killed, or banned from the network for an hour by host (G) or IP (Z). Opers, flag a."},
		"NICKLOCK":   {"NICKLOCK <nick> <newnick>", "Changes someone's nick and stops them changing it until NICKUNLOCK or until they reconnect (opers, flag a)."},
		"NICKUNLOCK": {"NICKUNLOCK <nick>", "Lets someone change their nick again after NICKLOCK (opers, flag a)."},
		"SETIDLE":    {"SETIDLE <time>", "Sets your own idle time as WHOIS shows it, like 90 (seconds), 30m or 2h (opers)."},
		"TRACE":      {"TRACE [server]", "Lists the connections of a server: people, opers and linked servers (opers; everyone else sees only themselves)."},
		"CHECK":      {"CHECK <nick|#channel|mask>", "Shows everything the server knows about a person or channel, or who matches a nick!user@host or IP mask (opers)."},
		"TLINE":      {"TLINE <user@host>", "Counts how many people a ban mask would hit, by host and by IP, without banning anyone (opers)."},
		"TSCTL":      {"TSCTL ALLTIME", "Shows the clock of every server on the network, to spot one that is off (opers)."},
		"ALLTIME":    {"ALLTIME", "The same as TSCTL ALLTIME."},
		"SDESC":      {"SDESC <description>", "Changes this server's description (LINKS, WHOIS) until the next restart or rehash (opers, flag a)."},
		"JUMPSERVER": {"JUMPSERVER <server[:port]> [<tls server[:port]>] <NEW|ALL> [reason] | OFF", "Sends people to another server (numeric 010) before maintenance: NEW redirects whoever connects from now on, ALL also everyone connected now except opers. JUMPSERVER alone shows the setting, OFF ends it (opers, flag a)."},
	} {
		helpTopics[name] = lines
	}
}

// needOper checks that c is an IRC operator (any flags).
func (s *Server) needOper(c *Client) bool {
	if c.isOper() {
		return true
	}
	s.reply(c, irc.ErrNoPrivileges, "Permission denied: you're not an IRC operator")
	return false
}

// opUser finds the person an oper command is about, here or on another
// server (not a service).
func (s *Server) opUser(c *Client, nick string) *state.User {
	t := s.userByUIDOrNick(nick)
	switch {
	case t == nil:
		s.reply(c, irc.ErrNoSuchNick, nick, "No such nick/channel")
	case t.Service:
		s.reply(c, irc.ErrNoPrivileges, "Cannot use this command on a network service")
	default:
		return t
	}
	return nil
}

// ---- commands that run on the server of the person they are about ----

// relayCmds are commands only someone's own server can carry out. They
// travel there as ":<uid> CMD ..." and run with a stand-in for the
// sender; the value is which parameter names the person.
var relayCmds = map[string]int{
	"SAJOIN": 0, "SAPART": 0, "SANICK": 0, "SAQUIT": 0, "NICKLOCK": 0, "NICKUNLOCK": 0,
	"REMOVE": 1,
}

// relayOper passes an oper command about someone on another server to
// that server; false when the person is here (or unknown, which the
// command says itself). beeOnly: UnrealIRCd has no such command.
func (s *Server) relayOper(c *Client, m irc.Message, beeOnly bool) bool {
	idx := relayCmds[m.Command]
	if idx >= len(m.Params) {
		return false
	}
	t := s.userByUIDOrNick(m.Params[idx])
	if t == nil || t.Service || s.ours(t.UID) {
		return false
	}
	o := s.linkOf(t.UID)
	switch {
	case o == nil || !o.up || o.closed:
		s.reply(c, irc.ErrNoSuchNick, m.Params[idx], "No such nick/channel")
	case o.bridge != nil && !bridgeCarries[m.Command] || beeOnly && !o.peer.Bee:
		s.notice(c, "*** "+m.Command+" can't reach "+t.Nick+": "+t.Server+" is behind a link that doesn't carry it")
	case m.Command == "SANICK" && o.bridge == nil && !o.peer.Bee:
		// UnrealIRCd has no SANICK: its own server renames them when
		// services ask (SVSNICK), and this server speaks as services.
		nick := m.Param(1)
		switch {
		case !irc.ValidNick(nick, s.cfg.Limits.NickLen) || services.IsReserved(nick):
			s.stdReply(c, "FAIL", "SANICK", "INVALID_NICK", "Invalid nickname: '"+nick+"'", "", nick)
		case !irc.EqualFold(nick, t.Nick) && s.net.NickInUse(nick):
			s.reply(c, irc.ErrNicknameInUse, nick, "Nickname is already in use")
		case s.sendRemote(t.UID, &link.ForceNick{Source: s.svcSource(), UID: t.UID, Nick: nick, TS: time.Now().Unix()}):
			s.sno('a', "%s used SANICK to change %s (on %s) to %s", c.user.Nick, t.Nick, t.Server, nick)
		}
	case o.bridge != nil && m.Command != "SANICK":
		// InspIRCd takes one channel in each SAJOIN or SAPART.
		for _, name := range strings.Split(m.Params[1], ",") {
			if name == "" {
				continue
			}
			line := ":" + c.uid + " " + m.Command + " " + t.UID + " " + name
			if r := m.Param(2); r != "" && m.Command == "SAPART" {
				line += " :" + r
			}
			o.send(line)
		}
		s.sno('a', "%s used %s on %s (on %s): %s", c.user.Nick, m.Command, t.Nick, t.Server, strings.Join(m.Params[1:], " "))
	default:
		p := append([]string{}, m.Params...)
		p[idx] = t.UID
		o.send(":" + c.uid + " " + m.Command + " " + strings.Join(p[:len(p)-1], " ") + " :" + p[len(p)-1])
		s.sno('a', "%s used %s on %s (on %s): %s", c.user.Nick, m.Command, t.Nick, t.Server, strings.Join(m.Params[1:], " "))
	}
	return true
}

// relayedIn handles a relayCmds line from a user elsewhere: run here when
// it is about one of ours, sent on when not. false: not such a line (a
// server sent it, like services' own SAJOIN).
func (s *Server) relayedIn(l *linkConn, m irc.Message) bool {
	idx, ok := relayCmds[m.Command]
	if !ok || !isUID(m.Source) || s.net.UserByUID(m.Source) == nil {
		return false
	}
	if !s.beeLink(m.Source) {
		// An UnrealIRCd or InspIRCd oper: their server checked their
		// rights, and we don't know their flags.
		switch m.Command {
		case "SAJOIN", "SAPART":
			return false // joined and parted as before
		case "SANICK":
			s.farSanick(l, m)
			return true
		}
	}
	if idx >= len(m.Params) {
		return true
	}
	t := s.userByUIDOrNick(m.Params[idx])
	if t == nil {
		return true
	}
	if !s.ours(t.UID) {
		if o := s.linkOf(t.UID); o != nil && o != l {
			o.send(m.String())
		}
		return true
	}
	m.Params[idx] = t.Nick
	cmd := commands[m.Command]
	if len(m.Params) < cmd.min {
		return true
	}
	s.runFor(m.Source, func(c *Client) { cmd.run(s, c, m) })
	return true
}

// bridgeCarries are the relayCmds an InspIRCd link carries too.
var bridgeCarries = map[string]bool{"SAJOIN": true, "SAPART": true, "SANICK": true}

// farSanick is SANICK from an oper of another kind of server.
func (s *Server) farSanick(l *linkConn, m irc.Message) {
	if len(m.Params) < 2 {
		return
	}
	t, from := s.userByUIDOrNick(m.Params[0]), s.net.UserByUID(m.Source)
	if t == nil || from == nil {
		return
	}
	if !s.ours(t.UID) {
		if o := s.linkOf(t.UID); o != nil && o != l && (o.peer.Bee || o.bridge != nil) {
			o.send(":" + m.Source + " SANICK " + t.UID + " " + m.Params[1])
		}
		return
	}
	nick, old := m.Params[1], t.Nick
	if !irc.ValidNick(nick, s.cfg.Limits.NickLen) || services.IsReserved(nick) || (!irc.EqualFold(nick, old) && s.net.NickInUse(nick)) {
		host{s}.ServerNotice(from.UID, "*** SANICK: "+old+" can't be renamed to "+nick)
		return
	}
	if err := s.emit(&state.NickChange{UID: t.UID, Nick: nick, TS: time.Now().Unix()}); err != nil {
		return
	}
	s.sno('a', "%s used SANICK to change %s to %s", from.Nick, old, nick)
}

// ---- SA commands ----

// cmdSakick is SAKICK #chan nick [reason] (oper flag a).
func (s *Server) cmdSakick(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	ch := s.net.Channel(m.Params[0])
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, m.Params[0], "No such channel")
		return
	}
	t := s.opUser(c, m.Params[1])
	if t == nil {
		return
	}
	if ch.Member(t) == nil {
		s.reply(c, irc.ErrUserNotInChannel, t.Nick, ch.Name, "They aren't on that channel")
		return
	}
	reason := irc.Truncate(m.Param(2), s.cfg.Limits.KickLen)
	if reason == "" {
		reason = c.user.Nick
	}
	name, nick := ch.Name, t.Nick
	s.emit(&state.Kick{UID: t.UID, Channel: name, Reason: reason})
	s.sno('a', "%s used SAKICK to kick %s from %s (%s)", c.user.Nick, nick, name, reason)
}

// cmdSaquit is SAQUIT nick reason (oper flag a).
func (s *Server) cmdSaquit(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	t := s.opUser(c, m.Params[0])
	if t == nil {
		return
	}
	reason := irc.Truncate(m.Params[1], s.cfg.Limits.KickLen)
	if reason == "" {
		s.reply(c, irc.ErrNeedMoreParams, "SAQUIT", "Not enough parameters")
		return
	}
	if tc := s.clientOf(t); tc != nil {
		s.sno('a', "%s used SAQUIT to make %s quit (%s)", c.user.Nick, t.Nick, reason)
		s.quit(tc, reason)
		return
	}
	if o := s.linkOf(t.UID); o != nil && o.peer.Bee {
		s.relayOper(c, m, true)
		return
	}
	// Other software has no SAQUIT: the nearest thing is a kill.
	s.killUser(t, c.user.Nick, reason)
}

// cmdClearchan is CLEARCHAN #chan [KICK|KILL|G|Z] [reason] (oper flag a).
func (s *Server) cmdClearchan(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	ch := s.net.Channel(m.Params[0])
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, m.Params[0], "No such channel")
		return
	}
	how, args := "KICK", m.Params[1:]
	if len(args) > 0 {
		switch w := strings.ToUpper(args[0]); w {
		case "KICK", "KILL", "G", "Z":
			how, args = w, args[1:]
		}
	}
	reason := irc.Truncate(strings.Join(args, " "), s.cfg.Limits.KickLen)
	if reason == "" {
		reason = "Clearing channel"
	}
	var targets []*state.User
	for _, mem := range ch.Members {
		if u := mem.User; u != c.user && !u.Service && !u.Modes['o'] {
			targets = append(targets, u)
		}
	}
	sort.Slice(targets, func(i, k int) bool { return targets[i].UID < targets[k].UID })
	name, by := ch.Name, c.user.Nick
	s.sno('a', "%s used CLEARCHAN %s on %s (%d to remove): %s", by, how, name, len(targets), reason)
	for _, t := range targets {
		switch how {
		case "KICK":
			if ch := s.net.Channel(name); ch != nil && ch.Member(t) != nil {
				s.emit(&state.Kick{UID: t.UID, Channel: name, Reason: reason})
			}
			continue
		case "G", "Z":
			if t.IP != "" {
				s.svc.OperBan(how == "Z", t.IP, reason, by, clearChanBanFor)
			}
		}
		if t := s.net.UserByUID(t.UID); t != nil {
			s.killUser(t, by, reason)
		}
	}
	s.notice(c, fmt.Sprintf("*** CLEARCHAN %s: removed %d from %s", how, len(targets), name))
}

// ---- NICKLOCK ----

// cmdNicklock is NICKLOCK nick newnick (oper flag a).
func (s *Server) cmdNicklock(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) || s.relayOper(c, m, true) {
		return
	}
	t := s.opTarget(c, m.Params[0])
	if t == nil {
		return
	}
	nick := m.Params[1]
	if !irc.ValidNick(nick, s.cfg.Limits.NickLen) || services.IsReserved(nick) {
		s.stdReply(c, "FAIL", "NICKLOCK", "INVALID_NICK", "Invalid nickname: '"+nick+"'", "", nick)
		return
	}
	old := t.user.Nick
	if nick != old {
		if !irc.EqualFold(nick, old) && s.net.NickInUse(nick) {
			s.reply(c, irc.ErrNicknameInUse, nick, "Nickname is already in use")
			return
		}
		if err := s.emit(&state.NickChange{UID: t.uid, Nick: nick, TS: time.Now().Unix()}); err != nil {
			s.reply(c, irc.ErrNicknameInUse, nick, "Nickname is already in use")
			return
		}
	}
	t.nickLocked = true
	s.reply(c, rplNickLockOn, nick, "Nickname now locked.")
	s.notice(t, "*** Your nickname is now "+nick+" and locked: you can't change it until an IRC operator unlocks it.")
	s.sno('a', "%s used NICKLOCK to change and hold the nick of %s to %s", c.user.Nick, old, nick)
}

// cmdNickunlock is NICKUNLOCK nick (oper flag a).
func (s *Server) cmdNickunlock(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) || s.relayOper(c, m, true) {
		return
	}
	t := s.opTarget(c, m.Params[0])
	if t == nil {
		return
	}
	if !t.nickLocked {
		s.reply(c, errNickNotLock, t.user.Nick, "This user's nickname is not locked.")
		return
	}
	t.nickLocked = false
	s.reply(c, rplNickLockOff, t.user.Nick, "Nickname now unlocked.")
	s.notice(t, "*** Your nickname is unlocked: you can change it again.")
	s.sno('a', "%s used NICKUNLOCK on %s", c.user.Nick, t.user.Nick)
}

// cmdSetidle is SETIDLE <seconds|30m|2h> (opers): your own idle time.
func (s *Server) cmdSetidle(c *Client, m irc.Message) {
	if !s.needOper(c) {
		return
	}
	var d time.Duration
	if n, err := strconv.Atoi(m.Params[0]); err == nil {
		d = time.Duration(n) * time.Second
	} else if d, err = parseLife(m.Params[0]); err != nil {
		d = -1
	}
	if d < 0 || d > 10*365*24*time.Hour {
		s.reply(c, errInvalidIdle, "Invalid idle time.")
		return
	}
	c.lastMsg = time.Now().Add(-d)
	s.reply(c, rplIdleTimeSet, "Idle time set.")
	s.sno('a', "%s used SETIDLE to set their idle time to %s", c.user.Nick, d)
}

// ---- TRACE ----

// cmdTrace is TRACE [server].
func (s *Server) cmdTrace(c *Client, m irc.Message) {
	if len(m.Params) > 0 && s.queryElsewhere(c, "TRACE", m.Params[0], "") {
		return
	}
	s.traceHere(c)
}

// traceHere lists this server's connections for c: everything for an
// oper, only themselves for anyone else.
func (s *Server) traceHere(c *Client) {
	now := time.Now()
	line := func(o *Client) {
		u := o.user
		code, kind, class := rplTraceUser, "User", "users"
		if o.isOper() {
			code, kind, class = rplTraceOper, "Oper", orStr(o.operClass, "opers")
		}
		s.replyBare(c, code, kind, class, u.Nick, "["+u.TrueIdent()+"@"+u.RealHost+"]", strconv.FormatInt(int64(now.Sub(o.lastRecv).Seconds()), 10))
	}
	if !c.isOper() {
		if o := s.clients[c.uid]; o != nil && o.user != nil {
			line(o)
		}
		s.reply(c, rplTraceEnd, s.cfg.Server.Name, "End of TRACE")
		return
	}
	var local []*Client
	for _, o := range s.clients {
		if o.user != nil && !o.closed {
			local = append(local, o)
		}
	}
	sort.Slice(local, func(i, k int) bool { return irc.Fold(local[i].user.Nick) < irc.Fold(local[k].user.Nick) })
	for _, o := range local {
		line(o)
	}
	links := s.upLinks(nil)
	sort.Slice(links, func(i, k int) bool { return links[i].peer.Name < links[k].peer.Name })
	for _, o := range links {
		servers, people := 0, 0
		for _, r := range s.links.servers {
			if r.via == o {
				servers++
			}
		}
		for _, u := range s.net.Users() {
			if !u.Service && s.linkOf(u.UID) == o {
				people++
			}
		}
		s.replyBare(c, rplTraceServer, "Serv", "servers", strconv.Itoa(servers)+"S", strconv.Itoa(people)+"C", o.peer.Name, "*!*@"+o.peer.Name,
			strconv.FormatInt(int64(now.Sub(o.since).Seconds()), 10))
	}
	s.reply(c, rplTraceEnd, s.cfg.Server.Name, "End of TRACE")
}

// ---- CHECK and TLINE ----

// cmdCheck is CHECK nick | #channel | mask (opers): numeric 802 lines,
// "key :value", between START and END.
func (s *Server) cmdCheck(c *Client, m irc.Message) {
	if !s.needOper(c) {
		return
	}
	target := m.Params[0]
	out := func(key, val string) { s.reply(c, rplCheck, key, val) }
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }
	out("START", target)
	defer out("END", target)
	if irc.IsChannel(target) {
		ch := s.net.Channel(target)
		if ch == nil {
			out("error", "No such channel")
			return
		}
		modes, args := ch.ModeString(true)
		out("createdat", stamp(time.Unix(ch.TS, 0)))
		if ch.Topic != "" {
			out("topic", ch.Topic)
			out("topic_setby", ch.TopicBy)
			out("topic_setat", stamp(ch.TopicAt))
		}
		out("modes", strings.TrimSpace(modes+" "+strings.Join(args, " ")))
		out("membercount", strconv.Itoa(len(ch.Members)))
		var lines []string
		for _, mem := range ch.Members {
			u := mem.User
			lines = append(lines, mem.AllPrefixes()+u.Nick+"!"+u.TrueIdent()+"@"+u.RealHost+" "+u.Realname)
		}
		sort.Strings(lines)
		for _, l := range lines {
			out("member", l)
		}
		return
	}
	if u := s.net.UserByNick(target); u != nil {
		out("nuh", u.Prefix())
		out("realnuh", u.Nick+"!"+u.TrueIdent()+"@"+u.RealHost)
		out("realname", u.Realname)
		out("modes", u.ModeString())
		out("server", u.Server)
		out("uid", u.UID)
		out("signon", stamp(u.SignOn))
		out("nickts", stamp(time.Unix(u.NickTS, 0)))
		if u.IP != "" {
			out("onip", u.IP)
			if s.repOn() {
				out("reputation", strconv.Itoa(s.repScore(u.IP)))
			}
		}
		if u.Country != "" {
			out("country", u.Country)
		}
		if u.ASN != 0 {
			out("asn", strings.TrimSpace("AS"+strconv.FormatUint(uint64(u.ASN), 10)+" "+u.ASOrg))
		}
		if u.Account != "" {
			out("account", u.Account)
		}
		if u.CertFP != "" {
			out("certfp", u.CertFP)
		}
		if u.Away != "" {
			out("awaymsg", u.Away)
		}
		if u.Modes['o'] {
			class := u.OperClass
			if tc := s.clientOf(u); tc != nil {
				class = tc.operClass
			}
			out("opertype", orStr(class, "oper"))
		}
		if len(u.Groups) > 0 {
			out("groups", strings.Join(u.Groups, " "))
		}
		if tc := s.clientOf(u); tc != nil {
			out("onport", strconv.Itoa(tc.port))
			via := "plain"
			switch {
			case tc.websocket && tc.tls:
				via = "websocket (TLS)"
			case tc.websocket:
				via = "websocket"
			case tc.tls:
				via = "TLS"
			}
			if tc.webirc != "" {
				via += ", WEBIRC " + tc.webirc
			}
			out("connection", via)
			out("lastmsg", stamp(tc.lastMsg))
			if tc.nickLocked {
				out("nicklock", "locked")
			}
		}
		var chans []string
		for _, ch := range u.Channels {
			if mem := ch.Member(u); mem != nil {
				chans = append(chans, mem.AllPrefixes()+ch.Name)
			}
		}
		sort.Strings(chans)
		for len(chans) > 0 {
			n := min(10, len(chans))
			out("onchans", strings.Join(chans[:n], " "))
			chans = chans[n:]
		}
		return
	}
	mask := strings.ToLower(target)
	n := 0
	for _, u := range s.net.Users() {
		if u.Service {
			continue
		}
		hit := u.IP != "" && irc.Match(mask, u.IP)
		for _, h := range []string{u.Host, u.RealHost, u.IP} {
			hit = hit || h != "" && (irc.Match(mask, u.Nick+"!"+u.TrueIdent()+"@"+h) || irc.Match(mask, u.TrueIdent()+"@"+h) || irc.Match(mask, h))
		}
		if !hit {
			continue
		}
		if n++; n <= 100 {
			out("match", strconv.Itoa(n)+" "+u.Nick+"!"+u.TrueIdent()+"@"+u.RealHost+" "+orStr(u.IP, "*")+" "+u.Realname)
		}
	}
	out("matches", strconv.Itoa(n))
}

// cmdTline is TLINE user@host (opers): how many people a mask would hit.
func (s *Server) cmdTline(c *Client, m irc.Message) {
	if !s.needOper(c) {
		return
	}
	mask := strings.ToLower(m.Params[0])
	if !strings.Contains(mask, "@") {
		mask = "*@" + mask
	}
	total, byHost, byIP := 0, 0, 0
	for _, u := range s.net.Users() {
		if u.Service {
			continue
		}
		total++
		switch {
		case irc.MatchUserHost(mask, u.TrueIdent(), u.RealHost, u.Host):
			byHost++
		case u.IP != "" && irc.MatchUserHost(mask, u.TrueIdent(), u.IP):
			byIP++
		}
	}
	hit := byHost + byIP
	if hit == 0 {
		s.notice(c, fmt.Sprintf("*** TLINE: Counted %d user(s). Matched '%s' against nobody.", total, mask))
		return
	}
	s.notice(c, fmt.Sprintf("*** TLINE: Counted %d user(s). Matched '%s' against %d user(s) (%.2f%% of the userbase). %d by hostname and %d by IP address.",
		total, mask, hit, float64(hit)*100/float64(total), byHost, byIP))
}

// ---- TSCTL ALLTIME / ALLTIME ----

func (s *Server) tsLine() string {
	now := time.Now()
	return fmt.Sprintf("*** Server=%s TStime=%d (%s)", s.cfg.Server.Name, now.Unix(), now.UTC().Format("2006-01-02 15:04:05 UTC"))
}

// cmdTsctl is TSCTL ALLTIME (UnrealIRCd).
func (s *Server) cmdTsctl(c *Client, m irc.Message) {
	if !s.needOper(c) {
		return
	}
	if !strings.EqualFold(m.Param(0), "ALLTIME") {
		s.notice(c, "*** TSCTL: use TSCTL ALLTIME to see the clock of every server")
		return
	}
	s.cmdAlltime(c, m)
}

// cmdAlltime asks every server for its clock; each answers by itself.
func (s *Server) cmdAlltime(c *Client, m irc.Message) {
	if !s.needOper(c) {
		return
	}
	s.notice(c, s.tsLine())
	s.linkBroadcast(nil, ":"+c.uid+" TSCTL alltime")
}

// remoteTsctl is TSCTL alltime from an oper elsewhere.
func (s *Server) remoteTsctl(l *linkConn, m irc.Message) {
	u := s.net.UserByUID(m.Source)
	if u == nil || !strings.EqualFold(m.Param(0), "alltime") {
		return
	}
	host{s}.ServerNotice(u.UID, s.tsLine())
	s.linkBroadcast(l, m.String())
}

// ---- SDESC ----

// cmdSdesc is SDESC <text> (oper flag a): this server's description,
// until a restart or rehash.
func (s *Server) cmdSdesc(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	text := strings.TrimSpace(strings.Join(m.Params, " "))
	if text == "" {
		s.reply(c, irc.ErrNeedMoreParams, "SDESC", "Not enough parameters")
		return
	}
	if len(text) > maxServerDesc {
		s.notice(c, fmt.Sprintf("*** SDESC: a server description is at most %d characters", maxServerDesc))
		return
	}
	s.cfg.Server.Description = text
	s.linkBroadcast(nil, ":"+c.uid+" SDESC :"+text)
	s.notice(c, "*** The description of "+s.cfg.Server.Name+" is now: "+text)
	s.sno('a', "Server description for %s is now '%s' (changed by %s)", s.cfg.Server.Name, text, c.user.Nick)
}

// remoteSdesc is SDESC from an oper elsewhere: their server's new
// description.
func (s *Server) remoteSdesc(l *linkConn, m irc.Message) {
	u := s.net.UserByUID(m.Source)
	if u == nil || len(m.Params) == 0 {
		return
	}
	if r := s.links.servers[uidServer(u.UID)]; r != nil {
		r.desc = irc.Truncate(m.Params[len(m.Params)-1], maxServerDesc)
	}
	s.linkBroadcast(l, m.String())
}

// ---- JUMPSERVER ----

// jumpServer is where JUMPSERVER sends people.
type jumpServer struct {
	host, tlsHost string
	port, tlsPort int
	reason        string
}

func (j *jumpServer) String() string {
	out := j.host + ":" + strconv.Itoa(j.port)
	if j.tlsHost != "" {
		out += " (TLS: " + j.tlsHost + ":" + strconv.Itoa(j.tlsPort) + ")"
	}
	return out
}

// jumpAddr reads "server[:port]".
func jumpAddr(v string, defPort int) (string, int, bool) {
	hostPart, port := v, defPort
	if h, p, err := net.SplitHostPort(v); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, false
		}
		hostPart, port = h, n
	}
	if net.ParseIP(hostPart) == nil && !validHostname(hostPart) {
		return "", 0, false
	}
	return hostPart, port, true
}

// cmdJumpserver is JUMPSERVER <server[:port]> [<tls server[:port]>]
// <NEW|ALL> [reason], JUMPSERVER OFF, or alone for the setting (oper
// flag a). It holds until OFF or a restart, on this server only.
func (s *Server) cmdJumpserver(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	args := strings.Fields(strings.Join(m.Params, " "))
	usage := func() {
		s.notice(c, "*** Usage: JUMPSERVER <server[:port]> [<tls server[:port]>] <NEW|ALL> [reason], or JUMPSERVER OFF")
	}
	if len(args) == 0 {
		if s.jump == nil {
			s.notice(c, "*** JumpServer is off: nobody is being redirected.")
		} else {
			s.notice(c, "*** JumpServer is on: new connections are sent to "+s.jump.String()+" ("+s.jump.reason+")")
		}
		return
	}
	if strings.EqualFold(args[0], "OFF") {
		if s.jump == nil {
			s.notice(c, "*** JumpServer is already off.")
			return
		}
		s.jump = nil
		s.sno('a', "%s turned JUMPSERVER off: people can connect here again", c.user.Nick)
		s.notice(c, "*** JumpServer is now off.")
		return
	}
	j := &jumpServer{}
	var ok bool
	if j.host, j.port, ok = jumpAddr(args[0], 6667); !ok {
		s.notice(c, "*** JUMPSERVER: '"+args[0]+"' is not a server name or server:port")
		return
	}
	args = args[1:]
	if len(args) > 0 && !strings.EqualFold(args[0], "NEW") && !strings.EqualFold(args[0], "ALL") {
		if j.tlsHost, j.tlsPort, ok = jumpAddr(args[0], 6697); !ok {
			s.notice(c, "*** JUMPSERVER: '"+args[0]+"' is not a server name or server:port")
			return
		}
		args = args[1:]
	}
	if len(args) == 0 {
		usage()
		return
	}
	all := strings.EqualFold(args[0], "ALL")
	if !all && !strings.EqualFold(args[0], "NEW") {
		usage()
		return
	}
	j.reason = irc.Truncate(strings.Join(args[1:], " "), s.cfg.Limits.KickLen)
	if j.reason == "" {
		j.reason = "This server is sending everyone to " + j.host
	}
	s.jump = j
	who := "new connections"
	if all {
		who = "everyone (and new connections)"
	}
	s.sno('a', "%s set JUMPSERVER: %s go to %s (%s)", c.user.Nick, who, j.String(), j.reason)
	s.notice(c, "*** JumpServer is on: "+who+" go to "+j.String()+". JUMPSERVER OFF ends it.")
	if !all {
		return
	}
	var move []*Client
	for _, o := range s.clients {
		if o.user != nil && !o.closed && !o.isOper() {
			move = append(move, o)
		}
	}
	for _, o := range move {
		s.jumpRedirect(o)
	}
}

// jumpRedirect tells c where to go (010) and disconnects it.
func (s *Server) jumpRedirect(c *Client) {
	j := s.jump
	hostName, port := j.host, j.port
	if c.tls && j.tlsHost != "" {
		hostName, port = j.tlsHost, j.tlsPort
	}
	s.reply(c, rplRedir, hostName, strconv.Itoa(port), "Please use this Server/Port instead")
	s.quit(c, j.reason)
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

const timeFormat = "2006-01-02T15:04:05.000Z"

// maxClientTags is the most bytes of client-only tags (+typing and the
// like) one message may carry.
const maxClientTags = 4094

// outMsg is one message from a user. It is formatted per receiver, because
// tags depend on what each client asked for with CAP.
type outMsg struct {
	msg       irc.Message
	extParams []string          // JOIN parameters for extended-join clients
	tags      map[string]string // client-only tags, sent with message-tags
	msgid     string
	account   string
	bot       bool   // from a +B user: IRCv3 bot tag
	country   string // the sender's country (GeoIP): unrealircd.org/geoip, for opers
	at        time.Time
	needCap   string   // only clients with this capability get it
	multi     []mlPart // the lines of a draft/multiline message

	// Built lines by capability set (see capKey): a channel message is
	// built once per kind of client, not once per member.
	lines [32]string
	built uint32
}

// capKey is which of the capabilities that change a message's text c has.
func (c *Client) capKey() uint8 {
	var k uint8
	if c.caps["extended-join"] {
		k |= 1
	}
	if c.caps["server-time"] {
		k |= 2
	}
	if c.caps["account-tag"] {
		k |= 4
	}
	if c.caps["message-tags"] {
		k |= 8
		if c.isOper() {
			k |= 16 // gets the geoip tag
		}
	}
	return k
}

// out starts a message from u.
func (s *Server) out(u *state.User, cmd string, params ...string) *outMsg {
	return &outMsg{
		msg:     irc.Message{Source: u.Prefix(), Command: cmd, Params: params},
		account: u.Account,
		bot:     u.HasMode('B'),
		country: u.Country,
		at:      time.Now(),
	}
}

// text marks the last parameter as free text.
func (o *outMsg) text() *outMsg {
	o.msg.Trailing = true
	return o
}

// format builds the line for c, ready to queue (clipped, with CRLF);
// false means c must not get it.
func (c *Client) format(o *outMsg) (string, bool) {
	if o.needCap != "" && !c.caps[o.needCap] {
		return "", false
	}
	k := c.capKey()
	if o.built&(1<<k) != 0 {
		return o.lines[k], true
	}
	line := clip(c.build(o)) + crlf
	o.lines[k], o.built = line, o.built|1<<k
	return line, true
}

// build writes o out for c's capabilities.
func (c *Client) build(o *outMsg) string {
	m := o.msg
	if o.extParams != nil && c.caps["extended-join"] {
		m.Params = o.extParams
		m.Trailing = true
	}
	var tags map[string]string
	add := func(k, v string) {
		if tags == nil {
			tags = make(map[string]string)
		}
		tags[k] = v
	}
	if c.caps["server-time"] {
		add("time", o.at.UTC().Format(timeFormat))
	}
	if c.caps["account-tag"] && o.account != "" {
		add("account", o.account)
	}
	if c.caps["message-tags"] {
		if o.msgid != "" {
			add("msgid", o.msgid)
		}
		if o.bot {
			add("bot", "")
		}
		if o.country != "" && c.isOper() {
			add("unrealircd.org/geoip", o.country) // as UnrealIRCd: opers only
		}
		for k, v := range o.tags {
			add(k, v)
		}
	}
	m.Tags = tags
	return m.String()
}

// deliver sends o to c when c may have it.
func (c *Client) deliver(o *outMsg) {
	if o.multi != nil {
		if o.needCap == "" || c.caps[o.needCap] {
			for _, l := range c.mlLines(o) {
				c.queueLine(clip(l) + crlf)
			}
		}
		return
	}
	if line, ok := c.format(o); ok {
		if nj := c.s.netjoin; nj != nil && o.msg.Command == "JOIN" && c.caps["batch"] {
			line = nj.tag(c, line) // a burst from a server link
		}
		if ns := c.s.netsplit; ns != nil && o.msg.Command == "QUIT" {
			if ns.hidden(c) {
				h := *o
				h.msg.Params = []string{"*.net *.split"}
				h.built = 0
				line, _ = c.format(&h)
			}
			if c.caps["batch"] {
				line = ns.tag(c, line) // a split
			}
		}
		c.queueLine(line)
	}
}

// deliverTo sends o to a user connected here.
func (s *Server) deliverTo(u *state.User, o *outMsg) {
	if c := s.clients[u.UID]; c != nil {
		c.deliver(o)
	}
}

// broadcast sends o to every member of ch except skip (may be nil).
func (s *Server) broadcast(ch *state.Channel, o *outMsg, skip *state.User) {
	for _, m := range ch.Members {
		if m.User != skip {
			s.deliverTo(m.User, o)
		}
	}
}

// toNeighbours sends o to everyone sharing a channel with u, and to u too
// when self is true.
func (s *Server) toNeighbours(u *state.User, o *outMsg, self bool) {
	if self {
		s.deliverTo(u, o)
	}
	for _, n := range s.net.Neighbours(u) {
		s.deliverTo(n, o)
	}
}

// toWatchers sends o (AWAY, ACCOUNT, CHGHOST, SETNAME) to the clients that
// MONITOR u with extended-monitor and share no channel with u: those that
// do already got it from toNeighbours.
func (s *Server) toWatchers(u *state.User, o *outMsg) {
	for c := range s.watchers[irc.Fold(u.Nick)] {
		if c.user == nil || c.user == u || !c.caps["extended-monitor"] || state.SharesChannel(c.user, u) {
			continue
		}
		c.deliver(o)
	}
}

// newMsgID returns an ID unique across the network.
func (s *Server) newMsgID() string {
	s.msgSeq++
	return s.cfg.Server.SID + strconv.FormatInt(time.Now().UnixMilli(), 36) + strconv.FormatUint(s.msgSeq, 36)
}

// clientTags keeps the client-only tags (those starting with '+') of an
// incoming message, or none when together they are too big.
func clientTags(in map[string]string) map[string]string {
	var out map[string]string
	size := 0
	for k, v := range in {
		if !strings.HasPrefix(k, "+") {
			continue
		}
		size += len(k) + len(v) + 2 // '=' and ';'
		if out == nil {
			out = make(map[string]string)
		}
		out[k] = v
	}
	if size-1 > maxClientTags { // the last tag has no ';' after it
		return nil
	}
	return out
}

// addTag puts one tag in front of an already built line.
func addTag(line, key, value string) string {
	tag := key
	if value != "" {
		tag += "=" + irc.EscapeTag(value)
	}
	if strings.HasPrefix(line, "@") {
		return "@" + tag + ";" + line[1:]
	}
	return "@" + tag + " " + line
}

// flushLabeled sends what a labeled command produced, as labeled-response
// asks: an ACK for nothing, the label on a single line, or a batch.
func (s *Server) flushLabeled(c *Client, label string, lines []string) {
	name := s.cfg.Server.Name
	switch {
	case len(lines) == 0:
		c.send(addTag(":"+name+" ACK", "label", label))
	case len(lines) == 1:
		c.send(addTag(lines[0], "label", label))
	case !c.caps["batch"]:
		for _, l := range lines {
			c.send(l)
		}
	case oneBatch(lines):
		// The answer is one batch already (an echoed multiline message):
		// the label goes on it.
		c.send(addTag(lines[0], "label", label))
		for _, l := range lines[1:] {
			c.send(l)
		}
	default:
		s.batchSeq++
		id := strconv.FormatUint(s.batchSeq, 36)
		c.send(addTag(":"+name+" BATCH +"+id+" labeled-response", "label", label))
		for _, l := range lines {
			if hasBatchTag(l) {
				c.send(l) // inside a nested batch (CHATHISTORY) already
				continue
			}
			c.send(addTag(l, "batch", id))
		}
		c.send(":" + name + " BATCH -" + id)
	}
}

// oneBatch reports whether lines are exactly one multiline batch: BATCH
// +x draft/multiline, lines tagged batch=x, BATCH -x.
func oneBatch(lines []string) bool {
	if len(lines) < 2 {
		return false
	}
	first := strings.Fields(strings.TrimPrefix(lines[0], "@"))
	if strings.HasPrefix(lines[0], "@") && len(first) > 0 {
		first = first[1:]
	}
	if len(first) < 4 || first[1] != "BATCH" || !strings.HasPrefix(first[2], "+") || first[3] != multilineCap {
		return false
	}
	id := first[2][1:]
	last := strings.Fields(lines[len(lines)-1])
	if len(last) < 3 || last[1] != "BATCH" || last[2] != "-"+id {
		return false
	}
	for _, l := range lines[1 : len(lines)-1] {
		if !strings.HasPrefix(l, "@batch="+id+" ") && !strings.HasPrefix(l, "@batch="+id+";") && !strings.Contains(strings.SplitN(l, " ", 2)[0], ";batch="+id) {
			return false
		}
	}
	return true
}

// hasBatchTag reports whether a built line already carries a batch tag.
func hasBatchTag(line string) bool {
	if !strings.HasPrefix(line, "@") {
		return false
	}
	tags, _, _ := strings.Cut(line[1:], " ")
	for _, t := range strings.Split(tags, ";") {
		if t == "batch" || strings.HasPrefix(t, "batch=") {
			return true
		}
	}
	return false
}

package server

// The Hive Panel's Backups card (owner only). It lists the dated
// backups in the backup folder and hands one out after the owner types
// their password again: a backup holds every password hash and the
// server's private keys, so a browser left signed in must not be enough.
// The server only says which file may go; the panel reads it itself (same
// user, and the server never sends files over the socket).

import (
	"os"
	"path/filepath"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/services"
)

// panelBackups lists the backups; on the loop.
func (s *Server) panelBackups() *control.BackupList {
	dir := s.cfg.Backup.Dir
	return &control.BackupList{Dir: dir, Keep: s.cfg.Backup.Keep, Files: control.ListBackups(dir)}
}

// panelBackupGet checks the owner's password again and answers with the
// file the panel may send. done runs on the loop.
func (s *Server) panelBackupGet(req control.Request, done func(control.Response)) {
	po, deny := s.panelAllowed(req, 'O')
	if deny != nil {
		done(*deny)
		return
	}
	name := req.Name
	if !control.IsBackupName(name) {
		done(control.Response{Error: "That isn't a backup."})
		return
	}
	path := filepath.Join(s.cfg.Backup.Dir, name)
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		done(control.Response{Error: "That backup isn't there any more."})
		return
	}
	if req.Password == "" || len(req.Password) > 256 {
		done(control.Response{Error: "Wrong password."})
		return
	}
	_, a, o, problem := s.panelOper(po.Account, req.IP)
	if a == nil || o == nil || (o.PassHash == "" && !s.outsideOpers()) {
		done(control.Response{Error: problem, Denied: "signin"})
		return
	}
	key := operLockKey(a.ID)
	s.svc.CheckOper(new(bool), func() bool { return false }, key, req.IP, a.Name, o.PassHash, req.Password, func(res services.PwResult) {
		switch res {
		case services.PwOK:
			s.panelEvent(po.Account, req.IP, "downloaded backup "+name)
			s.sno('a', "Hive Panel: %s downloaded backup %s from %s", po.Account, name, req.IP)
			done(control.Response{Backup: &control.Backup{File: path, Bytes: fi.Size()}})
		case services.PwLocked:
			done(control.Response{Error: "Too many wrong passwords for this oper. Try again in " + services.RoundUp(s.lockedFor(key, req.IP)) + "."})
		case services.PwDown:
			done(control.Response{Error: "The login server can't be reached right now. Try again in a moment."})
		default:
			s.panelEvent(po.Account, req.IP, "could not download backup "+name+": wrong password")
			s.sno('a', "Hive Panel: wrong password for %s's backup download from %s", po.Account, req.IP)
			done(control.Response{Error: "Wrong password."})
		}
	})
}

// panelBackupGetWait runs panelBackupGet and waits for the password check.
func (s *Server) panelBackupGetWait(req control.Request) control.Response {
	ch := make(chan control.Response, 1)
	if !s.onLoop(func() { s.panelBackupGet(req, func(r control.Response) { ch <- r }) }) {
		return control.Response{Error: "the server is stopping"}
	}
	select {
	case r := <-ch:
		return r
	case <-time.After(panelLoginWait):
		return control.Response{Error: "The server took too long to check the password. Please try again."}
	case <-s.done:
		return control.Response{Error: "the server is stopping"}
	}
}

package server

// The Hive Panel's Bans page: the network bans OperServ keeps
// (AKILL, ZLINE, SHUN, SNLINE, exceptions), added and removed with the same checks,
// and a "matches N people" preview while a mask is typed. Flag k, like
// OperServ's ban commands. The Forbid kind is the nick and channel forbids
// (SQLINE and FORBID CHAN), flag s like those.

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/services"
)

// forbidKind is the Bans page's kind for nick and channel forbids.
const forbidKind = "forbid"

// banFlag is the oper flag a kind of ban needs.
func banFlag(kind string) byte {
	if kind == forbidKind {
		return 's'
	}
	return 'k'
}

func (s *Server) panelBans(po *control.PanelOper, kind string) control.Response {
	if kind == "" {
		kind = services.PanelKinds[0]
	}
	out := &control.Bans{Counts: map[string]int{}, Kind: kind, Default: config.FormatDuration(s.cfg.Services.BanExpiry.Duration)}
	found := false
	if strings.IndexByte(po.Flags, 's') >= 0 {
		list := s.svc.NameBans()
		out.Counts[forbidKind] = len(list)
		if kind == forbidKind {
			found = true
			out.Rows = make([]control.Ban, 0, len(list))
			for _, b := range list {
				out.Rows = append(out.Rows, control.Ban{Kind: forbidKind, Mask: b.Name, Reason: b.Reason, SetBy: b.SetBy, SetAt: b.SetAt, Expires: b.Expires})
			}
		}
	}
	if strings.IndexByte(po.Flags, 'k') < 0 {
		if !found {
			return control.Response{Error: "That isn't a kind of ban."}
		}
		return control.Response{Bans: out}
	}
	for _, k := range services.PanelKinds {
		list := s.svc.PanelBans(k)
		out.Counts[k] = len(list)
		if k != kind {
			continue
		}
		found = true
		out.Rows = make([]control.Ban, 0, len(list))
		for _, b := range list {
			out.Rows = append(out.Rows, control.Ban{Kind: b.Kind, Mask: b.Mask, Reason: b.Reason, SetBy: b.SetBy, SetAt: b.SetAt, Expires: b.Expires})
		}
	}
	if !found {
		return control.Response{Error: "That isn't a kind of ban."}
	}
	return control.Response{Bans: out}
}

func (s *Server) panelBanAdd(po *control.PanelOper, ip string, req control.Request) control.Response {
	d, ok := panelLife(req.Life)
	if !ok {
		return control.Response{Error: "That ban length isn't one I know. Use 1h, 1d, 7d, 30d or 0 for until removed."}
	}
	if req.Kind == forbidKind {
		return s.panelForbidAdd(po, ip, req, d)
	}
	mask, hit, problem := s.svc.PanelBan(po.Account, req.Kind, req.Mask, req.Reason, d)
	if problem != "" {
		return control.Response{Error: problem}
	}
	name := services.PanelKindName(req.Kind)
	how := "until removed"
	if d < 0 && req.Kind != "eline" {
		d = s.cfg.Services.BanExpiry.Duration
	}
	if d > 0 {
		how = "for " + lengthWords(d)
	}
	s.panelEvent(po.Account, ip, fmt.Sprintf("added a%s %s %s", an(name), name, how))
	what := map[string]string{"akill": "removed", "zline": "removed", "shun": "shunned", "snline": "removed", "eline": "now exempt"}[req.Kind]
	return control.Response{Done: &control.Done{Text: fmt.Sprintf("%s added on %s %s. %d %s.", name, mask, how, hit, what)}}
}

func (s *Server) panelBanDel(po *control.PanelOper, ip string, req control.Request) control.Response {
	if req.Kind == forbidKind {
		name := strings.TrimSpace(req.Mask)
		if problem := s.svc.NameBanDelVia(po.Account, "Hive Panel", name); problem != "" {
			return control.Response{Error: problem}
		}
		s.panelEvent(po.Account, ip, "removed a forbid")
		return control.Response{Done: &control.Done{Text: "Forbid on " + name + " removed."}}
	}
	mask, problem := s.svc.PanelBanDel(po.Account, req.Kind, req.Mask)
	if problem != "" {
		return control.Response{Error: problem}
	}
	name := services.PanelKindName(req.Kind)
	s.panelEvent(po.Account, ip, "removed a"+an(name)+" "+name)
	return control.Response{Done: &control.Done{Text: name + " on " + mask + " removed."}}
}

func (s *Server) panelBanMatch(req control.Request) control.Response {
	if req.Kind == forbidKind {
		n, problem := s.svc.NameBanMatch(req.Mask)
		if problem != "" {
			return control.Response{Error: problem}
		}
		return control.Response{Match: &control.Match{Mask: strings.TrimSpace(req.Mask), People: n}}
	}
	mask, n, problem := s.svc.PanelBanMatch(req.Kind, req.Mask)
	if problem != "" {
		return control.Response{Error: problem}
	}
	return control.Response{Match: &control.Match{Mask: mask, People: n}}
}

// panelForbidAdd forbids a nick or channel name (d < 0: until removed,
// as forbids have no default length).
func (s *Server) panelForbidAdd(po *control.PanelOper, ip string, req control.Request, d time.Duration) control.Response {
	name := strings.TrimSpace(req.Mask)
	hit, problem := s.svc.NameBanVia(po.Account, "Hive Panel", name, req.Reason, max(d, 0))
	if problem != "" {
		return control.Response{Error: problem}
	}
	how := "until removed"
	if d > 0 {
		how = "for " + lengthWords(d)
	}
	s.panelEvent(po.Account, ip, "added a forbid "+how)
	what := "moved off the nick"
	if strings.HasPrefix(name, "#") {
		what = "kicked out"
	}
	return control.Response{Done: &control.Done{Text: fmt.Sprintf("Forbid added on %s %s. %d %s.", name, how, hit, what)}}
}

// lengthWords says a ban length the way people do: "7 days", "1 hour".
func lengthWords(d time.Duration) string {
	unit := func(n int64, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.FormatInt(n, 10) + " " + one + "s"
	}
	switch {
	case d%(24*time.Hour) == 0:
		return unit(int64(d/(24*time.Hour)), "day")
	case d%time.Hour == 0:
		return unit(int64(d/time.Hour), "hour")
	default:
		return unit(int64((d+time.Minute-1)/time.Minute), "minute")
	}
}

// an is "n" before a word starting with a vowel, for "a"/"an".
func an(word string) string {
	if word != "" && strings.ContainsRune("AEIOUaeiou", rune(word[0])) {
		return "n"
	}
	return ""
}

package server

// The Hive Panel's Channels page. Every channel on the network
// (secret ones too: opers see them, as in /LIST for opers), biggest first,
// plus registered channels that are suspended and empty. One channel's
// details: topic, modes (never the key), ban counts, who is in it (ops
// first) and its ChanServ registration. Actions: a notice to everyone in
// it (flag g, from Global with the oper's name), the topic (flag s, as
// ChanServ) and ChanServ SUSPEND / UNSUSPEND (flag s).

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

const channelsPage = 50

// modeLetters is a channel's modes as letters (+ntk), never the key.
func modeLetters(ch *state.Channel) string {
	var b []byte
	for m, on := range ch.Modes {
		if on {
			b = append(b, m)
		}
	}
	if ch.Key != "" && !strings.ContainsRune(string(b), 'k') {
		b = append(b, 'k')
	}
	if ch.Limit > 0 && !strings.ContainsRune(string(b), 'l') {
		b = append(b, 'l')
	}
	for m := range ch.Params {
		if !strings.ContainsRune(string(b), rune(m)) {
			b = append(b, m)
		}
	}
	sort.Slice(b, func(i, j int) bool { return b[i] < b[j] })
	if len(b) == 0 {
		return ""
	}
	return "+" + string(b)
}

func visibleCount(ch *state.Channel) int {
	n := 0
	for _, m := range ch.Members {
		if !m.User.Service {
			n++
		}
	}
	return n
}

func (s *Server) panelChannels(req control.Request) *control.Channels {
	now := time.Now()
	regs := map[string]*store.Channel{}
	out := &control.Channels{}
	for _, r := range s.svc.RegChannels() {
		regs[irc.Fold(r.Name)] = r
		out.Registered++
		if r.Suspended(now) {
			out.Suspended++
		}
	}
	q := strings.ToLower(strings.TrimSpace(req.Query))
	if len(q) > 100 {
		q = q[:100]
	}
	var rows []control.ChannelBrief
	seen := map[string]bool{}
	for _, ch := range s.net.Channels() {
		out.Open++
		key := irc.Fold(ch.Name)
		seen[key] = true
		n := visibleCount(ch)
		if n > out.BiggestN {
			out.Biggest, out.BiggestN = ch.Name, n
		}
		r := regs[key]
		rows = append(rows, control.ChannelBrief{Name: ch.Name, People: n, Topic: ch.Topic, Modes: modeLetters(ch),
			Registered: r != nil, Suspended: r != nil && r.Suspended(now), Open: true})
	}
	// Suspended channels are usually empty: list them too.
	for key, r := range regs {
		if !seen[key] && r.Suspended(now) {
			rows = append(rows, control.ChannelBrief{Name: r.Name, Registered: true, Suspended: true})
		}
	}
	var match []control.ChannelBrief
	for _, r := range rows {
		switch req.Filter {
		case "registered":
			if !r.Registered {
				continue
			}
		case "unregistered":
			if r.Registered {
				continue
			}
		case "suspended":
			if !r.Suspended {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(r.Name), q) && !strings.Contains(strings.ToLower(r.Topic), q) {
			continue
		}
		match = append(match, r)
	}
	sort.Slice(match, func(i, j int) bool {
		if match[i].People != match[j].People {
			return match[i].People > match[j].People
		}
		return irc.Fold(match[i].Name) < irc.Fold(match[j].Name)
	})
	out.Matched = len(match)
	limit := req.Limit
	if limit <= 0 {
		limit = channelsPage
	}
	limit = min(limit, peopleMaxPage)
	off := max(0, min(req.Offset, len(match)))
	out.Offset = off
	out.Rows = append([]control.ChannelBrief{}, match[off:min(off+limit, len(match))]...)
	return out
}

func (s *Server) panelChannel(name string) *control.ChannelInfo {
	now := time.Now()
	ch := s.net.Channel(name)
	reg := s.svc.RegChannel(name)
	if ch == nil && reg == nil {
		return nil
	}
	info := &control.ChannelInfo{Members: []string{}}
	if ch != nil {
		info.ChannelBrief = control.ChannelBrief{Name: ch.Name, People: visibleCount(ch), Topic: ch.Topic, Modes: modeLetters(ch), Open: true}
		info.TopicBy, info.TopicAt, info.Limit, info.HasKey = ch.TopicBy, ch.TopicAt, ch.Limit, ch.Key != ""
		info.Bans, info.Excepts, info.Invites = len(ch.Lists['b']), len(ch.Lists['e']), len(ch.Lists['I'])
		type mem struct {
			rank state.Rank
			name string
		}
		var ms []mem
		for _, m := range ch.Members {
			if m.User.Service && m.User.Nick != "ChanServ" {
				continue
			}
			ms = append(ms, mem{m.Top(), m.Prefix() + m.User.Nick})
		}
		sort.Slice(ms, func(i, j int) bool {
			if ms[i].rank != ms[j].rank {
				return ms[i].rank > ms[j].rank
			}
			return irc.Fold(strings.TrimLeft(ms[i].name, "~&@%+")) < irc.Fold(strings.TrimLeft(ms[j].name, "~&@%+"))
		})
		for _, m := range ms {
			info.Members = append(info.Members, m.name)
		}
	} else {
		info.ChannelBrief = control.ChannelBrief{Name: reg.Name}
	}
	if reg != nil {
		info.Registered, info.Suspended = true, reg.Suspended(now)
		info.Founder, info.RegisteredAt, info.LastUsed, info.Description = reg.Founder, reg.Registered, reg.LastUsed, reg.Description
		if reg.MlockOn != "" || reg.MlockOff != "" {
			info.Mlock = strings.TrimSpace("+" + reg.MlockOn + " -" + reg.MlockOff)
			info.Mlock = strings.TrimSuffix(strings.TrimSuffix(info.Mlock, " -"), "+")
		}
		if info.Suspended {
			info.SuspendedBy, info.SuspendWhy = reg.SuspendedBy, reg.SuspendReason
			if reg.SuspendUntil.Unix() > 0 {
				info.SuspendTill = reg.SuspendUntil
			}
		}
	}
	return info
}

func (s *Server) panelChanNotice(po *control.PanelOper, ip, name, text string) control.Response {
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return control.Response{Error: "Type a message first."}
	}
	if utf8.RuneCountInString(text) > noticeMax {
		return control.Response{Error: fmt.Sprintf("That is too long (%d characters at most).", noticeMax)}
	}
	if problem := s.svc.PanelChanNotice(po.Account, name, text); problem != "" {
		return control.Response{Error: problem}
	}
	s.panelEvent(po.Account, ip, "sent a notice to "+name)
	return control.Response{Done: &control.Done{Text: "Notice sent to everyone in " + name + "."}}
}

func (s *Server) panelChanTopic(po *control.PanelOper, ip, name, text string) control.Response {
	if problem := s.svc.PanelChanTopic(po.Account, name, text); problem != "" {
		return control.Response{Error: problem}
	}
	s.panelEvent(po.Account, ip, "set the topic of "+name)
	if strings.TrimSpace(text) == "" {
		return control.Response{Done: &control.Done{Text: "The topic of " + name + " is cleared."}}
	}
	return control.Response{Done: &control.Done{Text: "The topic of " + name + " is set."}}
}

func (s *Server) panelChanSuspend(po *control.PanelOper, ip, name, reason, life string) control.Response {
	d, ok := panelLife(life)
	if !ok {
		return control.Response{Error: "That length isn't one I know. Use 1h, 1d, 7d, 30d or 0 for until unsuspended."}
	}
	if d < 0 {
		d = 0
	}
	kicked, problem := s.svc.PanelChanSuspend(po.Account, name, reason, d)
	if problem != "" {
		return control.Response{Error: problem}
	}
	how := "until unsuspended"
	if d > 0 {
		how = "for " + lengthWords(d)
	}
	s.panelEvent(po.Account, ip, "suspended "+name+" "+how)
	return control.Response{Done: &control.Done{Text: fmt.Sprintf("%s is suspended %s. %d removed.", name, how, kicked)}}
}

func (s *Server) panelChanUnsuspend(po *control.PanelOper, ip, name string) control.Response {
	if problem := s.svc.PanelChanUnsuspend(po.Account, name); problem != "" {
		return control.Response{Error: problem}
	}
	s.panelEvent(po.Account, ip, "unsuspended "+name)
	return control.Response{Done: &control.Done{Text: name + " can be used again."}}
}

package server

// What the Hive Panel asks over the control socket. The panel
// (beeircd-web) keeps the browser sessions; this side decides. Sign-in is
// the oper nick and oper password, as /oper (same entry, same lockout),
// with the entry's host masks checked against the web address. Every
// later request names the oper again and is checked again here: a
// removed, disabled or changed oper is stopped at the next click, and a
// flag the oper lacks is refused here whatever the page showed.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"github.com/fhazal/beeircd/internal/config"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/mail"
	"github.com/fhazal/beeircd/internal/passwd"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// panelLoginWait is how long a sign-in may take (the password check runs
// off the loop and may queue behind others).
const panelLoginWait = 15 * time.Second

// panelEventsShown is how many "What happened" lines the panel gets.
const panelEventsShown = 50

// webUser stands for someone at ip in the Hive Panel, for the host masks
// of oper entries ("*@203.0.113.*", "*@*"). There is no ident or hostname.
func webUser(ip string) *state.User {
	return &state.User{Ident: "web", RealHost: ip, IP: ip, Host: ip}
}

// panelEvent notes e in "What happened" and the log.
func (s *Server) panelEvent(who, ip, what string) {
	s.log.Printf("Hive Panel: %s (%s) %s", who, ip, what)
	if err := s.store.AddPanelEvent(store.PanelEvent{At: time.Now(), Who: who, IP: ip, What: what}); err != nil {
		s.log.Printf("services database: %v", err)
	}
}

// panelOper looks up the oper an account is now (on the loop). problem is
// set when they may not use the panel.
func (s *Server) panelOper(account, ip string) (po *control.PanelOper, a *store.Account, o *store.Oper, problem string) {
	if s.svc.Off() {
		return nil, nil, nil, "Sign in to the Hive Panel on the server that runs services."
	}
	if account == "" || ip == "" {
		return nil, nil, nil, "Please sign in."
	}
	a, err := s.store.AccountByNick(account)
	if err != nil {
		s.log.Printf("services database: %v", err)
		return nil, nil, nil, "Something went wrong on the server. Please try again in a moment."
	}
	if a != nil {
		if o, err = s.operEntry(a); err != nil {
			s.log.Printf("services database: %v", err)
			return nil, nil, nil, "Something went wrong on the server. Please try again in a moment."
		}
	}
	switch {
	case o == nil:
		return nil, a, nil, "no oper entry"
	case !operHostOK(o, webUser(ip)):
		return nil, a, o, "the oper entry doesn't cover " + ip
	case o.Disabled != "":
		return nil, a, o, "the oper entry is disabled"
	}
	v := s.viewOf(o)
	if v.flags == "" {
		return nil, a, o, "the oper entry has no flags"
	}
	return &control.PanelOper{Account: o.Account, Class: v.class, Flags: v.flags, Owner: s.isAdminAccount(a), Seal: passSeal(o.PassHash), Chat: s.cfg.Web.ChatURL}, a, o, ""
}

// passSeal is a short fingerprint of an oper password hash (see
// control.PanelOper.Seal).
func passSeal(hash string) string {
	sum := sha256.Sum256([]byte("hive panel seal:" + hash))
	return hex.EncodeToString(sum[:8])
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// panelDummyCheck spends what a password check costs (off the loop).
var panelDummyCheck = func(pw string) {
	dummyOnce.Do(func() { dummyHash, _ = passwd.Hash("hive panel dummy password") })
	passwd.Check(pw, dummyHash)
}

// panelLogin checks a sign-in and calls done with the answer (on the loop).
func (s *Server) panelLogin(req control.Request, done func(control.Response)) {
	nick, pw, ip := strings.TrimSpace(req.Nick), req.Password, req.IP
	wrong := control.Response{Error: "Wrong nick or password.", Denied: "signin"}
	if nick == "" || pw == "" || ip == "" || len(nick) > 64 || len(pw) > 256 || !utf8.ValidString(nick) {
		done(wrong)
		return
	}
	po, a, o, problem := s.panelOper(nick, ip)
	// A registered nick always gets its NickServ password checked: with
	// Members off a right one is told so (memberLogin), not counted wrong.
	members := a != nil
	if po == nil && members {
		s.memberLogin(a, nick, pw, ip, done)
		return
	}
	if po == nil {
		if a == nil && o == nil && strings.HasPrefix(problem, "Sign in") || strings.HasPrefix(problem, "Something") {
			done(control.Response{Error: problem, Denied: "signin"})
			return
		}
		s.panelEvent(nick, ip, "could not sign in: "+problem)
		s.sno('a', "Hive Panel: refused sign-in as %s from %s (%s)", nick, ip, problem)
		// Answer as slowly as a real password check would, so the time
		// taken doesn't tell which nicks are opers.
		go func() {
			panelDummyCheck(pw)
			s.post(func() { done(wrong) })
		}()
		return
	}
	if o.PassHash == "" && members {
		s.memberLogin(a, nick, pw, ip, done)
		return
	}
	if o.PassHash == "" && !s.outsideOpers() {
		s.panelEvent(nick, ip, "could not sign in: no oper password set yet")
		done(control.Response{Error: "No oper password is set for " + o.Account + " yet. /oper once on IRC first.", Denied: "signin"})
		return
	}
	key := operLockKey(a.ID)
	s.svc.CheckOper(new(bool), func() bool { return false }, key, ip, a.Name, o.PassHash, pw, func(res services.PwResult) {
		switch res {
		case services.PwOK:
			s.panelEvent(po.Account, ip, "signed in")
			s.sno('a', "Hive Panel: %s signed in from %s: %s", po.Account, ip, po.Flags)
			done(control.Response{Oper: po})
		case services.PwLocked:
			locked := control.Response{Error: "Too many wrong passwords for this oper. Try again in " + services.RoundUp(s.lockedFor(key, ip)) + ".", Denied: "signin"}
			if members { // the NickServ password has its own lock
				s.memberLogin(a, nick, pw, ip, func(r control.Response) {
					if r.Oper == nil && r.Error == wrong.Error {
						// Not their NickServ password either: the oper lock is
						// what keeps a right oper password out, so say that.
						r = locked
					}
					done(r)
				})
				return
			}
			done(locked)
		case services.PwDown:
			s.panelEvent(nick, ip, "could not sign in: the login server can't be reached")
			done(control.Response{Error: "The login server can't be reached right now. Try again in a moment.", Denied: "signin"})
		default:
			if members { // maybe their NickServ password: the member pages
				s.memberLogin(a, nick, pw, ip, func(r control.Response) {
					if r.Oper != nil || r.Error == memberOffMsg { // the right NickServ password: not a wrong oper password
						s.svc.ForgiveWrong(key, ip)
					}
					done(r)
				})
				return
			}
			s.panelEvent(nick, ip, "could not sign in: wrong password")
			s.sno('a', "Hive Panel: wrong password for %s from %s", nick, ip)
			done(wrong)
		}
	})
}

// panelAllowed checks req's oper again for flag need (0: any oper; 'O':
// the owner; 'm': members too). The answer is nil when allowed.
func (s *Server) panelAllowed(req control.Request, need byte) (*control.PanelOper, *control.Response) {
	if mp, deny, ok := s.panelMember(req); ok {
		switch {
		case deny != nil:
			return nil, deny
		case need == 'm':
			return mp, nil
		}
		return mp, &control.Response{Error: "Only opers can do that.", Denied: "flag"}
	}
	po, _, _, problem := s.panelOper(req.As, req.IP)
	if po == nil {
		if !strings.HasPrefix(problem, "Something") && !strings.HasPrefix(problem, "Sign in") {
			problem = "Please sign in again."
		}
		return nil, &control.Response{Error: problem, Denied: "signin"}
	}
	switch {
	case req.Seal != po.Seal:
		return nil, &control.Response{Error: "Your oper password changed. Please sign in again.", Denied: "signin"}
	case need == 'O' && !po.Owner:
		return po, &control.Response{Error: "Only the owner can do that.", Denied: "flag"}
	case need != 0 && need != 'O' && need != 'm' && strings.IndexByte(po.Flags, need) < 0:
		return po, &control.Response{Error: fmt.Sprintf("You need oper flag %c (%s) for that.", need, flagNames[need]), Denied: "flag"}
	}
	return po, nil
}

// panelSettings lists what Settings can change.
func (s *Server) panelSettings() []control.Setting {
	kinds := map[byte]string{'i': "number", 'd': "time", 'b': "onoff", 't': "text", 'c': "channels", 'g': "groups", 'f': "flagchannels", 'e': "events"}
	var out []control.Setting
	for _, st := range settings() {
		cs := control.Setting{Name: st.name, Table: st.table, Key: st.key, Help: st.help, Kind: kinds[st.kind], Value: st.get(s.cfg)}
		if st.kind == 'i' || st.kind == 'd' {
			cs.Min, cs.Max = st.lo, st.hi
		} else if st.kind == 't' {
			cs.Max = st.hi
		} else if st.kind == 'g' {
			for _, g := range s.cfg.Groups() {
				cs.Choices = append(cs.Choices, g.Name)
			}
			cs.Choices = append(cs.Choices, config.UnknownUsers)
		} else if st.kind == 'e' {
			cs.Choices = config.LogEventNames
		} else if st.kind == 'f' {
			for _, f := range config.OperFlagLetters {
				cs.Choices = append(cs.Choices, string(f))
			}
		}
		out = append(out, cs)
	}
	return out
}

// panelSet changes one setting for po (on the loop).
func (s *Server) panelSet(po *control.PanelOper, ip, name, value string) control.Response {
	st, ok := findSetting(name)
	if !ok {
		return control.Response{Error: "There is no setting " + name + "."}
	}
	if st.owner && !po.Owner {
		return control.Response{Error: "Only the network owner can change " + st.name + ".", Denied: "flag"}
	}
	old, now, id, problem := s.setSetting(po.Account+" (Hive Panel)", st, strings.TrimSpace(value))
	if problem != "" {
		return control.Response{Error: problem}
	}
	if old != now {
		s.panelEvent(po.Account, ip, fmt.Sprintf("changed %s from %s to %s", st.name, old, now))
		s.sno('a', "Hive Panel: %s changed %s to %s (was %s)", po.Account, st.name, now, old)
	}
	return control.Response{Changed: &control.Changed{Name: st.name, Old: old, New: now, ID: id}}
}

// panelUndo puts a setting back as it was before HISTORY entry id.
func (s *Server) panelUndo(po *control.PanelOper, ip string, id int64) control.Response {
	ch, ok, err := s.store.ChangeByID(id)
	if err != nil {
		s.log.Printf("services database: %v", err)
		return control.Response{Error: "Something went wrong on the server. Please try again in a moment."}
	}
	if ok && ch.Kind == "oper" {
		return s.panelOperUndo(po, ip, ch)
	}
	if !ok || ch.Kind != "set" {
		return control.Response{Error: "That change can't be undone here any more."}
	}
	st, found := findSetting(ch.Key)
	if !found {
		return control.Response{Error: "That setting is gone."}
	}
	if cur := st.get(s.cfg); cur != ch.New {
		return control.Response{Error: fmt.Sprintf("%s has changed again since (it is now %s).", st.name, cur)}
	}
	return s.panelSet(po, ip, st.name, ch.Old)
}

// panelEvents is "What happened"; addresses only for opers with flag a.
func (s *Server) panelEvents(po *control.PanelOper) ([]control.Event, error) {
	evs, err := s.store.PanelEvents(panelEventsShown)
	if err != nil {
		return nil, err
	}
	out := make([]control.Event, 0, len(evs))
	for _, e := range evs {
		ev := control.Event{At: e.At, Who: e.Who, What: e.What}
		if strings.IndexByte(po.Flags, 'a') >= 0 {
			ev.IP = e.IP
		}
		out = append(out, ev)
	}
	return out, nil
}

// panelControl answers the Hive Panel's commands, and the admin commands
// when the panel sends them for an oper (As set). It reports false for a
// command it doesn't handle.
// svcHere are the panel commands that read or change this server's own
// services, so they need services running here, not on the hub.
var svcHere = map[string]bool{control.CmdAccounts: true, control.CmdAccount: true, control.CmdSvcData: true,
	control.CmdServDo: true, control.CmdGlobal: true}

func (s *Server) panelControl(req control.Request, setDeadline func(time.Duration)) (control.Response, bool) {
	var resp control.Response
	stopping := control.Response{Error: "the server is stopping"}
	// run checks the oper on the loop and then runs f there.
	run := func(need byte, f func(po *control.PanelOper)) control.Response {
		if !s.onLoop(func() {
			po, deny := s.panelAllowed(req, need)
			if deny != nil {
				resp = *deny
				return
			}
			if svcHere[req.Cmd] && s.svc.Off() {
				resp = control.Response{Error: "Services run on the hub of this network. Use the hub's Hive Panel for this."}
				return
			}
			f(po)
		}) {
			return stopping
		}
		return resp
	}
	switch req.Cmd {
	case control.CmdPanelLogin:
		setDeadline(panelLoginWait + 5*time.Second)
		ch := make(chan control.Response, 1)
		if !s.onLoop(func() { s.panelLogin(req, func(r control.Response) { ch <- r }) }) {
			return stopping, true
		}
		select {
		case r := <-ch:
			return r, true
		case <-time.After(panelLoginWait):
			return control.Response{Error: "The server took too long to check the password. Please try again."}, true
		case <-s.done:
			return stopping, true
		}
	case control.CmdPanelHello:
		if !s.onLoop(func() { resp.Hello = &control.Hello{Members: s.cfg.Web.Members && !s.svc.Off()} }) {
			return stopping, true
		}
		return resp, true
	case control.CmdPanelWho:
		return run('m', func(po *control.PanelOper) { resp.Oper = po }), true
	case control.CmdMyNick:
		return run('m', func(po *control.PanelOper) { resp = *s.panelMyNick(po) }), true
	case control.CmdChatKey:
		return run('m', func(po *control.PanelOper) { resp = *s.panelChatKey(po) }), true
	case control.CmdMySet:
		return run('m', func(po *control.PanelOper) { resp = *s.panelMySet(po, req.IP, req.Name, req.Value) }), true
	case control.CmdMyHome:
		return run('m', func(po *control.PanelOper) { resp = *s.panelHome(po) }), true
	case control.CmdMyMemos:
		return run('m', func(po *control.PanelOper) { resp = *s.panelMemos(po) }), true
	case control.CmdMyChan:
		return run('m', func(po *control.PanelOper) { resp = *s.panelChan(po, req.Name) }), true
	case control.CmdChanDo:
		return run('m', func(po *control.PanelOper) { resp = *s.panelChanDo(po, req) }), true
	case control.CmdChanMemo:
		return run('m', func(po *control.PanelOper) { resp = *s.panelChanMemo(po, req) }), true
	case control.CmdMemoRead, control.CmdMemoDel, control.CmdMemoSend:
		return run('m', func(po *control.PanelOper) { resp = *s.panelMemoAct(po, req.Cmd, req.IP, req.ID, req.Name, req.Value) }), true
	case control.CmdPanelLog:
		return run(0, func(po *control.PanelOper) {
			evs, err := s.panelEvents(po)
			if err != nil {
				s.log.Printf("services database: %v", err)
				resp.Error = "Something went wrong on the server."
			}
			resp.Events = evs
		}), true
	case control.CmdSettings:
		return run('a', func(*control.PanelOper) { resp.Settings = s.panelSettings() }), true
	case control.CmdSet:
		return run('a', func(po *control.PanelOper) { resp = s.panelSet(po, req.IP, req.Name, req.Value) }), true
	case control.CmdUndo:
		return run('a', func(po *control.PanelOper) { resp = s.panelUndo(po, req.IP, req.ID) }), true
	case control.CmdPeople:
		return run(0, func(po *control.PanelOper) { resp.People = s.panelPeople(po, req) }), true
	case control.CmdPerson:
		return run(0, func(po *control.PanelOper) {
			if resp.Person = s.panelPerson(po, req.UID); resp.Person == nil {
				resp.Error = "They have left."
			}
		}), true
	case control.CmdWhere:
		return run('h', func(*control.PanelOper) {
			if resp.Where = s.panelWhere(); resp.Where == nil {
				resp.Error = "GeoIP is off on this server."
			}
		}), true
	case control.CmdNotice:
		return run(0, func(po *control.PanelOper) { resp = s.panelNotice(po, req.IP, req.UID, req.Value) }), true
	case control.CmdKill:
		return run('k', func(po *control.PanelOper) { resp = s.panelKill(po, req.IP, req.UID, req.Value) }), true
	case control.CmdBan:
		return run('k', func(po *control.PanelOper) { resp = s.panelBan(po, req.IP, req.UID, req.Value, req.Life) }), true
	case control.CmdSpam:
		return run('k', func(*control.PanelOper) { resp = *s.panelSpam() }), true
	case control.CmdSpamCheck:
		return run('k', func(*control.PanelOper) { resp = *s.panelSpamCheck(req) }), true
	case control.CmdSpamAdd:
		return run('k', func(po *control.PanelOper) { resp = *s.panelSpamAdd(po, req) }), true
	case control.CmdSpamDel:
		return run('k', func(po *control.PanelOper) { resp = *s.panelSpamDel(po, req) }), true
	case control.CmdMail:
		return run('O', func(*control.PanelOper) { resp.Mail = s.panelMail() }), true
	case control.CmdMailSave:
		return run('O', func(po *control.PanelOper) { resp = s.panelMailSave(po, req.IP, req.Mail) }), true
	case control.CmdMailReg:
		return run('O', func(po *control.PanelOper) { resp = s.panelMailReg(po, req.IP, req.Value) }), true
	case control.CmdMailTest:
		setDeadline(mail.Timeout + 40*time.Second)
		return s.panelMailTest(req, run), true
	case control.CmdMailDNS:
		setDeadline(30 * time.Second)
		return s.panelMailDNS(run), true
	case control.CmdSpamTest:
		return run('k', func(*control.PanelOper) { resp = *s.panelSpamTest(req) }), true
	case control.CmdSpamReports:
		return run('a', func(*control.PanelOper) { resp.SpamReports = s.panelSpamReports() }), true
	case control.CmdSpamReportKey:
		return run('a', func(po *control.PanelOper) { resp = s.panelSpamReportKey(po, req.IP, req) }), true
	case control.CmdSpamReportStaging:
		return run('a', func(po *control.PanelOper) { resp = s.panelSpamReportStaging(po, req.IP, req) }), true
	case control.CmdSpamReport:
		setDeadline(spamReportTimeout + 15*time.Second)
		return s.panelSpamReport(req, run), true
	case control.CmdBans:
		return run(banFlag(req.Kind), func(po *control.PanelOper) { resp = s.panelBans(po, req.Kind) }), true
	case control.CmdBanAdd:
		return run(banFlag(req.Kind), func(po *control.PanelOper) { resp = s.panelBanAdd(po, req.IP, req) }), true
	case control.CmdBanDel:
		return run(banFlag(req.Kind), func(po *control.PanelOper) { resp = s.panelBanDel(po, req.IP, req) }), true
	case control.CmdBanMatch:
		return run(banFlag(req.Kind), func(*control.PanelOper) { resp = s.panelBanMatch(req) }), true
	case control.CmdOpers:
		return run('a', func(po *control.PanelOper) {
			o, problem := s.panelOpers(po)
			resp.Opers, resp.Error = o, problem
		}), true
	case control.CmdOperSave:
		hash := ""
		if req.Password != "" {
			// Hashed here, off the loop (argon2id takes a moment).
			if len(req.Password) < minOperPassword {
				return control.Response{Error: fmt.Sprintf("An oper password needs at least %d characters.", minOperPassword)}, true
			}
			h, err := passwd.Hash(req.Password)
			if err != nil {
				s.log.Printf("hashing a password: %v", err)
				return control.Response{Error: "Something went wrong on the server."}, true
			}
			hash = h
		}
		return run('a', func(po *control.PanelOper) { resp = s.panelOperSave(po, req.IP, req, hash) }), true
	case control.CmdOperDel:
		return run('a', func(po *control.PanelOper) { resp = s.panelOperDel(po, req.IP, req.Name) }), true
	case control.CmdLinks:
		return run('c', func(*control.PanelOper) { resp.Links = s.panelLinks() }), true
	case control.CmdLinkConnect:
		return run('c', func(po *control.PanelOper) { resp = s.panelLinkConnect(po, req.IP, req.Name) }), true
	case control.CmdLinkSplit:
		return run('c', func(po *control.PanelOper) { resp = s.panelLinkSplit(po, req.IP, req.Name, req.Reason) }), true
	case control.CmdLinkSave:
		return run('c', func(po *control.PanelOper) { resp = s.panelLinkSave(po, req.IP, req.Block, req.New) }), true
	case control.CmdLinkDel:
		return run('c', func(po *control.PanelOper) { resp = s.panelLinkDel(po, req.IP, req.Name) }), true
	case control.CmdMapPlace:
		return run('c', func(po *control.PanelOper) { resp = s.panelMapPlace(po, req.IP, req) }), true
	case control.CmdChannels:
		return run(0, func(*control.PanelOper) { resp.Channels = s.panelChannels(req) }), true
	case control.CmdChannel:
		return run(0, func(*control.PanelOper) {
			if resp.Channel = s.panelChannel(req.Name); resp.Channel == nil {
				resp.Error = "There is no channel " + req.Name + " (any more)."
			}
		}), true
	case control.CmdChanNotice:
		return run('g', func(po *control.PanelOper) { resp = s.panelChanNotice(po, req.IP, req.Name, req.Value) }), true
	case control.CmdChanTopic:
		return run('s', func(po *control.PanelOper) { resp = s.panelChanTopic(po, req.IP, req.Name, req.Value) }), true
	case control.CmdChanSuspend:
		return run('s', func(po *control.PanelOper) { resp = s.panelChanSuspend(po, req.IP, req.Name, req.Reason, req.Life) }), true
	case control.CmdChanUnsuspend:
		return run('s', func(po *control.PanelOper) { resp = s.panelChanUnsuspend(po, req.IP, req.Name) }), true
	case control.CmdAccounts:
		return run('s', func(*control.PanelOper) { resp.Accounts = s.panelAccounts(req) }), true
	case control.CmdAccount:
		return run('s', func(*control.PanelOper) { resp = s.panelAccountView(req.Name) }), true
	case control.CmdSvcData:
		need, ok := svcFlags[req.Kind]
		if !ok {
			return control.Response{Error: "That isn't a Services tab."}, true
		}
		return run(0, func(po *control.PanelOper) {
			if !strings.ContainsAny(po.Flags, need) {
				resp = control.Response{Error: fmt.Sprintf("You need oper flag %c (%s) for that.", need[0], flagNames[need[0]]), Denied: "flag"}
				return
			}
			resp = s.panelSvc(po, req.Kind)
		}), true
	case control.CmdServDo, control.CmdGlobal:
		kind := req.Kind
		if req.Cmd == control.CmdGlobal {
			kind = "global"
		}
		act, ok := servActs[kind]
		if !ok {
			return control.Response{Error: "The Hive Panel can't do that."}, true
		}
		setDeadline(panelLoginWait + 5*time.Second)
		ch := make(chan control.Response, 1)
		r := run(act.flag, func(po *control.PanelOper) {
			s.panelServDo(po, req, act, func(r control.Response) { ch <- r })
		})
		if r.Error != "" {
			return r, true
		}
		select {
		case r := <-ch:
			return r, true
		case <-time.After(panelLoginWait):
			return control.Response{Error: "The server took too long to answer. Please look again in a moment."}, true
		case <-s.done:
			return stopping, true
		}
	}
	if req.As == "" {
		return resp, false
	}
	// The admin commands, for an oper in the panel.
	switch req.Cmd {
	case control.CmdStatus:
		return run(0, func(*control.PanelOper) { resp.Status = s.statusInfo() }), true
	case control.CmdCheck:
		return run('a', func(po *control.PanelOper) {
			resp.Check = s.checkInfo()
			s.panelEvent(po.Account, req.IP, "ran a check")
		}), true
	case control.CmdRehash:
		return run('a', func(po *control.PanelOper) {
			r, err := s.rehash("the Hive Panel (" + po.Account + ")")
			if err != nil {
				resp.Error = err.Error()
				return
			}
			resp.Rehash = r
			s.panelEvent(po.Account, req.IP, "rehashed beeircd.conf")
		}), true
	case control.CmdBackup:
		var po *control.PanelOper
		if r := run('O', func(p *control.PanelOper) { po = p }); r.Error != "" {
			return r, true
		}
		setDeadline(10 * time.Minute)
		b, err := s.backup("")
		if err != nil {
			return control.Response{Error: err.Error()}, true
		}
		if err := control.NoteMadeBy(filepath.Dir(b.File), b.File, po.Account); err != nil {
			s.post(func() { s.log.Printf("backup: noting who made it: %v", err) })
		}
		s.onLoop(func() { s.panelEvent(po.Account, req.IP, "made a backup") })
		return control.Response{Backup: b}, true
	case control.CmdBackups:
		return run('O', func(*control.PanelOper) { resp.Backups = s.panelBackups() }), true
	case control.CmdBackupGet:
		setDeadline(panelLoginWait + 5*time.Second)
		return s.panelBackupGetWait(req), true
	}
	return control.Response{Error: "The Hive Panel can't do " + req.Cmd + "."}, true
}

package server

// The Mail card on the Hive Panel's Settings page (owner only): pick a
// mail service, send a test mail, see whether mails will land in the
// inbox, and choose how new NickServ accounts are confirmed.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/mail"
)

// mailTested is the last test mail that went through: which settings
// (mailKey) and when.
type mailTested struct {
	key string
	at  time.Time
}

// mailKey stands for the settings that decide whether a mail goes out.
func mailKey(m config.Mail) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{m.SMTPServer, m.SMTPUser, m.SMTPPassword, m.SendFrom, m.SendmailPath}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// mailLookup reads TXT records for the spam check (tests replace it).
var mailLookup mail.Lookup

// panelMail is the Mail card (on the loop).
func (s *Server) panelMail() *control.Mail {
	m := s.cfg.Mail
	out := &control.Mail{
		Provider: mail.ProviderOf(m), From: m.SendFrom, Name: m.FromName, Server: m.SMTPServer, User: m.SMTPUser,
		HasPassword: m.SMTPPassword != "", Registration: s.cfg.Services.RegistrationMode(),
		Expire: config.FormatDuration(s.cfg.Services.UnconfirmedExpireOr()),
	}
	if m.UseMail && s.mailOK.key == mailKey(m) {
		out.Tested = s.mailOK.at.Unix()
	}
	for _, p := range mail.Presets {
		out.Presets = append(out.Presets, control.Preset{ID: p.ID, Name: p.Name, Server: p.Server})
	}
	if m.UseMail && m.SendFrom == "" {
		out.Problems = append(out.Problems, "use_mail is on but send_from is empty, so no mail goes out.")
	}
	return out
}

// mailFromForm is the saved mail settings changed as f says (on the loop).
func (s *Server) mailFromForm(f *control.MailForm) (config.Mail, string) {
	m := s.cfg.Mail
	if f == nil {
		return m, "Bad request."
	}
	if f.Provider == "off" {
		m.UseMail = false
		return m, ""
	}
	from := strings.TrimSpace(f.From)
	if !mail.ValidAddress(from) {
		return m, "Type the address mails are sent from, like services@example.org."
	}
	name := strings.TrimSpace(f.Name)
	if len(name) > 60 || strings.ContainsAny(name, "\r\n<>\"\\") {
		return m, "The name people see is up to 60 characters, without < > \" or \\."
	}
	pw := f.Password
	if strings.ContainsAny(pw, "\r\n") || len(pw) > 200 {
		return m, "That password can't be right."
	}
	switch f.Provider {
	case "sendmail":
		m.SMTPServer, m.SMTPUser, m.SMTPPassword = "", "", ""
	case "own":
		srv := strings.TrimSpace(f.Server)
		if _, _, err := net.SplitHostPort(srv); err != nil {
			srv = net.JoinHostPort(srv, "587")
		}
		host, port, err := net.SplitHostPort(srv)
		if err != nil || host == "" || strings.ContainsAny(host, " /@") || !numeric(port) {
			return m, "Type the mail server like mail.example.org or mail.example.org:465."
		}
		user := strings.TrimSpace(f.User)
		if strings.ContainsAny(user, " \r\n") || len(user) > 200 {
			return m, "The login has no spaces."
		}
		if pw == "" && srv == m.SMTPServer && user == m.SMTPUser {
			pw = m.SMTPPassword
		}
		if user != "" && pw == "" {
			return m, "Type the password for " + user + "."
		}
		m.SMTPServer, m.SMTPUser, m.SMTPPassword = srv, user, pw
	default:
		var p *mail.Preset
		for i := range mail.Presets {
			if mail.Presets[i].ID == f.Provider {
				p = &mail.Presets[i]
			}
		}
		if p == nil {
			return m, "Pick how mail is sent."
		}
		if pw == "" && strings.EqualFold(from, m.SMTPUser) && mail.PresetFor(m.SMTPServer) == p {
			pw = m.SMTPPassword
		}
		if pw == "" {
			return m, "Type the app password."
		}
		pw = strings.ReplaceAll(pw, " ", "") // Google shows app passwords in groups of four
		srv := p.Server
		if q := mail.PresetFor(m.SMTPServer); q == p {
			srv = m.SMTPServer // keep a regional server (smtp.zoho.eu) or port 465
		}
		m.SMTPServer, m.SMTPUser, m.SMTPPassword = srv, from, pw
	}
	m.UseMail, m.SendFrom, m.FromName = true, from, name
	return m, ""
}

func numeric(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// panelMailSave saves the Mail card to beeircd.conf (on the loop).
func (s *Server) panelMailSave(po *control.PanelOper, ip string, f *control.MailForm) control.Response {
	m, problem := s.mailFromForm(f)
	if problem != "" {
		return control.Response{Error: problem}
	}
	if !m.UseMail && s.cfg.Services.RegistrationMode() == "mail" {
		return control.Response{Error: "New accounts are confirmed by email. Pick another way for them first, then turn mail off."}
	}
	if s.cfg.Path == "" {
		return control.Response{Error: "This server wasn't started from a config file, so settings can't be saved."}
	}
	before := describeMail(s.cfg.Mail)
	fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		d.Set("mail", "use_mail", fmt.Sprint(m.UseMail))
		if m.UseMail {
			d.Set("mail", "send_from", config.Quote(m.SendFrom))
			d.Set("mail", "from_name", config.Quote(m.FromName))
			d.Set("mail", "smtp_server", config.Quote(m.SMTPServer))
			d.Set("mail", "smtp_user", config.Quote(m.SMTPUser))
			d.Set("mail", "smtp_password", config.Quote(m.SMTPPassword))
		}
		return nil
	})
	if err != nil {
		s.log.Printf("Hive Panel: saving mail: %v", err)
		return control.Response{Error: "Not saved: " + err.Error()}
	}
	s.cfg.Mail = fresh.Mail
	now := describeMail(s.cfg.Mail)
	if now != before {
		s.panelEvent(po.Account, ip, "changed mail to "+now+" (was "+before+")")
		s.sno('a', "Hive Panel: %s changed mail to %s (was %s)", po.Account, now, before)
	}
	return control.Response{Mail: s.panelMail()}
}

// describeMail is the mail settings in a few words, no password.
func describeMail(m config.Mail) string {
	switch p := mail.ProviderOf(m); p {
	case "off":
		return "off"
	case "sendmail":
		return "sendmail, from " + m.SendFrom
	case "own":
		return m.SMTPServer + ", from " + m.SendFrom
	default:
		return mail.PresetFor(m.SMTPServer).Name + ", from " + m.SendFrom
	}
}

// panelMailReg sets how new NickServ accounts are confirmed (on the loop).
// Confirm by email needs a test mail that went through with the saved
// settings, so nobody turns it on while mail is broken.
func (s *Server) panelMailReg(po *control.PanelOper, ip, value string) control.Response {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "mail" && s.cfg.Services.RegistrationMode() != "mail" {
		switch {
		case !s.cfg.Mail.On():
			return control.Response{Error: "Set up mail first."}
		case s.mailOK.key != mailKey(s.cfg.Mail):
			return control.Response{Error: "Send a test mail that goes through first."}
		}
	}
	st, _ := findSetting("registration")
	if r := s.panelSet(po, ip, st.name, value); r.Error != "" {
		return r
	}
	return control.Response{Mail: s.panelMail()}
}

// mailTest sends a test mail with m and runs the spam check. It blocks;
// call it off the loop.
func mailTest(m config.Mail, to, network string) *control.MailTest {
	t := &control.MailTest{To: to}
	start := time.Now()
	body := "Hi,\n\nThis is a test mail from the Hive Panel of " + network + ".\nIf you can read it, services can send mail.\n\nIf it landed in spam, mark it \"not spam\" once, and look at the\nspam check on the Mail card.\n\n" + network + " administrators."
	err := mail.Send(m, to, to, "Test mail from "+network, body)
	t.Took = time.Since(start).Milliseconds()
	if err != nil {
		t.Explain, t.Raw = mail.Explain(m, err), err.Error()
	} else {
		t.OK = true
	}
	t.Domain, t.Checks = mailChecks(m)
	return t
}

// mailChecks is the spam check of m's sender domain (off the loop).
func mailChecks(m config.Mail) (string, []control.MailCheck) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out []control.MailCheck
	for _, c := range mail.CheckDomain(ctx, m, mailLookup) {
		out = append(out, control.MailCheck{Name: c.Name, State: c.State, Text: c.Text, Fix: c.Fix})
	}
	return mail.Domain(m.SendFrom), out
}

// panelMailTest is mail-test: off the loop but for reading the settings
// and noting the result.
func (s *Server) panelMailTest(req control.Request, run func(byte, func(*control.PanelOper)) control.Response) control.Response {
	var (
		po      *control.PanelOper
		m       config.Mail
		problem string
		network string
	)
	if r := run('O', func(p *control.PanelOper) {
		po, network = p, s.cfg.Server.Network
		m, problem = s.mailFromForm(req.Mail)
	}); r.Error != "" {
		return r
	}
	to := strings.TrimSpace(req.Value)
	switch {
	case problem != "":
		return control.Response{Error: problem}
	case !m.UseMail:
		return control.Response{Error: "Mail is off."}
	case !mail.ValidAddress(to):
		return control.Response{Error: "Type the address to send the test mail to."}
	}
	t := mailTest(m, to, network)
	s.onLoop(func() {
		if t.OK {
			s.mailOK = mailTested{key: mailKey(m), at: time.Now()}
			s.panelEvent(po.Account, req.IP, "sent a test mail to "+to+" ("+describeMail(m)+")")
		} else {
			s.panelEvent(po.Account, req.IP, "test mail to "+to+" failed: "+t.Raw)
		}
	})
	return control.Response{MailTest: t}
}

// panelMailDNS is mail-dns: the spam check of the saved settings.
func (s *Server) panelMailDNS(run func(byte, func(*control.PanelOper)) control.Response) control.Response {
	var m config.Mail
	if r := run('O', func(*control.PanelOper) { m = s.cfg.Mail }); r.Error != "" {
		return r
	}
	t := &control.MailTest{}
	if m.UseMail {
		t.Domain, t.Checks = mailChecks(m)
	}
	return control.Response{MailTest: t}
}

package server

// The Hive Panel's network map. The owner (any oper with flag c,
// like the rest of Linked servers) puts each server where it is; the
// places are [[map.place]] blocks in beeircd.conf. Nothing is looked up
// from an address and no person is ever placed.

import (
	"strings"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
)

// mapServerKnown reports whether name is a server the map can show: us,
// one linked now, one with a link block, or one placed before (it may be
// split off just now).
func (s *Server) mapServerKnown(name string) (string, bool) {
	if strings.EqualFold(name, s.cfg.Server.Name) {
		return s.cfg.Server.Name, true
	}
	for _, r := range s.links.servers {
		if strings.EqualFold(r.name, name) {
			return r.name, true
		}
	}
	if b := s.cfg.Link.Server(name); b != nil {
		return b.Name, true
	}
	if p := s.cfg.Map.Place(name); p != nil {
		return p.Server, true
	}
	return "", false
}

func (s *Server) panelMapPlace(po *control.PanelOper, ip string, req control.Request) control.Response {
	fail := func(t string) control.Response { return control.Response{Error: t} }
	if s.cfg.Path == "" {
		return fail("This server wasn't started from a config file, so places can't be saved.")
	}
	name, ok := s.mapServerKnown(strings.TrimSpace(req.Name))
	if !ok {
		return fail(strings.TrimSpace(req.Name) + " isn't a server of this network.")
	}
	if req.Lat == nil || req.Lon == nil {
		if s.cfg.Map.Place(name) == nil {
			return fail(name + " isn't on the map.")
		}
		if _, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
			d.DelBlock("map.place", "server", s.cfg.Map.Place(name).Server)
			return nil
		}); err != nil {
			return fail("Not saved: " + err.Error())
		}
		kept := s.cfg.Map.Places[:0:0]
		for _, p := range s.cfg.Map.Places {
			if !strings.EqualFold(p.Server, name) {
				kept = append(kept, p)
			}
		}
		s.cfg.Map.Places = kept
		s.panelEvent(po.Account, ip, "took "+name+" off the map")
		looking := false
		if strings.EqualFold(name, s.cfg.Server.Name) {
			// The owner's place kept the IP lookup from starting: start it now.
			asked := s.links.ipAsked
			s.startPlaceLookup()
			looking = !asked && s.links.ipAsked
			s.announcePlace()
		}
		for _, p := range s.mapPlaces() {
			if strings.EqualFold(p.Server, name) {
				return control.Response{Done: &control.Done{Text: name + " is back where " + p.From + " puts it: " + p.Name + "."}}
			}
		}
		if looking {
			return control.Response{Done: &control.Done{Text: name + " is off the map until its IP address gives a place."}}
		}
		return control.Response{Done: &control.Done{Text: name + " is off the map."}}
	}
	p := config.MapPlace{Server: name, Name: strings.Join(strings.Fields(req.Value), " "), Lat: *req.Lat, Lon: *req.Lon}
	if err := p.Check(); err != nil {
		return fail(upperFirst(strings.TrimPrefix(err.Error(), "[[map.place]] "+name+": ")) + ".")
	}
	old := s.cfg.Map.Place(name)
	if old == nil && len(s.cfg.Map.Places) >= config.MaxMapPlaces {
		return fail("The map holds 1000 places at most.")
	}
	if old != nil {
		p.Server = old.Server
	}
	if _, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		d.SetBlock("map.place", p.KV())
		return nil
	}); err != nil {
		s.log.Printf("Hive Panel map place: %v", err)
		return fail("Not saved: " + err.Error())
	}
	// Round as saved, so the map shows what the file holds.
	if fresh, err := config.Load(s.cfg.Path); err == nil {
		if q := fresh.Map.Place(name); q != nil {
			p = *q
		}
	}
	if old != nil {
		*old = p
	} else {
		s.cfg.Map.Places = append(s.cfg.Map.Places, p)
	}
	where := p.Name
	if where == "" {
		where = "the map"
	}
	s.panelEvent(po.Account, ip, "put "+name+" on the map ("+where+")")
	if strings.EqualFold(name, s.cfg.Server.Name) {
		s.announcePlace()
	}
	return control.Response{Done: &control.Done{Text: name + " is on the map: " + where + "."}}
}

package server

// The Hive Panel's oper pages that change services: People's Accounts, the
// Services page's Vhosts, Bots, News, Sessions and DEFCON tabs and
// Overview's notice to everyone. Every change is the real NickServ,
// HostServ, BotServ or OperServ command, run for the oper with their oper
// flags (services.WebOper), so the checks, notices to opers and log lines
// are the same as on IRC.

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/services"
)

const (
	accountsPage    = 50
	accountsMaxPage = 200
	busiestShown    = 10
)

// servAct is one action of CmdServDo: the oper flag it needs, the service
// and how its command line is made from the request (problem when the
// request can't be one).
type servAct struct {
	flag    byte
	service string
	args    func(s *Server, r control.Request) (args []string, problem string)
	event   func(r control.Request) string // for the panel's event log
}

// word is one argument that must be one word.
func word(v, what string) (string, string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", "Give " + what + "."
	}
	if strings.ContainsAny(v, " \t\r\n\x00") {
		return "", "That " + strings.TrimPrefix(strings.TrimPrefix(what, "a "), "an ") + " can't have spaces."
	}
	return v, ""
}

// text is free text made one line ("" allowed).
func text(v string) string { return strings.Join(strings.Fields(v), " ") }

// expiry is a panel length ("7d", "0" or "" = none) as services' +expiry.
func expiry(life string) (string, string) {
	d, ok := panelLife(life)
	if !ok {
		return "", "That length isn't one I know. Use 1h, 1d, 7d, 30d or 0 for until removed."
	}
	if d <= 0 {
		return "", ""
	}
	return "+" + shortLength(d), ""
}

// shortLength is d as 7d, 12h or 30m.
func shortLength(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return strconv.FormatInt(int64(d/(24*time.Hour)), 10) + "d"
	case d%time.Hour == 0:
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	}
	return strconv.FormatInt(int64((d+time.Minute-1)/time.Minute), 10) + "m"
}

func oneNick(cmd ...string) func(*Server, control.Request) ([]string, string) {
	return func(_ *Server, r control.Request) ([]string, string) {
		n, p := word(r.Name, "a nick")
		return append(cmd, n), p
	}
}

var servActs = map[string]servAct{
	"suspend": {'s', "NickServ", func(_ *Server, r control.Request) ([]string, string) {
		n, p := word(r.Name, "a nick")
		if p != "" {
			return nil, p
		}
		args := []string{"SUSPEND", n}
		e, p := expiry(r.Life)
		if p != "" {
			return nil, p
		}
		if e != "" {
			args = append(args, e)
		}
		if why := text(r.Reason); why != "" {
			args = append(args, why)
		}
		return args, ""
	}, func(r control.Request) string { return "suspended the account of " + r.Name }},
	"unsuspend": {'s', "NickServ", oneNick("UNSUSPEND"), func(r control.Request) string { return "unsuspended the account of " + r.Name }},
	"drop":      {'s', "NickServ", oneNick("DROP"), func(r control.Request) string { return "dropped the nick " + r.Name }},
	"password": {'s', "NickServ", func(_ *Server, r control.Request) ([]string, string) {
		n, p := word(r.Name, "a nick")
		if p != "" {
			return nil, p
		}
		pw, p := word(r.Password, "a new password")
		return []string{"SASET", "PASSWORD", n, pw}, p
	}, func(r control.Request) string { return "set a new password for " + r.Name }},
	"email": {'s', "NickServ", func(_ *Server, r control.Request) ([]string, string) {
		n, p := word(r.Name, "a nick")
		if p != "" {
			return nil, p
		}
		mail := strings.TrimSpace(r.Value)
		if mail == "" {
			mail = "OFF"
		}
		mail, p = word(mail, "an email address")
		return []string{"SASET", "EMAIL", n, mail}, p
	}, func(r control.Request) string { return "changed the email of " + r.Name }},

	"vhost-ok": {'h', "HostServ", oneNick("ACTIVATE"), func(r control.Request) string { return "approved the vhost of " + r.Name }},
	"vhost-no": {'h', "HostServ", func(_ *Server, r control.Request) ([]string, string) {
		n, p := word(r.Name, "a nick")
		args := []string{"REJECT", n}
		if why := text(r.Reason); why != "" {
			args = append(args, why)
		}
		return args, p
	}, func(r control.Request) string { return "turned down the vhost of " + r.Name }},
	"vhost-set": {'h', "HostServ", func(_ *Server, r control.Request) ([]string, string) {
		n, p := word(r.Name, "a nick")
		if p != "" {
			return nil, p
		}
		v, p := word(r.Value, "a vhost")
		return []string{"SET", n, v}, p
	}, func(r control.Request) string { return "set the vhost of " + r.Name }},
	"vhost-del": {'h', "HostServ", oneNick("DEL"), func(r control.Request) string { return "removed the vhost of " + r.Name }},

	// Bots: Name is the bot's nick (now), Value the new nick (change),
	// Mask user@host and Reason the real name.
	"bot-add": {'b', "BotServ", func(_ *Server, r control.Request) ([]string, string) {
		n, p := word(r.Name, "a nick")
		if p != "" {
			return nil, p
		}
		user, host, p := userHost(r.Mask)
		if p != "" {
			return nil, p
		}
		real := text(r.Reason)
		if real == "" {
			real = n
		}
		return []string{"BOT", "ADD", n, user, host, real}, ""
	}, func(r control.Request) string { return "added the bot " + r.Name }},
	"bot-change": {'b', "BotServ", func(_ *Server, r control.Request) ([]string, string) {
		old, p := word(r.Name, "the bot's nick")
		if p != "" {
			return nil, p
		}
		n, p := word(r.Value, "a nick")
		if p != "" {
			return nil, p
		}
		user, host, p := userHost(r.Mask)
		if p != "" {
			return nil, p
		}
		args := []string{"BOT", "CHANGE", old, n, user, host}
		if real := text(r.Reason); real != "" {
			args = append(args, real)
		}
		return args, ""
	}, func(r control.Request) string { return "changed the bot " + r.Name }},
	"bot-del": {'b', "BotServ", oneNick("BOT", "DEL"), func(r control.Request) string { return "deleted the bot " + r.Name }},

	// News: Name is the kind (logon, oper, random).
	"news-add": {'g', "OperServ", func(_ *Server, r control.Request) ([]string, string) {
		cmd := services.NewsCmd(r.Name)
		if cmd == "" {
			return nil, "That isn't a kind of news."
		}
		t := text(r.Value)
		if t == "" {
			return nil, "Type the news first."
		}
		return []string{cmd, "ADD", t}, ""
	}, func(r control.Request) string { return "added " + r.Name + " news" }},
	"news-del": {'g', "OperServ", func(s *Server, r control.Request) ([]string, string) {
		cmd := services.NewsCmd(r.Name)
		if cmd == "" {
			return nil, "That isn't a kind of news."
		}
		n := s.svc.NewsNumber(r.Name, r.ID)
		if n == 0 {
			return nil, "That news is gone already."
		}
		return []string{cmd, "DEL", strconv.Itoa(n)}, ""
	}, func(r control.Request) string { return "deleted " + r.Name + " news" }},

	// Session exceptions: Mask, Value (the limit), Reason, Life.
	"except-add": {'k', "OperServ", func(_ *Server, r control.Request) ([]string, string) {
		m, p := word(r.Mask, "an address mask")
		if p != "" {
			return nil, p
		}
		n, err := strconv.Atoi(strings.TrimSpace(r.Value))
		if err != nil || n < 0 || n > 10000 {
			return nil, "The limit is a number from 0 to 10000 (0 = no limit)."
		}
		args := []string{"EXCEPTION", "ADD"}
		e, p := expiry(r.Life)
		if p != "" {
			return nil, p
		}
		if e != "" {
			args = append(args, e)
		}
		args = append(args, m, strconv.Itoa(n))
		if why := text(r.Reason); why != "" {
			args = append(args, why)
		}
		return args, ""
	}, func(r control.Request) string { return "added a session exception" }},
	"except-del": {'k', "OperServ", func(_ *Server, r control.Request) ([]string, string) {
		m, p := word(r.Mask, "an address mask")
		return []string{"EXCEPTION", "DEL", m}, p
	}, func(r control.Request) string { return "removed a session exception" }},

	// Ignores: Mask, Reason, Life ("0" or "" = until removed).
	"ignore-add": {'k', "OperServ", func(_ *Server, r control.Request) ([]string, string) {
		m, p := word(r.Mask, "a nick or mask")
		if p != "" {
			return nil, p
		}
		d, ok := panelLife(r.Life)
		if !ok {
			return nil, "That length isn't one I know. Use 1h, 1d, 7d, 30d or 0 for until removed."
		}
		t := "0"
		if d > 0 {
			t = shortLength(d)
		}
		args := []string{"IGNORE", "ADD", t, m}
		if why := text(r.Reason); why != "" {
			args = append(args, why)
		}
		return args, ""
	}, func(r control.Request) string { return "added an ignore" }},
	"ignore-del": {'k', "OperServ", func(_ *Server, r control.Request) ([]string, string) {
		m, p := word(r.Mask, "a nick or mask")
		return []string{"IGNORE", "DEL", m}, p
	}, func(r control.Request) string { return "removed an ignore" }},

	"defcon": {'a', "OperServ", func(_ *Server, r control.Request) ([]string, string) {
		n, err := strconv.Atoi(strings.TrimSpace(r.Value))
		if err != nil || n < 1 || n > 5 {
			return nil, "DEFCON is a level from 1 to 5."
		}
		return []string{"DEFCON", strconv.Itoa(n)}, ""
	}, func(r control.Request) string { return "set DEFCON " + strings.TrimSpace(r.Value) }},

	"global": {'g', "OperServ", func(_ *Server, r control.Request) ([]string, string) {
		t := text(r.Value)
		if t == "" {
			return nil, "Type a message first."
		}
		if utf8.RuneCountInString(t) > noticeMax {
			return nil, fmt.Sprintf("That is too long (%d characters at most).", noticeMax)
		}
		return []string{"GLOBAL", t}, ""
	}, func(control.Request) string { return "sent a notice to everyone" }},
}

// userHost splits user@host for a bot.
func userHost(v string) (user, host, problem string) {
	v = strings.TrimSpace(v)
	user, host, ok := strings.Cut(v, "@")
	if !ok || user == "" || host == "" || strings.ContainsAny(v, " \t\r\n\x00") {
		return "", "", "Give the bot's user@host, like bot@services.example."
	}
	return user, host, ""
}

// panelServDo runs one services change for po; reply gets the answer, on
// the loop, at once or (a password being hashed) a moment later.
func (s *Server) panelServDo(po *control.PanelOper, req control.Request, act servAct, reply func(control.Response)) {
	a, bad := s.panelAccount(po)
	if bad != nil {
		reply(*bad)
		return
	}
	args, problem := act.args(s, req)
	if problem != "" {
		reply(control.Response{Error: problem})
		return
	}
	s.svc.WebOper(a.ID, req.IP, po.Flags, act.service, args, func(ok bool, answer string) {
		if !ok {
			if answer == "" {
				answer = "Nothing changed."
			}
			reply(control.Response{Error: answer})
			return
		}
		s.panelEvent(po.Account, req.IP, act.event(req))
		if answer == "" {
			answer = "Done."
		}
		reply(control.Response{Done: &control.Done{Text: answer}})
	})
}

// panelAccounts is People's Accounts list.
func (s *Server) panelAccounts(req control.Request) *control.Accounts {
	q := req.Query
	if len(q) > 100 {
		q = q[:100]
	}
	rows := s.svc.WebAccounts(q)
	out := &control.Accounts{Rows: []control.AccountRow{}}
	var match []services.AccountRow
	for _, r := range rows {
		out.Total++
		if r.Online > 0 {
			out.Online++
		}
		if r.Suspended {
			out.Suspended++
		}
		if r.Unconfirmed {
			out.Unconfirmed++
		}
		switch req.Filter {
		case "online":
			if r.Online == 0 {
				continue
			}
		case "suspended":
			if !r.Suspended {
				continue
			}
		case "unconfirmed":
			if !r.Unconfirmed {
				continue
			}
		}
		match = append(match, r)
	}
	out.Matched = len(match)
	limit := req.Limit
	if limit <= 0 {
		limit = accountsPage
	}
	limit = min(limit, accountsMaxPage)
	off := max(0, min(req.Offset, len(match)))
	out.Offset = off
	for _, r := range match[off:min(off+limit, len(match))] {
		out.Rows = append(out.Rows, accountRow(r))
	}
	return out
}

func accountRow(r services.AccountRow) control.AccountRow {
	return control.AccountRow{Name: r.Name, Email: r.Email, Registered: r.Registered, LastSeen: r.LastSeen, Nicks: r.Nicks,
		Online: r.Online, Suspended: r.Suspended, Oper: r.Oper, Unconfirmed: r.Unconfirmed}
}

// panelAccountView is one account opened from the list.
func (s *Server) panelAccountView(name string) control.Response {
	v := s.svc.WebAccount(strings.TrimSpace(name))
	if v == nil {
		return control.Response{Error: "No account has the nick " + name + "."}
	}
	out := &control.Account{AccountRow: accountRow(v.AccountRow), NickList: v.NickList, LastHost: v.LastHost, VHost: v.VHost,
		Founder: v.Founder, NoExpire: v.NoExpire}
	if out.Founder == nil {
		out.Founder = []string{}
	}
	if v.Suspended {
		out.SuspendedBy, out.SuspendReason, out.SuspendedAt = v.SuspendedBy, v.SuspendReason, v.SuspendedAt
		if v.SuspendUntil.Unix() > 0 {
			out.SuspendUntil = v.SuspendUntil
		}
	}
	switch {
	case v.Admin:
		out.Locked = "This is the server owner's account. Only they can change it."
	case v.Oper:
		out.Locked = "This is an oper's account. Services don't suspend, drop or change opers' accounts."
	}
	return control.Response{Account: out}
}

// svcFlags are the flags each Services tab needs (any one of them).
var svcFlags = map[string]string{"vhosts": "h", "bots": "b", "news": "g", "sessions": "k", "defcon": "ak"}

// panelSvc is one tab of the Services page.
func (s *Server) panelSvc(po *control.PanelOper, kind string) control.Response {
	has := func(f byte) bool { return strings.IndexByte(po.Flags, f) >= 0 }
	out := &control.Svc{Kind: kind}
	switch kind {
	case "vhosts":
		waiting, active := s.svc.WebVHosts()
		for _, v := range waiting {
			out.Waiting = append(out.Waiting, control.VHostRow{Nick: v.Nick, VHost: v.Mask(), Creator: v.Creator, Created: v.Created})
		}
		for _, v := range active {
			out.Active = append(out.Active, control.VHostRow{Nick: v.Nick, VHost: v.Mask(), Creator: v.Creator, Created: v.Created})
		}
	case "bots":
		for _, b := range s.svc.WebBots() {
			out.Bots = append(out.Bots, control.BotRow{Nick: b.Nick, User: b.Ident, Host: b.Host, Real: b.Realname, Created: b.Created,
				Private: b.Private, Channels: b.Channels})
		}
	case "news":
		for _, k := range []string{"logon", "oper", "random"} {
			l := control.NewsList{Kind: k, About: services.NewsAbout(k), Max: services.MaxNews, Items: []control.NewsItem{}}
			for _, n := range s.svc.WebNews(k) {
				l.Items = append(l.Items, control.NewsItem{ID: n.ID, Text: n.Text, SetBy: n.SetBy, SetAt: n.SetAt})
			}
			out.News = append(out.News, l)
		}
	case "sessions":
		limit, busiest, excepts := s.svc.WebSessions(busiestShown)
		out.SessionLimit = limit
		for _, b := range busiest {
			out.Busiest = append(out.Busiest, control.SessionRow{IP: b.IP, Count: b.Count, Limit: b.Limit})
		}
		for _, e := range excepts {
			out.Excepts = append(out.Excepts, control.SessionExcept{Mask: e.Mask, Limit: e.Max, Reason: e.Reason, SetBy: e.SetBy, SetAt: e.SetAt, Expires: e.Expires})
		}
	case "defcon":
		out.Defcon = s.svc.DefconLevel()
		for n := 1; n <= 5; n++ {
			out.Levels = append(out.Levels, services.DefconWords(n))
		}
		out.CanDefcon, out.CanIgnore = has('a'), has('k')
		if out.CanIgnore {
			for _, g := range s.svc.WebIgnores() {
				r := control.IgnoreRow{Mask: g.Mask, Reason: g.Reason, SetBy: g.SetBy, SetAt: g.SetAt}
				if g.Expires.Unix() > 0 {
					r.Expires = g.Expires
				}
				out.Ignores = append(out.Ignores, r)
			}
		}
	default:
		return control.Response{Error: "That isn't a Services tab."}
	}
	return control.Response{Svc: out}
}

package server

// The Hive Panel's Opers page. The same oper entries and the same
// rules as AdminServ OPER (flag a): an oper only gives flags they have,
// only takes away flags they have, removes only opers whose flags they all
// have; the owner ([services] admin) is set in beeircd.conf and locked.
// One more rule here: nobody removes themselves or takes their own flag a
// (they would lock themselves out of the panel). Every change goes into
// AdminServ HISTORY, so the toast's Undo (and AS UNDO) can put it back.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
)

func (s *Server) operOnline() map[int64]bool {
	on := map[int64]bool{}
	for _, c := range s.clients {
		if c.isOper() {
			on[c.operAccount] = true
		}
	}
	for _, g := range s.links.remoteOpers {
		on[g.id] = true
	}
	return on
}

// panelOwner reports whether po is the network owner: the [services]
// admin on the services server.
func (s *Server) panelOwner(po *control.PanelOper) bool {
	return po.Owner && !s.svc.Off()
}

// panelNetwork reports whether po may change entries with network reach:
// the owner, or an oper whose own entry has network reach.
func (s *Server) panelNetwork(po *control.PanelOper) bool {
	if s.panelOwner(po) {
		return true
	}
	a, err := s.store.AccountByNick(po.Account)
	if err != nil || a == nil {
		return false
	}
	o, err := s.store.OperByAccount(a.ID)
	return err == nil && o.Network()
}

func (s *Server) panelOpers(po *control.PanelOper) (*control.Opers, string) {
	list, err := s.store.Opers()
	if err != nil {
		s.log.Printf("services database: %v", err)
		return nil, "Something went wrong on the server."
	}
	list = s.withoutOwner(list)
	on := s.operOnline()
	out := &control.Opers{OwnerView: s.panelOwner(po)}
	if admin := s.cfg.Services.Admin; admin != "" {
		a, _ := s.store.AccountByNick(admin)
		row := control.OperRow{Account: admin, Class: "netadmin", All: allFlags, Hosts: s.adminHosts(), Owner: true,
			Password: s.cfg.Services.AdminPassword != ""}
		if !s.svc.Off() {
			row.Reach = store.ReachNetwork
		}
		if a != nil {
			row.Account, row.Online = a.Name, on[a.ID]
			if o, _ := s.operEntry(a); o != nil {
				row.Title = o.Title
			}
		}
		out.Rows = append(out.Rows, row)
	}
	sort.Slice(list, func(i, j int) bool { return irc.Fold(list[i].Account) < irc.Fold(list[j].Account) })
	for i := range list {
		o := &list[i]
		v := s.viewOf(o)
		out.Rows = append(out.Rows, control.OperRow{Account: o.Account, Class: v.class, Flags: o.Flags, All: v.flags,
			Hosts: o.Hosts, Title: v.title, Online: on[o.AccountID], Password: o.PassHash != "", Disabled: o.Disabled,
			Reach: o.Reach, AddedBy: o.AddedBy, AddedAt: o.AddedAt})
	}
	for _, oc := range s.cfg.Classes() {
		out.Classes = append(out.Classes, control.OperClass{Name: oc.Name, Flags: oc.Flags})
	}
	return out, ""
}

// lacking is the letters of want that have doesn't hold.
func lacking(have, want string) string {
	var b strings.Builder
	for i := 0; i < len(want); i++ {
		if strings.IndexByte(have, want[i]) < 0 {
			b.WriteByte(want[i])
		}
	}
	return b.String()
}

// flagWords is "flag k" or "flags g and k".
func flagWords(l string) string {
	if len(l) == 1 {
		return "flag " + l
	}
	parts := strings.Split(l, "")
	return "flags " + strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// panelOperTarget finds the entry req.Name names.
func (s *Server) panelOperTarget(name string) (*store.Account, *store.Oper, string) {
	a, err := s.store.AccountByNick(strings.TrimSpace(name))
	if err != nil {
		s.log.Printf("services database: %v", err)
		return nil, nil, "Something went wrong on the server."
	}
	if a == nil {
		return nil, nil, strings.TrimSpace(name) + " isn't a registered nick. They register first: /ns register <password>"
	}
	if s.isAdminAccount(a) {
		return nil, nil, a.Name + " is the owner (the server admin in beeircd.conf); change it there."
	}
	cur, err := s.store.OperByAccount(a.ID)
	if err != nil {
		s.log.Printf("services database: %v", err)
		return nil, nil, "Something went wrong on the server."
	}
	return a, cur, ""
}

// panelOperSave adds or changes an entry for po. hash is the new oper
// password, already hashed ("" = keep / none).
func (s *Server) panelOperSave(po *control.PanelOper, ip string, req control.Request, hash string) control.Response {
	fail := func(f string, a ...any) control.Response { return control.Response{Error: fmt.Sprintf(f, a...)} }
	a, cur, problem := s.panelOperTarget(req.Name)
	if problem != "" {
		return fail("%s", problem)
	}
	switch {
	case req.New && cur != nil:
		return fail("%s is an oper already. Open their row to change them.", a.Name)
	case !req.New && cur == nil:
		return fail("%s isn't an oper (any more).", a.Name)
	}
	// An entry with flags po lacks is out of po's reach (as AdminServ
	// OPER): its password or hosts would let po sign in as it.
	if cur != nil {
		if l := lacking(po.Flags, s.viewOf(cur).flags); l != "" {
			return fail("You can't change %s: they have %s and you don't.", a.Name, flagWords(l))
		}
		if cur.Network() && !s.panelNetwork(po) {
			return fail("You can't change %s: their admin reach is the whole network and yours isn't.", a.Name)
		}
	}
	o := &store.Oper{AccountID: a.ID, Account: a.Name, AddedBy: po.Account, AddedAt: time.Now()}
	if cur != nil {
		cp := *cur
		o = &cp
	}
	// class
	o.Class = ""
	if c := strings.TrimSpace(req.Class); c != "" {
		oc, ok := s.cfg.Class(c)
		if !ok {
			return fail("There is no class %s.", c)
		}
		o.Class = oc.Name
	}
	// own flags
	flags, bad := cleanFlags(strings.TrimSpace(req.Flags))
	if bad != 0 {
		return fail("%c isn't an oper flag. Flags: a admin, c links, g global, h hosts, k kill, s services.", bad)
	}
	o.Flags = flags
	if o.Class == "" && o.Flags == "" {
		return fail("Give a class or at least one flag.")
	}
	// hosts
	hosts, ok := operMasks(strings.FieldsFunc(req.Hosts, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' }))
	if !ok {
		return fail("Allowed from: masks like *@192.168.50.* or ~ember@*.example.net, up to 20.")
	}
	o.Hosts = hosts
	if hash != "" {
		o.PassHash = hash
	}
	// reach: only the network owner gives or takes it
	if r := strings.ToLower(strings.TrimSpace(req.Reach)); r != "" {
		if r != store.ReachHome && r != store.ReachNetwork {
			return fail("Reach is home or network.")
		}
		if want := cleanReach(r); want != o.Reach {
			if !s.panelOwner(po) {
				return fail("Only %s gives or takes whole-network admin reach.", s.ownerWhere())
			}
			o.Reach = want
		}
	}
	// the rules
	newAll, oldAll := s.viewOf(o).flags, ""
	if cur != nil {
		oldAll = s.viewOf(cur).flags
	}
	if l := lacking(po.Flags, lacking(oldAll, newAll)); l != "" {
		return fail("You can't give %s: you don't have it yourself.", flagWords(l))
	}
	if l := lacking(po.Flags, lacking(newAll, oldAll)); l != "" {
		return fail("You can't take %s away: you don't have it yourself.", flagWords(l))
	}
	if irc.EqualFold(a.Name, po.Account) && strings.IndexByte(newAll, 'a') < 0 {
		return fail("You can't take flag a from yourself here: you would be locked out of the panel.")
	}
	if cur != nil && encodeOper(cur) == encodeOper(o) && hash == "" {
		return fail("Nothing changed.")
	}
	if err := s.store.SaveOper(o); err != nil {
		s.log.Printf("services database: %v", err)
		return fail("Something went wrong on the server.")
	}
	who := po.Account + " (Hive Panel)"
	var id int64
	if cur == nil || encodeOper(cur) != encodeOper(o) {
		id = s.recordBy(who, "oper", a.Name, encodeOper(cur), encodeOper(o))
	}
	if hash != "" {
		s.svc.ClearLockout(operLockKey(a.ID))
		if cur != nil {
			s.recordBy(who, "oper", a.Name, "password", "password")
		}
	}
	s.recheckOpers(a.ID)
	what := "changed the oper entry of " + a.Name
	if cur == nil {
		what = "made " + a.Name + " an oper"
	}
	s.panelEvent(po.Account, ip, what+" ("+orNone(newAll)+")")
	s.sno('a', "Hive Panel: %s %s: class %s, flags %s, from %s", po.Account, what, orNone(o.Class), orNone(newAll), strings.Join(hosts, " "))
	return control.Response{Changed: &control.Changed{Name: a.Name, Old: oldAll, New: newAll, ID: id}}
}

// panelOperDel removes an entry for po.
func (s *Server) panelOperDel(po *control.PanelOper, ip, name string) control.Response {
	a, cur, problem := s.panelOperTarget(name)
	if problem != "" {
		return control.Response{Error: problem}
	}
	if cur == nil {
		return control.Response{Error: a.Name + " isn't an oper (any more)."}
	}
	if irc.EqualFold(a.Name, po.Account) {
		return control.Response{Error: "You can't remove yourself here."}
	}
	all := s.viewOf(cur).flags
	if l := lacking(po.Flags, all); l != "" {
		return control.Response{Error: fmt.Sprintf("You can't remove %s: they have %s and you don't.", a.Name, flagWords(l))}
	}
	if cur.Network() && !s.panelNetwork(po) {
		return control.Response{Error: fmt.Sprintf("You can't remove %s: their admin reach is the whole network and yours isn't.", a.Name)}
	}
	if _, err := s.store.DeleteOper(a.ID); err != nil {
		s.log.Printf("services database: %v", err)
		return control.Response{Error: "Something went wrong on the server."}
	}
	if s.panelGone == nil {
		s.panelGone = map[int64]string{}
	}
	s.panelGone[a.ID] = cur.PassHash // so an undo brings the password back too
	id := s.recordBy(po.Account+" (Hive Panel)", "oper", a.Name, encodeOper(cur), "")
	s.recheckOpers(a.ID)
	s.panelEvent(po.Account, ip, "removed "+a.Name+" as an oper")
	s.sno('a', "Hive Panel: %s removed %s as an oper", po.Account, a.Name)
	return control.Response{Changed: &control.Changed{Name: a.Name, Old: all, ID: id}}
}

// panelOperUndo puts an oper entry back as it was before HISTORY entry ch,
// when po could have made that change.
func (s *Server) panelOperUndo(po *control.PanelOper, ip string, ch store.Change) control.Response {
	if ch.Old == "password" || ch.New == "password" {
		return control.Response{Error: "Password changes can't be undone. Set a new one."}
	}
	a, cur, problem := s.panelOperTarget(ch.Key)
	if problem != "" {
		return control.Response{Error: problem}
	}
	if encodeOper(cur) != ch.New {
		return control.Response{Error: a.Name + "'s oper entry has changed again since."}
	}
	var o *store.Oper
	if ch.Old != "" {
		var r operRecord
		if json.Unmarshal([]byte(ch.Old), &r) != nil {
			return control.Response{Error: "That change can't be read."}
		}
		o = &store.Oper{AccountID: a.ID, Account: a.Name, Class: r.Class, Flags: r.Flags, Title: r.Title, Vhost: r.Vhost,
			Swhois: r.Swhois, Hosts: r.Hosts, Disabled: r.Disabled, CertFPs: r.CertFPs, Reach: cleanReach(r.Reach), AddedBy: po.Account, AddedAt: time.Now()}
		if cur != nil {
			o.PassHash, o.DisabledBy, o.AddedBy, o.AddedAt = cur.PassHash, cur.DisabledBy, cur.AddedBy, cur.AddedAt
		} else {
			o.PassHash = s.panelGone[a.ID]
		}
	}
	before, after := "", ""
	if cur != nil {
		before = s.viewOf(cur).flags
	}
	if o != nil {
		after = s.viewOf(o).flags
	}
	// po must cover the entry as it is and as it would be (as AS UNDO).
	if l := lacking(po.Flags, before); l != "" {
		return control.Response{Error: fmt.Sprintf("You can't change %s: they have %s and you don't.", a.Name, flagWords(l))}
	}
	if l := lacking(po.Flags, after); l != "" {
		return control.Response{Error: fmt.Sprintf("You can't undo that: it gives %s and you don't have it.", flagWords(l))}
	}
	if irc.EqualFold(a.Name, po.Account) && strings.IndexByte(after, 'a') < 0 {
		return control.Response{Error: "You can't take flag a from yourself here."}
	}
	if (cur.Network() || o.Network()) && !s.panelNetwork(po) {
		return control.Response{Error: fmt.Sprintf("You can't change %s: their admin reach is the whole network and yours isn't.", a.Name)}
	}
	wasReach := ""
	if cur != nil {
		wasReach = cur.Reach
	}
	if o != nil && o.Reach != wasReach && !s.panelOwner(po) {
		return control.Response{Error: "That change also changes the admin reach of " + a.Name + ", and only the network owner gives or takes that."}
	}
	var err error
	if o == nil {
		_, err = s.store.DeleteOper(a.ID)
	} else {
		err = s.store.SaveOper(o)
	}
	if err != nil {
		s.log.Printf("services database: %v", err)
		return control.Response{Error: "Something went wrong on the server."}
	}
	delete(s.panelGone, a.ID)
	s.recordBy(po.Account+" (Hive Panel)", "oper", a.Name, ch.New, encodeOper(o))
	s.recheckOpers(a.ID)
	s.panelEvent(po.Account, ip, "put the oper entry of "+a.Name+" back")
	return control.Response{Changed: &control.Changed{Name: a.Name, Old: before, New: after}}
}

package server

// The Hive Panel's People page. Everyone on the network (every
// server), searchable, one page at a time; one person's details; a notice,
// a disconnect (flag k) or a network ban (flag k, like OperServ AKILL).
// Real hosts and addresses are only shown to opers with flag h, and only
// they can search by them.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

const (
	peoplePage    = 50
	peopleMaxPage = 200
	noticeMax     = 400
)

func (s *Server) isOperUser(u *state.User) bool { return u.Modes['o'] }

// brief is u's row; geo adds the country and network (flag h only).
func brief(u *state.User, geo bool) control.PersonBrief {
	b := control.PersonBrief{UID: u.UID, Nick: u.Nick, Host: u.Host, Server: u.Server, Account: u.Account,
		Oper: u.Modes['o'], Channels: len(u.Channels), SignOn: u.SignOn}
	if geo {
		b.Country, b.ASN, b.ASOrg = u.Country, u.ASN, u.ASOrg
	}
	return b
}

// geoOn reports whether GeoIP has a database loaded.
func (s *Server) geoOn() bool {
	return s.cfg.GeoIP.On() && (s.geo.set.Country != nil || s.geo.set.ASN != nil)
}

// geoHit reports whether q (lower case) is u's country code or name, or
// network number ("as4788", "4788") or owner.
func (s *Server) geoHit(u *state.User, q string, names map[string]string) bool {
	if u.Country != "" {
		if q == strings.ToLower(u.Country) {
			return true
		}
		name, ok := names[u.Country]
		if !ok {
			name = strings.ToLower(s.geo.set.Lookup(u.IP).Name)
			names[u.Country] = name
		}
		if len(q) >= 3 && strings.Contains(name, q) {
			return true
		}
	}
	if u.ASN != 0 {
		n := strings.TrimPrefix(q, "as")
		if n == strconv.FormatUint(uint64(u.ASN), 10) {
			return true
		}
		if len(q) >= 3 && strings.Contains(strings.ToLower(u.ASOrg), q) {
			return true
		}
	}
	return false
}

// panelPeople is one page of the People list for po.
func (s *Server) panelPeople(po *control.PanelOper, req control.Request) *control.People {
	seeHosts := strings.IndexByte(po.Flags, 'h') >= 0
	q := strings.ToLower(strings.TrimSpace(req.Query))
	if len(q) > 100 {
		q = q[:100]
	}
	geo := seeHosts && s.geoOn()
	out := &control.People{Geo: geo}
	names := map[string]string{}
	var match []*state.User
	for _, u := range s.net.Users() {
		if u.Service {
			continue
		}
		out.Online++
		oper := s.isOperUser(u)
		if u.Account != "" {
			out.LoggedIn++
		} else {
			out.Guests++
		}
		if oper {
			out.Opers++
		}
		switch req.Filter {
		case "in":
			if u.Account == "" {
				continue
			}
		case "guests":
			if u.Account != "" {
				continue
			}
		case "opers":
			if !oper {
				continue
			}
		}
		if q != "" {
			hit := strings.Contains(strings.ToLower(u.Nick), q) || strings.Contains(strings.ToLower(u.Host), q) ||
				strings.Contains(strings.ToLower(u.Account), q) || strings.Contains(strings.ToLower(u.Ident+"@"+u.Host), q)
			if !hit && seeHosts {
				hit = strings.Contains(strings.ToLower(u.RealHost), q) || strings.Contains(u.IP, q)
			}
			if !hit && geo {
				hit = s.geoHit(u, q, names)
			}
			if !hit {
				continue
			}
		}
		match = append(match, u)
	}
	sort.Slice(match, func(i, j int) bool { return irc.Fold(match[i].Nick) < irc.Fold(match[j].Nick) })
	out.Matched = len(match)
	limit := req.Limit
	if limit <= 0 {
		limit = peoplePage
	}
	limit = min(limit, peopleMaxPage)
	off := max(0, min(req.Offset, len(match)))
	out.Offset = off
	end := min(off+limit, len(match))
	out.Rows = make([]control.PersonBrief, 0, end-off)
	for _, u := range match[off:end] {
		out.Rows = append(out.Rows, brief(u, geo))
	}
	return out
}

// panelPerson is one person's details for po; nil when they're gone.
func (s *Server) panelPerson(po *control.PanelOper, uid string) *control.Person {
	u := s.net.UserByUID(uid)
	if u == nil || u.Service {
		return nil
	}
	seeHosts := strings.IndexByte(po.Flags, 'h') >= 0
	geo := seeHosts && s.geoOn()
	p := &control.Person{PersonBrief: brief(u, geo), Ident: u.Ident, Realname: u.Realname, TLS: u.TLS, Away: u.Away, Modes: u.ModeString()}
	if seeHosts {
		p.RealHost, p.IP = u.RealHost, irc.DisplayIP(u.IP)
	}
	if geo && u.Country != "" {
		if p.CountryName = s.geo.set.Lookup(u.IP).Name; p.CountryName == "" {
			p.CountryName = u.Country
		}
	}
	for _, ch := range u.Channels {
		pre := ""
		if m := ch.Members[u.UID]; m != nil {
			pre = m.Prefix()
		}
		p.Chans = append(p.Chans, pre+ch.Name)
	}
	sort.Slice(p.Chans, func(i, j int) bool {
		return irc.Fold(strings.TrimLeft(p.Chans[i], "~&@%+")) < irc.Fold(strings.TrimLeft(p.Chans[j], "~&@%+"))
	})
	if c := s.clients[u.UID]; c != nil {
		p.Local = true
		p.Idle = c.lastMsg
		if c.isOper() {
			p.OperAs = orNone(c.operClass) + " · " + c.operFlags
		}
	} else if u.Modes['o'] {
		p.OperAs = orNone(u.OperClass) + " · " + u.OperFlags
	}
	return p
}

// panelTarget finds the person an action is for; problem when gone.
func (s *Server) panelTarget(uid string) (*state.User, string) {
	u := s.net.UserByUID(uid)
	switch {
	case u == nil:
		return nil, "They have left."
	case u.Service:
		return nil, "That is a service."
	}
	return u, ""
}

func (s *Server) panelNotice(po *control.PanelOper, ip, uid, text string) control.Response {
	u, problem := s.panelTarget(uid)
	if problem != "" {
		return control.Response{Error: problem}
	}
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return control.Response{Error: "Type a message first."}
	}
	if utf8.RuneCountInString(text) > noticeMax {
		return control.Response{Error: fmt.Sprintf("That is too long (%d characters at most).", noticeMax)}
	}
	host{s}.ServerNotice(u.UID, "*** Notice from "+po.Account+": "+text)
	s.panelEvent(po.Account, ip, "sent a notice to "+u.Nick)
	return control.Response{Done: &control.Done{Text: "Notice sent to " + u.Nick + "."}}
}

func (s *Server) panelKill(po *control.PanelOper, ip, uid, reason string) control.Response {
	u, problem := s.panelTarget(uid)
	if problem != "" {
		return control.Response{Error: problem}
	}
	reason = strings.Join(strings.Fields(reason), " ")
	if reason == "" {
		reason = "Disconnected by an operator"
	}
	nick := u.Nick
	s.killUser(u, po.Account, reason)
	s.panelEvent(po.Account, ip, "disconnected "+nick+" ("+reason+")")
	return control.Response{Done: &control.Done{Text: nick + " was disconnected."}}
}

// panelLife reads a ban length: "" the default, "0" until removed.
func panelLife(v string) (time.Duration, bool) {
	switch v = strings.TrimSpace(strings.ToLower(v)); v {
	case "":
		return -1, true
	case "0":
		return 0, true
	}
	d, err := config.ParseBanDuration(v)
	if err != nil || d < time.Minute || d > 3650*24*time.Hour {
		return 0, false
	}
	return d, true
}

func (s *Server) panelBan(po *control.PanelOper, ip, uid, reason, life string) control.Response {
	u, problem := s.panelTarget(uid)
	if problem != "" {
		return control.Response{Error: problem}
	}
	d, ok := panelLife(life)
	if !ok {
		return control.Response{Error: "That ban length isn't one I know. Use 1h, 1d, 7d, 30d or 0 for until removed."}
	}
	if u.IP == "" {
		return control.Response{Error: "No address known for " + u.Nick + "."}
	}
	nick := u.Nick
	mask, removed, problem := s.svc.PanelAkill(po.Account, "*@"+irc.DisplayIP(u.IP), reason, d)
	if problem != "" {
		return control.Response{Error: problem}
	}
	how := "until removed"
	if d < 0 {
		d = s.cfg.Services.BanExpiry.Duration
	}
	if d > 0 {
		how = "for " + lengthWords(d)
	}
	shown := mask
	if strings.IndexByte(po.Flags, 'h') < 0 {
		shown = "their address" // no real addresses for opers without h
	}
	// What happened is for every oper: no address in it.
	s.panelEvent(po.Account, ip, fmt.Sprintf("banned %s from the network %s", nick, how))
	return control.Response{Done: &control.Done{Text: fmt.Sprintf("%s is banned (%s, %s). %d removed.", nick, shown, how, removed)}}
}

package server

// The Hive Panel's Linked servers page: the network map, every
// link with its state, Connect and Split (like /CONNECT and /SQUIT), and
// the [[link.server]] blocks, changed in beeircd.conf and applied with a
// rehash. Flag c, like /CONNECT and /SQUIT.

import (
	"sort"
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/irc"
)

func (s *Server) panelLinks() *control.Links {
	out := &control.Links{Role: s.cfg.Link.Role, Self: s.cfg.Server.Name, Status: s.linkStatus(), OutsideAdmins: s.cfg.Link.OutsideAdmins}
	if s.cfg.Link.Linked() {
		out.Fingerprint, out.LinkPort = s.links.fp, s.cfg.Link.Port
	}
	users := map[string]int{}
	for _, u := range s.net.Users() {
		if !u.Service {
			users[strings.ToLower(u.Server)]++
		}
	}
	lag := map[string]float64{}
	for _, st := range out.Status {
		lag[strings.ToLower(st.Name)] = st.LagMS
	}
	out.Map = append(out.Map, control.MapServer{Name: s.cfg.Server.Name, SID: s.cfg.Server.SID, Self: true,
		Users: users[strings.ToLower(s.cfg.Server.Name)], Desc: s.cfg.Server.Description})
	var rest []control.MapServer
	for _, r := range s.links.servers {
		up := ""
		if r.uplink != s.cfg.Server.SID {
			up = s.links.servers[r.uplink].nameOr(r.uplink)
		}
		rest = append(rest, control.MapServer{Name: r.name, SID: r.sid, Uplink: up, Users: users[strings.ToLower(r.name)],
			LagMS: lag[strings.ToLower(r.name)], Desc: r.desc})
	}
	sort.Slice(rest, func(i, j int) bool { return irc.Fold(rest[i].Name) < irc.Fold(rest[j].Name) })
	out.Map = append(out.Map, rest...)
	out.Places, out.FindByIP = s.mapPlaces(), s.cfg.FindPlaceByIP()
	out.Blocks = []control.LinkBlock{}
	for _, b := range s.cfg.Link.Servers {
		out.Blocks = append(out.Blocks, control.LinkBlock{Name: b.Name, Host: b.Host, Port: b.Port,
			Fingerprint: b.Fingerprint, Autoconnect: b.Autoconnect, HasPassword: b.Password != ""})
	}
	return out
}

func (s *Server) panelLinkConnect(po *control.PanelOper, ip, name string) control.Response {
	text := s.linkNowBy(po.Account+" (Hive Panel)", name)
	if !strings.HasPrefix(text, "Connecting to ") {
		return control.Response{Error: text}
	}
	s.panelEvent(po.Account, ip, "connected "+name)
	return control.Response{Done: &control.Done{Text: text}}
}

func (s *Server) panelLinkSplit(po *control.PanelOper, ip, name, reason string) control.Response {
	reason = strings.Join(strings.Fields(reason), " ")
	if reason == "" {
		reason = "Split by " + po.Account
	}
	text, ok := s.squitBy(po.Account+" (Hive Panel)", s.cfg.Server.SID, name, reason)
	if !ok {
		return control.Response{Error: name + " isn't linked."}
	}
	if text == "" {
		text = name + " is split off."
	}
	s.panelEvent(po.Account, ip, "split "+name+" ("+reason+")")
	return control.Response{Done: &control.Done{Text: text}}
}

// panelLinkSave adds or changes a [[link.server]] block and rehashes.
func (s *Server) panelLinkSave(po *control.PanelOper, ip string, b *control.LinkBlock, isNew bool) control.Response {
	fail := func(t string) control.Response { return control.Response{Error: t} }
	switch {
	case b == nil:
		return fail("Bad request.")
	case !s.cfg.Link.Linked():
		return fail("This server doesn't link: set [link] role = hub or leaf first (beeircd install does it).")
	case s.cfg.Path == "":
		return fail("This server wasn't started from a config file, so link blocks can't be saved.")
	}
	name := strings.TrimSpace(b.Name)
	old := s.cfg.Link.Server(name)
	switch {
	case isNew && old != nil:
		return fail("There is a link block for " + old.Name + " already. Open it to change it.")
	case !isNew && old == nil:
		return fail("There is no link block for " + name + " (any more).")
	}
	ls := config.LinkServer{Name: name, Host: strings.TrimSpace(b.Host), Port: b.Port,
		Fingerprint: strings.TrimSpace(b.Fingerprint), Autoconnect: b.Autoconnect, SendQMB: 20}
	if old != nil {
		ls.Name, ls.SendQMB, ls.Password = old.Name, old.SendQMB, old.Password
	}
	if ls.Host == "" {
		ls.Port = 0
	} else if ls.Port == 0 {
		ls.Port = config.LinkPort
	}
	if b.Password != "" {
		ls.Password = b.Password
	} else if b.NoPassword {
		ls.Password = ""
	}
	if err := ls.Check(s.cfg.Server.Name); err != nil {
		return fail(upperFirst(err.Error()) + ".")
	}
	kv := []config.KV{{Key: "name", Value: config.Quote(ls.Name)}}
	if ls.Host != "" {
		kv = append(kv, config.KV{Key: "host", Value: config.Quote(ls.Host)}, config.KV{Key: "port", Value: strconv.Itoa(ls.Port)})
	}
	kv = append(kv, config.KV{Key: "fingerprint", Value: config.Quote(ls.Fingerprint)})
	if ls.Password != "" {
		kv = append(kv, config.KV{Key: "password", Value: config.Quote(ls.Password)})
	}
	kv = append(kv, config.KV{Key: "autoconnect", Value: strconv.FormatBool(ls.Autoconnect)})
	if ls.SendQMB != 20 {
		kv = append(kv, config.KV{Key: "sendq_mb", Value: strconv.Itoa(ls.SendQMB)})
	}
	if _, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		d.SetBlock("link.server", kv)
		return nil
	}); err != nil {
		s.log.Printf("Hive Panel link block: %v", err)
		return fail("Not saved: " + err.Error())
	}
	if _, err := s.rehash("the Hive Panel (" + po.Account + ")"); err != nil {
		return fail("Saved, but the rehash failed: " + err.Error())
	}
	what := "changed the link block for " + ls.Name
	if old == nil {
		what = "added a link block for " + ls.Name
	}
	s.panelEvent(po.Account, ip, what)
	s.sno('a', "Hive Panel: %s %s", po.Account, what)
	text := "Saved and applied."
	if ls.Autoconnect && !s.linkKnown(ls.Name) {
		text += " It connects by itself."
	}
	return control.Response{Done: &control.Done{Text: text}}
}

// panelLinkDel removes a [[link.server]] block (the link goes with it).
func (s *Server) panelLinkDel(po *control.PanelOper, ip, name string) control.Response {
	old := s.cfg.Link.Server(strings.TrimSpace(name))
	if old == nil || s.cfg.Path == "" {
		return control.Response{Error: "There is no link block for " + name + " (any more)."}
	}
	n := old.Name
	if _, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		d.DelBlock("link.server", "name", n)
		return nil
	}); err != nil {
		return control.Response{Error: "Not saved: " + err.Error()}
	}
	if _, err := s.rehash("the Hive Panel (" + po.Account + ")"); err != nil {
		return control.Response{Error: "Saved, but the rehash failed: " + err.Error()}
	}
	s.panelEvent(po.Account, ip, "removed the link block for "+n)
	s.sno('a', "Hive Panel: %s removed the link block for %s", po.Account, n)
	return control.Response{Done: &control.Done{Text: "The link block for " + n + " is removed."}}
}

func upperFirst(t string) string {
	if t == "" {
		return t
	}
	return strings.ToUpper(t[:1]) + t[1:]
}

package server

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/control"
)

// The Hive Panel side of [[spamreport]]: the places on Settings (flag a,
// the key is written but never shown) and "Report spam" on People (flag k,
// like /SPAMREPORT).

// panelSpamReports lists the places.
func (s *Server) panelSpamReports() *control.SpamReports {
	out := &control.SpamReports{Places: []control.SpamPlace{}}
	for _, r := range s.cfg.SpamReports {
		out.Places = append(out.Places, control.SpamPlace{
			Name:    r.Name,
			Type:    r.Type,
			KeySet:  r.RPCKey != "",
			Staging: r.Staging,
			On:      r.On(),
			Auto:    r.Auto("spamfilter"),
			Line:    spamReportLine(r),
		})
	}
	return out
}

// panelSpamReportKey saves or removes a DroneBL key.
func (s *Server) panelSpamReportKey(po *control.PanelOper, ip string, req control.Request) control.Response {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	key := strings.TrimSpace(req.Value)
	msg, problem := s.setSpamReportKey(po.Account+" (Hive Panel)", name, key)
	if problem != "" {
		return control.Response{Error: problem}
	}
	what := "saved the DroneBL key of " + name
	if key == "" {
		what = "removed the DroneBL key of " + name
	}
	s.panelEvent(po.Account, ip, what)
	return control.Response{Done: &control.Done{Text: msg}, SpamReports: s.panelSpamReports()}
}

// panelSpamReportStaging turns DroneBL's test list on or off.
func (s *Server) panelSpamReportStaging(po *control.PanelOper, ip string, req control.Request) control.Response {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	var on bool
	switch strings.ToLower(req.Value) {
	case "on":
		on = true
	case "off":
	default:
		return control.Response{Error: "Bad request."}
	}
	msg, problem := s.setSpamReportStaging(po.Account+" (Hive Panel)", name, on)
	if problem != "" {
		return control.Response{Error: problem}
	}
	s.panelEvent(po.Account, ip, "turned DroneBL's test list "+strings.ToLower(req.Value)+" for "+name)
	return control.Response{Done: &control.Done{Text: msg}, SpamReports: s.panelSpamReports()}
}

// panelSpamReport reports the person req.UID and waits for the answers.
func (s *Server) panelSpamReport(req control.Request, run func(byte, func(*control.PanelOper)) control.Response) control.Response {
	ch := make(chan []string, 1)
	problem := ""
	r := run('k', func(po *control.PanelOper) {
		u, p := s.panelTarget(req.UID)
		if p != "" {
			problem = p
			return
		}
		t, p := s.spamTargetOf(u.Nick)
		if p != "" {
			problem = p
			return
		}
		s.reportSpam(t, "", "reported by "+po.Account, false, func(lines []string) {
			for _, l := range lines {
				if rest, ok := strings.CutPrefix(l, "Reported "); ok {
					s.panelEvent(po.Account, req.IP, "reported "+strings.TrimSuffix(rest, "."))
				}
			}
			ch <- lines
		})
	})
	switch {
	case r.Error != "":
		return r
	case problem != "":
		return control.Response{Error: problem}
	}
	select {
	case lines := <-ch:
		text := strings.Join(lines, " ")
		for _, l := range lines {
			if strings.HasPrefix(l, "Reported ") {
				return control.Response{Done: &control.Done{Text: text}}
			}
		}
		return control.Response{Error: text}
	case <-time.After(spamReportTimeout + 5*time.Second):
		return control.Response{Error: "The report is still being sent; its answer will be in the server notices."}
	}
}

package server

import (
	"sort"
	"strings"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/store"
)

// The channel manager. A channel's page for
// someone on its access list; changes run the real ChanServ commands.

// panelChan is channel name's page for po.
func (s *Server) panelChan(po *control.PanelOper, name string) *control.Response {
	a, bad := s.panelAccount(po)
	if bad != nil {
		return bad
	}
	v, why := s.svc.WebChan(a.ID, name)
	if v == nil {
		return &control.Response{Error: why}
	}
	reg := v.Reg
	c := &control.MyChan{Name: reg.Name, Level: v.Level, Founder: reg.Founder, Successor: reg.Successor, Description: reg.Description,
		URL: reg.URL, Registered: reg.Registered, People: []control.ChanPerson{}, MemoLimit: v.MemoLimit,
		Can: control.ChanCan{AccessList: v.Can.AccessList, AccessChange: v.Can.AccessChange, Akick: v.Can.Akick, Set: v.Can.Set,
			Topic: v.Can.Topic, Memo: v.Can.Memo, Founder: v.Can.Founder}}
	if v.Can.AccessChange {
		// ChanServ only lets you give levels below your own (the founder: any).
		for _, l := range []int{store.LevelVOP, store.LevelHOP, store.LevelAOP, store.LevelSOP, store.LevelQOP} {
			if l < v.Rank {
				c.Give = append(c.Give, store.LevelName(l))
			}
		}
	}
	if v.Can.Set {
		c.Toggles = services.ChanToggles(reg)
	}
	if ch := s.net.Channel(reg.Name); ch != nil {
		c.Topic, c.Users = ch.Topic, len(ch.Members)
		for _, m := range ch.SortedMembers() {
			if m.Hidden {
				continue // +D: nobody sees them yet
			}
			c.People = append(c.People, control.ChanPerson{Nick: m.User.Nick, Prefix: m.Prefix(), Away: m.User.Away != ""})
		}
		sort.SliceStable(c.People, func(i, j int) bool { return rank(c.People[i]) > rank(c.People[j]) })
	}
	online := map[string]bool{}
	for _, u := range s.net.Users() {
		if u.Account != "" {
			online[irc.Fold(u.Account)] = true
		}
	}
	for _, e := range v.Access {
		on := online[irc.Fold(e.Account)]
		if acct, _ := s.store.AccountByID(e.AccountID); on && (acct == nil || acct.HideStatus) {
			on = false // HIDE STATUS: nobody is told whether they are online
		}
		c.Access = append(c.Access, control.ChanAccess{Nick: e.Account, Level: store.LevelName(e.Level), By: e.AddedBy, At: e.AddedAt, Online: on,
			Locked: v.Rank != store.LevelFounder && e.Level >= v.Rank})
	}
	for _, k := range v.Akicks {
		c.Akicks = append(c.Akicks, control.ChanAkick{Mask: k.Mask, Reason: k.Reason, By: k.AddedBy, At: k.AddedAt})
	}
	for _, mm := range v.Memos {
		c.Memos = append(c.Memos, myMemo(mm))
	}
	return &control.Response{Chan: c}
}

// rank orders the People list by status: ~ & @ % + then the rest.
func rank(p control.ChanPerson) int {
	if p.Prefix == "" {
		return 0
	}
	return strings.IndexByte("+%@&~", p.Prefix[0]) + 1
}

// panelChanDo runs one ChanServ change for po (req: Name, Kind, Value,
// Mask, Reason; see control.CmdChanDo).
func (s *Server) panelChanDo(po *control.PanelOper, req control.Request) *control.Response {
	a, bad := s.panelAccount(po)
	if bad != nil {
		return bad
	}
	var args []string
	for _, x := range []string{req.Value, req.Mask, req.Reason} {
		if x = strings.TrimSpace(x); x != "" {
			args = append(args, x)
		}
	}
	ok, answer := s.svc.WebChanServ(a.ID, req.IP, req.Kind, req.Name, args)
	if !ok {
		if answer == "" {
			answer = "Nothing changed."
		}
		return &control.Response{Error: answer}
	}
	return &control.Response{Done: &control.Done{Text: answer}}
}

// panelChanMemo reads or deletes a memo of a channel's box.
func (s *Server) panelChanMemo(po *control.PanelOper, req control.Request) *control.Response {
	a, bad := s.panelAccount(po)
	if bad != nil {
		return bad
	}
	if req.Value != "read" && req.Value != "del" {
		return &control.Response{Error: "Bad request."}
	}
	if why := s.svc.WebChanMemo(a.ID, req.IP, req.Name, req.ID, req.Value == "del"); why != "" {
		return &control.Response{Error: why}
	}
	return &control.Response{Done: &control.Done{Text: "Done."}}
}

package server

import (
	"sort"
	"strings"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// Member Home and the Memos page.
// Home only reads; the memo actions run MemoServ's own rules. Everything
// is about the signed-in account (po) only.

// homeMemos is how many of the newest memos Home lists.
const homeMemos = 3

func myMemo(m store.Memo) control.MyMemo {
	return control.MyMemo{ID: m.ID, From: m.From, Sent: m.Sent, Text: m.Text, Read: m.Read}
}

// panelAccount is po's account, or the answer when it is gone.
func (s *Server) panelAccount(po *control.PanelOper) (*store.Account, *control.Response) {
	a, err := s.store.AccountByNick(po.Account)
	if err != nil || a == nil {
		return nil, &control.Response{Error: "Your account no longer exists.", Denied: "signin"}
	}
	return a, nil
}

// panelHome is Member Home for po.
func (s *Server) panelHome(po *control.PanelOper) *control.Response {
	a, bad := s.panelAccount(po)
	if bad != nil {
		return bad
	}
	h, why := s.svc.WebHome(a.ID)
	if h == nil {
		return &control.Response{Error: why}
	}
	home := &control.MyHome{Name: h.Name, VHost: h.VHost, Registered: h.Registered, Nicks: h.Nicks, MemoLimit: h.MemoLimit,
		Kept: len(h.Memos), OnMyLists: h.OnMyLists, Memos: []control.MyMemo{}, Channels: []control.HomeChannel{},
		Access: []control.HomeAccess{}, Conns: []control.MyConn{}, Needs: []control.HomeNeed{}}
	for i := len(h.Memos) - 1; i >= 0; i-- {
		m := h.Memos[i]
		if !m.Read {
			home.Unread++
		}
		if len(home.Memos) < homeMemos {
			home.Memos = append(home.Memos, myMemo(m))
		}
	}
	// Their connections: identified to this account, wherever they are.
	mine := map[*state.User]bool{}
	for _, u := range s.net.Users() {
		if u.Service || u.Account == "" || !irc.EqualFold(u.Account, a.Name) {
			continue
		}
		mine[u] = true
		mc := control.MyConn{Nick: u.Nick, Since: u.SignOn, Away: u.Away != ""}
		if c := s.clients[u.UID]; c != nil && c.webirc != "" {
			mc.Web = true
		}
		home.Conns = append(home.Conns, mc)
	}
	sort.Slice(home.Conns, func(i, j int) bool { return home.Conns[i].Since.Before(home.Conns[j].Since) })
	for _, hc := range h.Channels {
		c := control.HomeChannel{Name: hc.Name, Level: hc.Level, Founder: hc.Founder}
		if ch := s.net.Channel(hc.Name); ch != nil {
			c.Users = len(ch.Members)
			if ch.Topic != "" && !ch.TopicAt.IsZero() {
				by, _, _ := strings.Cut(ch.TopicBy, "!") // a nick, never a host
				c.TopicBy, c.TopicAt = by, ch.TopicAt
			}
			var best *state.Member
			for _, m := range ch.Members {
				if mine[m.User] && m.Top() > 0 && (best == nil || m.Top() > best.Top()) {
					best = m
				}
			}
			if best != nil {
				c.Status = best.Prefix()
			}
		}
		home.Channels = append(home.Channels, c)
	}
	for _, e := range h.Access {
		home.Access = append(home.Access, control.HomeAccess{Channel: e.Channel, Who: e.Who, Level: e.Level, By: e.By, At: e.At})
	}
	for _, n := range h.Needs {
		home.Needs = append(home.Needs, control.HomeNeed{Text: n.Text, Hint: n.Hint, Page: n.Page})
	}
	total, _, _ := s.net.PeopleCounts()
	home.Users, home.ChanCount, home.Servers = total, s.net.ChannelCount(), len(s.netServers())
	return &control.Response{Home: home}
}

// panelMemos is the Memos page: the whole box.
func (s *Server) panelMemos(po *control.PanelOper) *control.Response {
	a, bad := s.panelAccount(po)
	if bad != nil {
		return bad
	}
	memos, limit, why := s.svc.WebMemos(a.ID)
	if why != "" {
		return &control.Response{Error: why}
	}
	out := &control.MyMemos{Memos: []control.MyMemo{}, Limit: limit}
	for _, m := range memos {
		out.Memos = append(out.Memos, myMemo(m))
	}
	return &control.Response{Memos: out}
}

// panelMemoAct reads or deletes memo id, or sends one, for po.
func (s *Server) panelMemoAct(po *control.PanelOper, cmd, ip string, id int64, to, text string) *control.Response {
	a, bad := s.panelAccount(po)
	if bad != nil {
		return bad
	}
	switch cmd {
	case control.CmdMemoRead:
		if why := s.svc.WebMemoRead(a.ID, id); why != "" {
			return &control.Response{Error: why}
		}
		return &control.Response{Done: &control.Done{Text: "Read."}}
	case control.CmdMemoDel:
		if why := s.svc.WebMemoDel(a.ID, id, ip); why != "" {
			return &control.Response{Error: why}
		}
		return &control.Response{Done: &control.Done{Text: "Memo deleted."}}
	}
	ok, answer := s.svc.WebMemoSend(a.ID, ip, to, text)
	if !ok {
		return &control.Response{Error: answer}
	}
	return &control.Response{Done: &control.Done{Text: answer}}
}

package server

import (
	"sort"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/store"
)

// Hive Chat h1: members. With [web] members on, anyone with a registered
// nick signs in to the Hive Panel with their NickServ password and gets
// the member pages only (My nick, My channels; Chat comes in h2). Opers
// still sign in with their oper password for the admin pages.

// memberSeal is a member session's seal: it changes with the NickServ
// password, so a new password ends old sessions (like passSeal for opers).
func memberSeal(a *store.Account) string { return passSeal("member:" + a.PassHash) }

// panelMember finds the member behind req (As + Seal of a member session).
// ok is false when req isn't a member session; deny is set when it is one
// that may not go on (members turned off, password changed, suspended).
func (s *Server) panelMember(req control.Request) (po *control.PanelOper, deny *control.Response, ok bool) {
	if req.As == "" || req.Seal == "" || s.svc.Off() {
		return nil, nil, false
	}
	a, err := s.store.AccountByNick(req.As)
	if err != nil || a == nil || req.Seal != memberSeal(a) {
		return nil, nil, false
	}
	signin := &control.Response{Error: "Please sign in again.", Denied: "signin"}
	switch {
	case !s.cfg.Web.Members:
		signin.Error = "Member sign-in is off on this server."
		return nil, signin, true
	case a.Suspended(time.Now()):
		signin.Error = a.Name + " is suspended."
		return nil, signin, true
	}
	return s.memberOper(a, req.IP), nil, true
}

// memberOper is a member session for a. When a is an oper who could
// sign in from ip but has no oper password yet, NoOperPass says so: the
// owner's first /oper on IRC sets one (firstOperPassword), otherwise
// beeircd.conf or an admin does. Not for opers who use
// a TLS certificate alone or an outside login server, where it doesn't.
func (s *Server) memberOper(a *store.Account, ip string) *control.PanelOper {
	po := &control.PanelOper{Account: a.Name, Member: true, Seal: memberSeal(a), Chat: s.cfg.Web.ChatURL}
	if s.outsideOpers() {
		return po
	}
	if op, _, o, _ := s.panelOper(a.Name, ip); op != nil && o.PassHash == "" && len(o.CertFPs) == 0 {
		switch { // how they get one: see firstOperPassword
		case !op.Owner:
			po.NoOperPass = "oper" // an admin sets it (/as oper <nick> set password)
		case len(s.cfg.Services.AdminHosts) == 0:
			po.NoOperPass = "owner-conf" // admin_password in beeircd.conf
		default:
			po.NoOperPass = "owner" // their first /oper from admin_hosts
		}
	}
	return po
}

// memberOffMsg answers a right NickServ password while Members is off.
const memberOffMsg = "Member sign-in is off on this server. Opers: sign in with your oper password."

// memberLogin checks a NickServ password for the Hive Panel. It counts
// wrong tries on the same lock as IDENTIFY on IRC.
func (s *Server) memberLogin(a *store.Account, nick, pw, ip string, done func(control.Response)) {
	wrong := control.Response{Error: "Wrong nick or password.", Denied: "signin"}
	if s.cfg.Web.Members && a.Suspended(time.Now()) { // with Members off nothing is told without the password
		done(control.Response{Error: a.Name + " is suspended.", Denied: "signin"})
		return
	}
	s.svc.CheckLogin(new(bool), func() bool { return false }, a, ip, pw, func(res services.PwResult) {
		switch res {
		case services.PwOK:
			if !s.cfg.Web.Members {
				s.panelEvent(a.Name, ip, "could not sign in as a member: member sign-in is off")
				done(control.Response{Error: memberOffMsg, Denied: "signin"})
				return
			}
			s.panelEvent(a.Name, ip, "signed in as a member")
			done(control.Response{Oper: s.memberOper(a, ip)})
		case services.PwLocked:
			done(control.Response{Error: "Too many wrong passwords for this nick. Try again in " + services.RoundUp(s.lockedFor(a.ID, ip)) + ".", Denied: "signin"})
		default:
			if !s.cfg.Web.Members { // as before Members: a wrong panel password, told to opers
				s.panelEvent(nick, ip, "could not sign in: wrong password")
				s.sno('a', "Hive Panel: wrong password for %s from %s", nick, ip)
			} else {
				s.panelEvent(nick, ip, "could not sign in as a member: wrong password")
			}
			done(wrong)
		}
	})
}

// panelMyNick is My nick and My channels for po's account.
func (s *Server) panelMyNick(po *control.PanelOper) *control.Response {
	a, err := s.store.AccountByNick(po.Account)
	if err != nil || a == nil {
		return &control.Response{Error: "Your account no longer exists.", Denied: "signin"}
	}
	nicks, _ := s.store.Nicks(a)
	kill := "off"
	if a.Enforce {
		switch a.Protect {
		case store.KillQuick:
			kill = "quick"
		case store.KillImmed:
			kill = "immed"
		default:
			kill = "on"
		}
	}
	my := &control.MyNick{Name: a.Name, Registered: a.Registered, Email: maskEmail(a.Email), Nicks: nicks, Kill: kill,
		HideEmail: a.HideEmail, HideStatus: a.HideStatus, AutoOp: a.AutoOp, Private: a.Private, Greet: s.store.Greet(a.ID),
		Channels: []control.MyChannel{}}
	chans, err := s.store.Channels()
	if err != nil {
		s.log.Printf("services database: %v", err)
		return &control.Response{Error: "Something went wrong on the server."}
	}
	for _, reg := range chans {
		lvl, flags := s.store.ChanAccess(reg, a.ID)
		if lvl == store.LevelNone {
			continue
		}
		mc := control.MyChannel{Name: reg.Name, Level: store.LevelName(lvl)}
		if flags != "" {
			mc.Level = "+" + flags
		}
		if ch := s.net.Channel(reg.Name); ch != nil {
			mc.Users = len(ch.Members)
		}
		my.Channels = append(my.Channels, mc)
	}
	sort.Slice(my.Channels, func(i, j int) bool {
		return strings.ToLower(my.Channels[i].Name) < strings.ToLower(my.Channels[j].Name)
	})
	return &control.Response{MyNick: my}
}

// panelMySet runs NickServ SET for po's own account.
func (s *Server) panelMySet(po *control.PanelOper, ip, option, value string) *control.Response {
	a, err := s.store.AccountByNick(po.Account)
	if err != nil || a == nil {
		return &control.Response{Error: "Your account no longer exists.", Denied: "signin"}
	}
	args := strings.Fields(value)
	if strings.EqualFold(option, "GREET") {
		args = []string{strings.TrimSpace(value)} // the whole text, spaces and all
	}
	changed, lines := s.svc.WebSet(a.ID, ip, option, args)
	text := strings.Join(lines, " ")
	if !changed {
		return &control.Response{Error: text}
	}
	return &control.Response{Done: &control.Done{Text: text}}
}

// maskEmail shows the first letter and the domain: b•••@example.org.
func maskEmail(e string) string {
	user, domain, ok := strings.Cut(e, "@")
	if !ok || user == "" {
		return ""
	}
	return user[:1] + "•••@" + domain
}

package server

import (
	"errors"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/spamfilter"
)

// The Hive Panel's Spam filter page (after 1.0): the same list and checks
// as /SPAMFILTER, flag k.

// panelSpam is the page.
func (s *Server) panelSpam() *control.Response {
	now := time.Now()
	p := &control.Spam{Rules: []control.SpamRule{}, Caught24h: s.svc.SpamCaught24h(now), Except: append([]string{}, s.cfg.SpamFilter.Except...)}
	for _, f := range s.svc.SpamFilters() {
		h := s.svc.SpamHitsOf(f.ID)
		p.Rules = append(p.Rules, control.SpamRule{ID: f.ID, Type: f.Type, Match: f.Match, Targets: f.Targets, Words: f.Words(),
			Action: f.Action, Does: services.ActionWords(f), Reason: f.Reason, SetBy: f.SetBy, SetAt: f.SetAt, Expires: f.Expires,
			Hits: h.Count, Last: h.Last, Unusable: s.svc.SpamUnusable(f.ID)})
	}
	return &control.Response{Spam: p}
}

// spamFromReq reads a rule from the page's fields.
func spamFromReq(req control.Request) (spamfilter.Filter, string) {
	f := spamfilter.Filter{Type: strings.ToLower(req.Kind), Match: strings.TrimSpace(req.Mask), Targets: req.Value,
		Action: strings.ToLower(req.Name), Reason: strings.TrimSpace(req.Reason)}
	if f.Type == "" {
		f.Type = spamfilter.Simple
	}
	if spamfilter.Bans(f.Action) && req.Life != "" && req.Life != "0" {
		d, err := spamDuration(req.Life)
		if err != nil {
			return f, err.Error()
		}
		f.BanTime = d
	}
	return f, ""
}

// panelSpamCheck is what adding the rule would do.
func (s *Server) panelSpamCheck(req control.Request) *control.Response {
	f, problem := spamFromReq(req)
	if problem != "" {
		return &control.Response{SpamCheck: &control.SpamCheck{Problem: problem}}
	}
	problem, unsafe, lines := s.svc.CheckSpamFilter(f)
	return &control.Response{SpamCheck: &control.SpamCheck{Problem: problem, Unsafe: unsafe, Lines: lines}}
}

// panelSpamAdd adds a rule for po (req.New = add anyway).
func (s *Server) panelSpamAdd(po *control.PanelOper, req control.Request) *control.Response {
	f, problem := spamFromReq(req)
	if problem != "" {
		return &control.Response{Error: problem}
	}
	got, err := s.svc.AddSpamFilter(f, po.Account, req.New)
	var safe *services.SafetyError
	switch {
	case errors.As(err, &safe):
		return &control.Response{Error: "It would also catch normal chat. Narrow the match, or add it anyway.",
			SpamCheck: &control.SpamCheck{Unsafe: safe.Lines}}
	case errors.Is(err, services.ErrSpamDuplicate):
		return &control.Response{Error: "That rule is there already."}
	case err != nil:
		return &control.Response{Error: upperFirst(err.Error()) + "."}
	}
	s.panelEvent(po.Account, req.IP, "added spam filter "+services.Describe(got))
	return &control.Response{Done: &control.Done{Text: "Added: " + services.Describe(got)}}
}

// panelSpamDel removes rule req.ID for po.
func (s *Server) panelSpamDel(po *control.PanelOper, req control.Request) *control.Response {
	f, err := s.svc.DelSpamFilter(req.ID, po.Account)
	if err != nil {
		return &control.Response{Error: upperFirst(err.Error()) + "."}
	}
	s.panelEvent(po.Account, req.IP, "removed spam filter "+services.Describe(f))
	return &control.Response{Done: &control.Done{Text: "Removed: " + services.Describe(f)}}
}

// panelSpamTest is which rules would catch a line.
func (s *Server) panelSpamTest(req control.Request) *control.Response {
	targets, err := spamfilter.NormTargets(req.Value)
	if err != nil {
		return &control.Response{Error: upperFirst(err.Error()) + "."}
	}
	t := &control.SpamTest{Hits: []control.SpamTestHit{}}
	for _, h := range s.spamTest(targets, req.Mask) {
		t.Hits = append(t.Hits, control.SpamTestHit{ID: h.ID, Match: h.Match, Where: spamfilter.TargetWords[h.target],
			Does: services.ActionWords(h.Filter), Reason: h.Reason})
	}
	return &control.Response{SpamTest: t}
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

func (s *Server) cmdPrivmsg(c *Client, m irc.Message) { s.message(c, m, "PRIVMSG") }
func (s *Server) cmdNotice(c *Client, m irc.Message)  { s.message(c, m, "NOTICE") }

// cmdTagmsg carries only tags, like +typing. It reaches only clients with
// message-tags and never sends errors back.
func (s *Server) cmdTagmsg(c *Client, m irc.Message) { s.message(c, m, "TAGMSG") }

// message delivers PRIVMSG, NOTICE or TAGMSG. Only PRIVMSG sends errors.
func (s *Server) message(c *Client, m irc.Message, verb string) {
	quiet := verb != "PRIVMSG"
	fail := func(code string, params ...string) {
		if !quiet {
			s.reply(c, code, params...)
		}
	}
	if len(m.Params) == 0 || m.Params[0] == "" {
		fail(irc.ErrNoRecipient, "No recipient given ("+verb+")")
		return
	}
	tagOnly := verb == "TAGMSG"
	if !tagOnly && (len(m.Params) < 2 || m.Params[1] == "") {
		fail(irc.ErrNoTextToSend, "No text to send")
		return
	}
	u := c.user
	tags := clientTags(m.Tags)
	if tagOnly && len(tags) == 0 {
		return
	}
	if !tagOnly {
		c.lastMsg = time.Now()
	}
	targets := strings.Split(m.Params[0], ",")
	if len(targets) > maxTargets {
		targets = targets[:maxTargets]
	}
	for _, target := range targets {
		status := ""
		name := target
		if len(name) > 1 && strings.IndexByte(s.rankPrefixes(), name[0]) >= 0 && irc.IsChannel(name[1:]) {
			status, name = name[:1], name[1:]
		}
		text := m.Param(1)
		build := func(to string) *outMsg {
			params := []string{to}
			if !tagOnly {
				params = append(params, text)
			}
			o := s.out(u, verb, params...)
			o.msg.Trailing = !tagOnly
			o.tags = tags
			o.msgid = s.newMsgID()
			if s.ml != nil {
				o.multi = s.ml.partsFor(text)
			}
			if tagOnly {
				o.needCap = "message-tags"
			}
			return o
		}
		if irc.IsChannel(name) {
			ch := s.net.Channel(name)
			if ch == nil {
				fail(irc.ErrNoSuchNick, name, "No such nick/channel")
				continue
			}
			if why, soft := cannotSendWhy(ch, u); why != "" {
				if !soft || !ch.HasMode('U') || tagOnly {
					fail(irc.ErrCannotSendToChan, ch.Name, why)
					continue
				}
				// +U: what +m or a ban stops goes to the ops only.
				status = "@"
			}
			if why := s.restrictedMessage(c, verb, true); why != "" && !tagOnly {
				fail(irc.ErrCannotSendToChan, ch.Name, why)
				continue
			}
			if why := s.antiSpam(c, ch, nil, verb, text); why != "" {
				fail(irc.ErrCannotSendToChan, ch.Name, why)
				continue
			}
			if mem := ch.Member(u); mem != nil && mem.Hidden {
				if tagOnly {
					continue // typing in a +D channel would show you're there
				}
				s.reveal(u, ch)
			}
			if file, ok := dccFile(text); ok && !tagOnly && !c.isOper() {
				if d := s.dccDenied(file, false); d != nil {
					fail(irc.ErrCannotSendToChan, ch.Name, "Cannot DCC SEND file "+file+" ("+dccReason(d)+")")
					continue
				}
			}
			if !tagOnly {
				t, why, drop := s.channelText(c, ch, verb, text)
				if why != "" {
					fail(irc.ErrCannotSendToChan, ch.Name, why)
					continue
				}
				if drop || s.net.Channel(ch.Name) == nil {
					continue
				}
				text = t
			}
			o := build(status + ch.Name)
			for _, mem := range ch.Members {
				if mem.User == u || mem.User.HasMode('d') { // +d: deaf to channel messages
					continue
				}
				if status != "" && !mem.AtLeast(state.RankForPrefix(status[0])) {
					continue
				}
				s.deliverTo(mem.User, o)
			}
			s.mlRouteChannel(u.UID, ch, status, verb, text, tags, o.msgid)
			if !tagOnly {
				s.noteMsg(o.msgid, u, ch.Name)
			}
			if c.caps["echo-message"] {
				c.deliver(o)
			}
			if status == "" {
				s.mlRecordHistory(ch, o)
				if verb == "PRIVMSG" {
					s.noteTalk(ch, c.uid)              // Hive Panel Spotlight
					s.svc.ChannelText(c.uid, ch, text) // BotServ kickers
				}
			}
			continue
		}
		t := s.net.UserByNick(name)
		if t == nil {
			fail(irc.ErrNoSuchNick, name, "No such nick/channel")
			continue
		}
		if why := s.restrictedMessage(c, verb, false); why != "" && !tagOnly && !t.Service {
			fail(irc.ErrCantSendToUser, t.Nick, why)
			continue
		}
		if s.cfg.Limits.RestrictMsg && !tagOnly && t != u && !c.isOper() && !t.HasMode('o') && !t.Service && !s.svc.IsBot(t) {
			fail(irc.ErrCantSendToUser, t.Nick, "You can only send private messages to IRC operators on this network")
			continue
		}
		if why := s.refusesMessage(c, t, verb, text); why != "" {
			if !tagOnly {
				fail(irc.ErrCantSendToUser, t.Nick, why)
			}
			continue
		}
		if s.callerBlocked(t, u, verb == "PRIVMSG") || s.farCallerBlocked(t, u, verb == "PRIVMSG") {
			continue
		}
		if why := s.antiSpam(c, nil, t, verb, text); why != "" {
			fail(irc.ErrCantSendToUser, t.Nick, why)
			continue
		}
		if file, ok := dccFile(text); ok && !tagOnly && !c.isOper() && !t.Service {
			if d := s.dccDenied(file, false); d != nil {
				fail(irc.ErrCantSendToUser, t.Nick, "Cannot DCC SEND file "+file+" ("+dccReason(d)+")")
				continue
			}
			if s.dccSoftBlocked(u, t, file) {
				continue
			}
		}
		if u.HasMode('g') && t != u && !t.Service && !tagOnly {
			s.acceptAdd(c, t) // +g: whoever you write to may answer
		}
		if t.HasMode('G') && t != u && !tagOnly {
			text = censor(text, s.cfg.Censor.Words, s.cfg.CensorReplace()) // +G: they don't want to read those words
		}
		o := build(t.Nick)
		if !tagOnly {
			s.noteMsg(o.msgid, u, t.Nick)
		}
		if c.caps["echo-message"] {
			c.deliver(o)
		}
		if s.silenced(t, u) {
			continue // SILENCE: dropped without a word, like UnrealIRCd
		}
		if s.svc.IsBot(t) {
			if verb == "PRIVMSG" {
				for _, line := range s.mlTexts(m.Params[1]) {
					s.svc.Message(c.uid, t, line)
				}
			}
			continue
		}
		if t == u && c.caps["echo-message"] && c.capture != nil {
			// To yourself with echo-message: the echo carries the label,
			// the delivered copy goes out on its own, unlabeled.
			held := c.capture
			c.capture = nil
			c.deliver(o)
			c.capture = held
			continue
		}
		if !s.ours(t.UID) {
			s.mlRouteUser(u.UID, t, verb, text, tags, o.msgid)
		} else {
			s.deliverTo(t, o)
		}
		if verb == "PRIVMSG" && t.Away != "" {
			s.reply(c, irc.RplAway, t.Nick, t.Away)
		}
	}
}

// cannotSendWhy returns why u may not talk in ch, or "" when it may. soft
// reports a stop that +U turns into a message for the ops (+m and bans).
func cannotSendWhy(ch *state.Channel, u *state.User) (why string, soft bool) {
	mem := ch.Member(u)
	if mem != nil && mem.AtLeast(state.RankVoice) {
		return "", false
	}
	switch {
	case mem == nil && ch.HasMode('n') && !ch.Bypasses(u, "external"):
		return "Cannot send to channel (no external messages)", false
	case ch.HasMode('m') && !ch.Bypasses(u, "moderated"):
		return "Cannot send to channel (+m)", true
	case ch.HasMode('M') && u.Account == "":
		return "You need to identify to a registered nick to talk in that channel", false
	case ch.IsMuted(u):
		return "Cannot send to channel (you're banned)", true
	}
	if p := ch.Param('W'); p != "" && mem != nil && !u.Service && !u.Modes['o'] {
		if n, err := strconv.Atoi(p); err == nil {
			if left := time.Duration(n)*time.Second - time.Since(mem.Joined); left > 0 {
				return "You must wait " + strconv.Itoa(int(left/time.Second)+1) + " more seconds before you can talk in this channel (+W)", false
			}
		}
	}
	return "", false
}

package server

// PROXY protocol v1 and v2 (HAProxy's spec) on [[listen]] ports with
// proxy = true: a load balancer or a VPS tunnel sends the real client
// address first, so cloaks, bans, DNSBL and the throttle see the person,
// not the proxy. Only proxy_from addresses may connect to such a port.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	proxyWait     = 5 * time.Second // the header must arrive within this
	proxyV2Max    = 2048            // most address + TLV bytes accepted
	proxyV1MaxLen = 107             // the spec's longest v1 line
)

var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

var errProxyHeader = errors.New("bad PROXY protocol header")

// proxyConn is a connection whose first bytes were a PROXY header: reads
// start with what was buffered past it, and RemoteAddr is the real client.
type proxyConn struct {
	net.Conn
	r      *bufio.Reader
	remote net.Addr
}

func (p *proxyConn) Read(b []byte) (int, error) {
	if p.r != nil {
		if p.r.Buffered() > 0 {
			return p.r.Read(b)
		}
		p.r = nil
	}
	return p.Conn.Read(b)
}

func (p *proxyConn) RemoteAddr() net.Addr { return p.remote }

// readProxyHeader reads a v1 or v2 header from r. A LOCAL (v2) or UNKNOWN
// (v1) header, or an address family other than TCP over IPv4/IPv6, keeps
// real (the proxy's own address).
func readProxyHeader(r *bufio.Reader, real net.Addr) (net.Addr, error) {
	head, err := r.Peek(12)
	if err != nil {
		return nil, errProxyHeader
	}
	if bytes.Equal(head, proxyV2Sig) {
		return readProxyV2(r, real)
	}
	if !bytes.HasPrefix(head, []byte("PROXY ")) {
		return nil, errProxyHeader
	}
	var line []byte
	for len(line) <= proxyV1MaxLen {
		b, err := r.ReadByte()
		if err != nil {
			return nil, errProxyHeader
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	s, ok := strings.CutSuffix(string(line), "\r\n")
	if !ok {
		return nil, errProxyHeader
	}
	f := strings.Split(s, " ")
	if len(f) >= 2 && f[1] == "UNKNOWN" {
		return real, nil
	}
	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return nil, errProxyHeader
	}
	ip := net.ParseIP(f[2])
	port, err := strconv.Atoi(f[4])
	if ip == nil || err != nil || port < 0 || port > 65535 || (f[1] == "TCP4") != (ip.To4() != nil) {
		return nil, errProxyHeader
	}
	return &net.TCPAddr{IP: ip, Port: port}, nil
}

func readProxyV2(r *bufio.Reader, real net.Addr) (net.Addr, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, errProxyHeader
	}
	verCmd, fam := h[12], h[13]
	n := int(binary.BigEndian.Uint16(h[14:16]))
	if verCmd>>4 != 2 || n > proxyV2Max {
		return nil, errProxyHeader
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, errProxyHeader
	}
	switch verCmd & 0x0f {
	case 0: // LOCAL: the proxy talking for itself (health checks)
		return real, nil
	case 1: // PROXY
	default:
		return nil, errProxyHeader
	}
	switch fam {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return nil, errProxyHeader
		}
		return &net.TCPAddr{IP: net.IP(append([]byte(nil), body[0:4]...)), Port: int(binary.BigEndian.Uint16(body[8:10]))}, nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return nil, errProxyHeader
		}
		return &net.TCPAddr{IP: net.IP(append([]byte(nil), body[0:16]...)), Port: int(binary.BigEndian.Uint16(body[32:34]))}, nil
	}
	return real, nil
}

// proxyAllowed reports whether addr may speak PROXY on l.
func (l listener) proxyAllowed(addr net.Addr) bool {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	for _, n := range l.proxyFrom {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// acceptProxied reads the PROXY header off the loop, then hands the
// connection on like any other.
func (a *acceptor) acceptProxied(conn net.Conn, l listener) {
	defer a.wg.Done()
	if !l.proxyAllowed(conn.RemoteAddr()) {
		conn.Close() // not our proxy: nobody else may claim an address
		return
	}
	conn.SetReadDeadline(time.Now().Add(proxyWait))
	r := bufio.NewReaderSize(conn, 512)
	remote, err := readProxyHeader(r, conn.RemoteAddr())
	if err != nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})
	var c net.Conn = &proxyConn{Conn: conn, r: r, remote: remote}
	if l.tls && a.refuse != nil && a.refuse(c, l) {
		return
	}
	if l.tls {
		c = tls.Server(c, l.tlsConf)
	}
	if !a.hand(c, l.tls) {
		conn.Close()
	}
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/version"
)

func (s *Server) cmdWho(c *Client, m irc.Message) {
	mask := m.Param(0)
	if mask == "" {
		mask = "*"
	}
	wx, opersOnly := parseWhox(m.Param(1))
	if irc.IsChannel(mask) {
		if ch := s.net.Channel(mask); ch != nil {
			inside := ch.Member(c.user) != nil || c.can('h')
			if inside || !(ch.HasMode('s') || ch.HasMode('p')) {
				for _, mem := range ch.SortedMembers() {
					if (!inside && mem.User.HasMode('i')) || !ch.Sees(c.user, mem) {
						continue
					}
					if opersOnly && !mem.User.HasMode('o') {
						continue
					}
					s.whoLine(c, ch.Name, mem.User, memberPrefix(c, mem), wx)
				}
			}
		}
		s.reply(c, irc.RplEndOfWho, mask, "End of /WHO list.")
		return
	}
	if mask == "0" {
		mask = "*"
	}
	// An exact nick always shows that user, +i or not (like WHOIS).
	if !strings.ContainsAny(mask, "*?") {
		if u := s.net.UserByNick(mask); u != nil {
			if !opersOnly || u.HasMode('o') {
				s.whoLine(c, "*", u, "", wx)
			}
			s.reply(c, irc.RplEndOfWho, m.Param(0), "End of /WHO list.")
			return
		}
	}
	for _, u := range s.net.Users() {
		if u != c.user && u.HasMode('i') && !state.SharesChannel(u, c.user) && !c.can('h') {
			continue
		}
		if opersOnly && !u.HasMode('o') {
			continue
		}
		if irc.Match(mask, u.Nick) || irc.Match(mask, u.Host) || irc.Match(mask, u.Realname) || irc.Match(mask, u.Server) {
			s.whoLine(c, "*", u, "", wx)
		}
	}
	s.reply(c, irc.RplEndOfWho, m.Param(0), "End of /WHO list.")
}

// whox is what a WHOX request (WHO <mask> [flags]%<fields>[,<token>])
// asks for; nil for a plain WHO.
type whox struct {
	fields string // the asked field letters, in the order replies use
	token  string
}

// whoxOrder is the order of WHOX fields in a 354 reply.
const whoxOrder = "tcuihsnfdlaor"

// parseWhox reads WHO's second parameter: "o" (opers only) and, after a
// %, the WHOX fields and token.
func parseWhox(opt string) (*whox, bool) {
	flags, rest, ok := strings.Cut(opt, "%")
	opersOnly := strings.Contains(flags, "o")
	if !ok {
		return nil, opersOnly
	}
	letters, token, _ := strings.Cut(rest, ",")
	w := &whox{token: "0"}
	for _, f := range whoxOrder {
		if strings.ContainsRune(letters, f) {
			w.fields += string(f)
		}
	}
	if n := len(token); n >= 1 && n <= 3 && strings.Trim(token, "0123456789") == "" {
		w.token = token
	}
	return w, opersOnly
}

func (s *Server) whoLine(c *Client, channel string, u *state.User, prefix string, wx *whox) {
	flags := "H"
	if u.Away != "" {
		flags = "G"
	}
	if u.HasMode('o') && (!u.HasMode('H') || u == c.user || c.isOper()) {
		flags += "*"
	}
	if u.HasMode('B') {
		flags += "B"
	}
	flags += prefix
	if wx == nil {
		s.reply(c, irc.RplWhoReply, channel, u.Ident, u.Host, u.Server, u.Nick, flags, "0 "+u.Realname)
		return
	}
	out := make([]string, 0, len(wx.fields))
	for _, f := range wx.fields {
		switch f {
		case 't':
			out = append(out, wx.token)
		case 'c':
			out = append(out, channel)
		case 'u':
			out = append(out, u.Ident)
		case 'i':
			ip := "255.255.255.255" // only you and opers see a real address
			if (u == c.user || c.isOper()) && u.IP != "" {
				ip = u.IP
			}
			out = append(out, ip)
		case 'h':
			out = append(out, u.Host)
		case 's':
			out = append(out, u.Server)
		case 'n':
			out = append(out, u.Nick)
		case 'f':
			out = append(out, flags)
		case 'd':
			out = append(out, "0")
		case 'l':
			idle := "0"
			if tc := s.clientOf(u); tc != nil {
				idle = strconv.FormatInt(int64(time.Since(tc.lastMsg).Seconds()), 10)
			}
			out = append(out, idle)
		case 'a':
			acct := u.Account
			if acct == "" {
				acct = "0"
			}
			out = append(out, acct)
		case 'o':
			out = append(out, "n/a")
		case 'r':
			out = append(out, u.Realname)
		}
	}
	// r (the realname, which may hold spaces) is always last when asked.
	if strings.HasSuffix(wx.fields, "r") {
		s.reply(c, irc.RplWhoSpcRpl, out...)
		return
	}
	s.replyBare(c, irc.RplWhoSpcRpl, out...)
}

func (s *Server) cmdWhois(c *Client, m irc.Message) {
	nicks := m.Params[len(m.Params)-1]
	nick := strings.SplitN(nicks, ",", 2)[0]
	if len(m.Params) >= 2 && s.whoisElsewhere(c, m.Params[0], nick) {
		return // "WHOIS server nick" / "WHOIS nick nick": that server answers
	}
	u := s.net.UserByNick(nick)
	reply := func(code string, p ...string) { s.reply(c, code, p...) }
	if u == nil {
		reply(irc.ErrNoSuchNick, nick, "No such nick/channel")
		reply(irc.RplEndOfWhois, nick, "End of /WHOIS list.")
		return
	}
	s.whoisOne(c, u, reply)
}

// whoisOne answers a WHOIS on u for c (ours, or a stand-in for someone on
// another server) through reply.
func (s *Server) whoisOne(c *Client, u *state.User, reply func(code string, p ...string)) {
	// The order is UnrealIRCd's (who and where, the rank, then what only
	// opers see about the connection, account, idle), with the oper's own
	// lines right under their rank.
	self, staff := u == c.user, c.can('h')
	tc := s.clientOf(u)
	reply(irc.RplWhoisUser, u.Nick, u.Ident, u.Host, "*", u.Realname)
	if (self || c.isOper()) && !u.Service {
		reply(irc.RplWhoisModes, u.Nick, "is using modes "+u.ModeString())
	}
	if (self || staff) && !u.Service && (u.Host != u.RealHost || !self) {
		reply(irc.RplWhoisHost, u.Nick, "is connecting from *@"+u.RealHost+" "+u.IP)
	}
	if tc != nil && tc.webirc != "" && (self || staff) {
		reply(irc.RplWhoisSpecial, u.Nick, "is connecting through WEBIRC gateway "+tc.webirc)
	}
	if chans := s.whoisChannels(c, u); chans != "" {
		reply(irc.RplWhoisChannels, u.Nick, chans)
	}
	reply(irc.RplWhoisServer, u.Nick, u.Server, s.serverDescription(u.Server))
	if u.Away != "" {
		reply(irc.RplAway, u.Nick, u.Away)
	}
	if u.HasMode('B') {
		reply(irc.RplWhoisBot, u.Nick, "is a Bot on "+s.cfg.Server.Network)
	}
	var own []string // the oper's own lines, right under the rank
	switch {
	case u.Service:
		reply(irc.RplWhoisOperator, u.Nick, "is a Network Service")
	case tc != nil && tc.isOper() && (!u.HasMode('H') || self || c.isOper()):
		var rank string
		rank, own = operRank(tc.operTitle, tc.operSwhois, s.cfg.Server.OperTag)
		reply(irc.RplWhoisOperator, u.Nick, rank)
	case tc == nil && u.Modes['o'] && (!u.HasMode('H') || c.isOper()):
		// On another server: what that server said about them.
		var rank string
		tag := s.cfg.Server.OperTag
		if u.OperTag != nil {
			tag = *u.OperTag // their server's oper_tag
		}
		rank, own = operRank(u.OperTitle, u.OperSwhois, tag)
		reply(irc.RplWhoisOperator, u.Nick, rank)
	}
	for _, line := range own {
		reply(irc.RplWhoisSpecial, u.Nick, line)
	}
	if u.HasMode('h') && !u.Service {
		reply(irc.RplWhoisHelpOp, u.Nick, "is available for help")
	}
	if u.TLS {
		reply(irc.RplWhoisSecure, u.Nick, "is using a secure connection")
	}
	if u.CertFP != "" && (self || c.isOper()) {
		reply(irc.RplWhoisCertFP, u.Nick, "has client certificate fingerprint "+u.CertFP)
	}
	if staff && !u.Service {
		s.whoisGroups(u, reply)
	}
	if (self || staff) && !u.Service {
		s.whoisGeo(u, reply)
	}
	if staff && !u.Service {
		s.whoisReputation(u, reply)
	}
	if u.Account != "" {
		reply(irc.RplWhoisAccount, u.Nick, u.Account, "is logged in as")
	}
	if tc != nil {
		idle := int64(time.Since(tc.lastMsg).Seconds())
		reply(irc.RplWhoisIdle, u.Nick, strconv.FormatInt(idle, 10), strconv.FormatInt(u.SignOn.Unix(), 10), "seconds idle, signon time")
	}
	reply(irc.RplEndOfWhois, u.Nick, "End of /WHOIS list.")
	if u.HasMode('W') && !self && tc != nil { // +W: opers see who looks them up
		me := c.user
		s.notice(tc, "*** "+me.Nick+" ("+me.TrueIdent()+"@"+me.RealHost+") did a /whois on you.")
	}
}

// whoisChannels lists u's channels that c may see.
func (s *Server) whoisChannels(c *Client, u *state.User) string {
	asker := c.user
	if u.HasMode('p') && asker != u && !c.isOper() {
		return "" // +p: channels stay private (UnrealIRCd)
	}
	var out []string
	for _, ch := range s.net.Channels() {
		mem := ch.Member(u)
		if mem == nil || (!ch.Sees(asker, mem) && !c.can('h')) {
			continue
		}
		hidden := ch.HasMode('s') || ch.HasMode('p')
		if hidden && asker != u && ch.Member(asker) == nil && !c.can('h') {
			continue
		}
		out = append(out, memberPrefix(c, mem)+ch.Name)
	}
	return strings.Join(out, " ")
}

type whowasEntry struct {
	nick, ident, host, realname, server string
	at                                  time.Time
}

const whowasSize = 1000

func (s *Server) addWhowas(u *state.User) { s.addWhowasNick(u.Prefix(), u) }

// addWhowasNick records the identity in prefix (nick!ident@host).
func (s *Server) addWhowasNick(prefix string, u *state.User) {
	nick, rest, _ := strings.Cut(prefix, "!")
	ident, host, _ := strings.Cut(rest, "@")
	s.whowas = append(s.whowas, whowasEntry{nick, ident, host, u.Realname, u.Server, time.Now()})
	s.whowasDirty = true
	if len(s.whowas) > whowasSize {
		s.whowas = s.whowas[len(s.whowas)-whowasSize:]
	}
}

func (s *Server) cmdWhowas(c *Client, m irc.Message) {
	nick := m.Params[0]
	// "WHOWAS nick [count]": count > 0 limits the answer (RFC 2812), at
	// most 10 entries either way.
	limit := 10
	if n, err := strconv.Atoi(m.Param(1)); err == nil && n > 0 && n < limit {
		limit = n
	}
	found := 0
	for i := len(s.whowas) - 1; i >= 0 && found < limit; i-- {
		e := s.whowas[i]
		if !irc.EqualFold(e.nick, nick) {
			continue
		}
		found++
		s.reply(c, irc.RplWhoWasUser, e.nick, e.ident, e.host, "*", e.realname)
		s.reply(c, irc.RplWhoisServer, e.nick, e.server, e.at.UTC().Format("Mon Jan 2 15:04:05 2006 UTC"))
	}
	if found == 0 {
		s.reply(c, irc.ErrWasNoSuchNick, nick, "There was no such nickname")
	}
	s.reply(c, irc.RplEndOfWhoWas, nick, "End of WHOWAS")
}

func (s *Server) cmdAway(c *Client, m irc.Message) {
	msg := irc.Truncate(m.Param(0), s.cfg.Limits.AwayLen)
	if !c.registered {
		// draft/pre-away: a bouncer or phone says it is away while still
		// connecting; it takes effect with the welcome.
		if !c.caps[preAwayCap] {
			s.reply(c, irc.ErrNotRegistered, "You have not registered")
			return
		}
		c.preAway = msg
		return
	}
	u := c.user
	s.emit(&state.Away{UID: u.UID, Message: msg})
	if msg != "" {
		s.reply(c, irc.RplNowAway, "You have been marked as being away")
	} else {
		s.reply(c, irc.RplUnAway, "You are no longer marked as being away")
	}

}

func (s *Server) cmdIson(c *Client, m irc.Message) {
	var on []string
	for _, p := range m.Params {
		for _, nick := range strings.Fields(p) {
			if u := s.net.UserByNick(nick); u != nil {
				on = append(on, u.Nick)
			}
		}
	}
	s.reply(c, irc.RplIsOn, strings.Join(on, " "))
}

func (s *Server) cmdUserhost(c *Client, m irc.Message) {
	var out []string
	for _, p := range m.Params {
		for _, nick := range strings.Fields(p) {
			if len(out) == 5 {
				break
			}
			u := s.net.UserByNick(nick)
			if u == nil {
				continue
			}
			entry := u.Nick
			if u.HasMode('o') {
				entry += "*"
			}
			if u.Away != "" {
				entry += "=-"
			} else {
				entry += "=+"
			}
			host := u.Host
			if u == c.user {
				host = u.RealHost
			}
			out = append(out, entry+u.Ident+"@"+host)
		}
	}
	s.reply(c, irc.RplUserHost, strings.Join(out, " "))
}

func (s *Server) cmdMotd(c *Client, m irc.Message) {
	if len(m.Params) > 0 && s.queryElsewhere(c, "MOTD", m.Params[0], "") {
		return
	}
	s.motd(c)
}
func (s *Server) cmdLusers(c *Client, m irc.Message) { s.lusers(c) }

func (s *Server) cmdVersion(c *Client, m irc.Message) {
	if len(m.Params) > 0 && s.queryElsewhere(c, "VERSION", m.Params[0], "") {
		return
	}
	s.reply(c, irc.RplVersion, version.Name+"-"+version.Version+".", s.cfg.Server.Name, version.String())
	s.sendISupport(c)
}

func (s *Server) cmdTime(c *Client, m irc.Message) {
	if len(m.Params) > 0 && s.queryElsewhere(c, "TIME", m.Params[0], "") {
		return
	}
	s.reply(c, irc.RplTime, s.cfg.Server.Name, time.Now().Format("Monday January 2 2006 -- 15:04:05 -07:00"))
}

package server

import (
	"fmt"
	"strings"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// Admin reach. An admin's AdminServ powers count on their own server
// (home, the default) or, when the network owner gives it, on every
// server that takes admins from elsewhere ([link] outside_admins =
// "network"). The network owner is the services server's admin from
// beeircd.conf.

// reachWords says where reach counts, for notices.
func (s *Server) reachWords(reach string) string {
	if reach == store.ReachNetwork {
		return "the whole network"
	}
	return s.cfg.Server.Name + " only"
}

// isOwner reports whether c is the network owner: on the services server,
// logged in to (or opered as) the account of [services] admin.
func (s *Server) isOwner(c *Client) bool {
	if s.svc.Off() || s.cfg.Services.Admin == "" || c == nil || c.user == nil {
		return false
	}
	for _, id := range []int64{s.accountID(c), c.operAccount} {
		if id == 0 {
			continue
		}
		if a, err := s.store.AccountByID(id); err == nil && a != nil && s.isAdminAccount(a) {
			return true
		}
	}
	return false
}

// ownsServer reports whether c may change this server's owner-only
// settings (outside-admins): the network owner on the services server;
// on a leaf, which has no network owner of its own, the admin from this
// server's beeircd.conf, opered here.
func (s *Server) ownsServer(c *Client) bool {
	if !s.svc.Off() {
		return s.isOwner(c)
	}
	admin := s.cfg.Services.Admin
	return admin != "" && c != nil && c.user != nil && c.isOper() &&
		strings.EqualFold(c.user.OperName, admin) && strings.EqualFold(c.user.Account, admin)
}

// ownerOfServer names who ownsServer means, for refusals.
func (s *Server) ownerOfServer() string {
	if !s.svc.Off() {
		return s.ownerWhere()
	}
	if admin := s.cfg.Services.Admin; admin != "" {
		return admin + " (the admin in beeircd.conf), opered on " + s.cfg.Server.Name + ","
	}
	return "the admin in beeircd.conf"
}

// reachOf is uid's admin reach as this server knows it: store.ReachNetwork
// or "" (home). Someone elsewhere has the reach their server sends; the
// network owner, opered on another server, always has network reach here
// on the services server.
func (s *Server) reachOf(uid string) string {
	if c := s.clients[uid]; c != nil {
		if c.isOper() {
			return c.operReach
		}
		return ""
	}
	u := s.net.UserByUID(uid)
	if u == nil || !u.Modes['o'] {
		return ""
	}
	if s.svc.Off() {
		// A leaf has only what the services server sent (trustedReach).
		return cleanReach(u.OperReach)
	}
	return s.grantedReach(u)
}

// trustedReach is the reach to keep for u from a bee-operlook value
// that came in on l. The services server gave every network reach there
// is, so it trusts only its own records (grantedReach); a leaf takes the
// reach only from a services server linked to it, which sends what its
// records say. From anywhere else it is home, so a modified server can't
// give its own admins network reach.
func (s *Server) trustedReach(l *linkConn, u *state.User, value string) string {
	if !s.svc.Off() {
		return s.grantedReach(u)
	}
	if l.peer.Bee && l.peer.Tokens["BEESVC"] == "1" {
		return readOperReach(value)
	}
	return ""
}

// grantedReach is u's reach by the services server's own records, never
// what another server claims: the oper entry it granted them, or the
// owner's account.
func (s *Server) grantedReach(u *state.User) string {
	uid := u.UID
	if g, ok := s.links.remoteOpers[uid]; ok {
		if o, err := s.store.OperByAccount(g.id); err == nil && o.Network() {
			return store.ReachNetwork
		}
	}
	if strings.IndexByte(u.OperFlags, 'a') >= 0 {
		if id := s.svc.AccountID(uid); id != 0 {
			if a, err := s.store.AccountByID(id); err == nil && a != nil && s.isAdminAccount(a) {
				return store.ReachNetwork
			}
		}
	}
	return ""
}

// ownerWhere names the network owner for refusals: "the network owner
// (ember on hub.example.net)", or without the nick when this server
// doesn't know it (a leaf).
func (s *Server) ownerWhere() string {
	if !s.svc.Off() {
		if admin := s.cfg.Services.Admin; admin != "" {
			return "the network owner (" + admin + " on " + s.cfg.Server.Name + ")"
		}
		return "the network owner on " + s.cfg.Server.Name
	}
	if t := s.saslTarget(); t != "" {
		if r := s.serverByName(t); r != nil {
			if up := s.links.servers[r.uplink]; up != nil {
				t = up.name // the services pseudo-server hangs off the hub
			}
		}
		return "the network owner on " + t
	}
	return "the network owner on the services server"
}

// outsideRefusal says why c, an admin on another server, may not run
// AdminServ commands here; "" when they may: this server takes outside
// admins and c's reach is network.
func (s *Server) outsideRefusal(c *Client) string {
	if s.cfg.Link.OutsideAdmins == config.OutsideNone {
		return fmt.Sprintf("%s doesn't take admin commands from other servers (outside_admins = none). Ask whoever runs it.", s.cfg.Server.Name)
	}
	if c.operReach == store.ReachNetwork {
		return ""
	}
	u := c.user
	return fmt.Sprintf("Your admin reach is %s only. Whole-network reach is given by %s: /as oper %s set reach network",
		u.Server, s.ownerWhere(), orStr(u.Account, u.Nick))
}

// outsideNote logs an AdminServ command an admin on another server runs
// here and tells the opers with +a.
func (s *Server) outsideNote(c *Client, line string) {
	u := c.user
	s.sno('a', "Outside AdminServ from %s (%s on %s): %s", u.Nick, orStr(u.Account, "no account"), u.Server, line)
}

// lockedForOutside is the lock-out guard: what an admin on another
// server may never change here, so whoever runs this server can't be
// locked out of it. It tells c and returns true when c is from outside.
func (s *Server) lockedForOutside(c *Client, what string) bool {
	if s.ours(c.uid) {
		return false
	}
	s.as(c, "%s on %s is changed only by people on it, so nobody from another server can lock its admin out.", what, s.cfg.Server.Name)
	return true
}

package server

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/store"
)

// IRCv3 draft/read-marker: how far someone has read in a channel or a
// private chat, shared by every connection of their account (on any
// BeeIRCd server of the network). Without an account the marker lives on
// the connection only.

const readMarkerCap = "draft/read-marker"

// markTime is the timestamp= format (UTC, milliseconds).
const markTime = "2006-01-02T15:04:05.000Z"

// markKey is the folded account and target a marker is kept under.
type markKey struct{ account, target string }

// loadReadMarkers fills s.marks from the database.
func (s *Server) loadReadMarkers() {
	s.marks = map[markKey]time.Time{}
	ms, err := s.store.ReadMarkers()
	if err != nil {
		s.log.Printf("services database: read markers: %v", err)
		return
	}
	for _, m := range ms {
		s.marks[markKey{m.Account, m.Target}] = m.At
	}
}

// readMark is c's marker for target (zero when none).
func (s *Server) readMark(c *Client, target string) time.Time {
	if acc := c.user.Account; acc != "" {
		return s.marks[markKey{irc.Fold(acc), irc.Fold(target)}]
	}
	return c.marks[irc.Fold(target)]
}

func markParam(at time.Time) string {
	if at.IsZero() {
		return "*"
	}
	return "timestamp=" + at.UTC().Format(markTime)
}

func (s *Server) sendMark(c *Client, target string, at time.Time) {
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "MARKREAD", Params: []string{target, markParam(at)}}.String())
}

// joinMark tells a read-marker client how far it read in ch, on JOIN.
func (s *Server) joinMark(c *Client, name string) {
	if c.caps[readMarkerCap] {
		s.sendMark(c, name, s.readMark(c, name))
	}
}

func (s *Server) markFail(c *Client, code string, params ...string) {
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: append([]string{"MARKREAD", code}, params...), Trailing: true}.String())
}

// cmdMarkread is MARKREAD <target> [timestamp=...].
func (s *Server) cmdMarkread(c *Client, m irc.Message) {
	if !c.caps[readMarkerCap] {
		s.reply(c, irc.ErrUnknownCommand, "MARKREAD", "Unknown command")
		return
	}
	if len(m.Params) == 0 {
		s.markFail(c, "NEED_MORE_PARAMS", "Missing parameters")
		return
	}
	target := m.Params[0]
	if strings.HasPrefix(target, "#") {
		if !irc.ValidChannel(target, s.cfg.Limits.ChannelLen) {
			s.markFail(c, "INVALID_PARAMS", target, "Invalid target")
			return
		}
	} else if !irc.ValidNick(target, s.cfg.Limits.NickLen) {
		s.markFail(c, "INVALID_PARAMS", target, "Invalid target")
		return
	}
	if len(m.Params) == 1 {
		s.sendMark(c, target, s.readMark(c, target))
		return
	}
	v, ok := strings.CutPrefix(m.Params[1], "timestamp=")
	at, err := time.Parse(time.RFC3339Nano, v)
	if !ok || err != nil {
		s.markFail(c, "INVALID_PARAMS", m.Params[1], "Invalid timestamp")
		return
	}
	at = at.UTC().Truncate(time.Millisecond)
	if now := time.Now().UTC().Truncate(time.Millisecond); at.After(now) {
		at = now // a marker in the future would never move again
	}
	acc := c.user.Account
	if acc == "" {
		if c.marks == nil {
			c.marks = map[string]time.Time{}
		}
		if at.After(c.marks[irc.Fold(target)]) {
			c.marks[irc.Fold(target)] = at
		}
		s.sendMark(c, target, c.marks[irc.Fold(target)])
		return
	}
	if !s.setMark(acc, target, at) {
		s.sendMark(c, target, s.readMark(c, target)) // already further on
		return
	}
	s.linkMark(nil, acc, target, at)
}

// setMark moves acc's marker for target to at and tells acc's connections
// here; false when the marker was at or past it already.
func (s *Server) setMark(acc, target string, at time.Time) bool {
	k := markKey{irc.Fold(acc), irc.Fold(target)}
	if !at.After(s.marks[k]) {
		return false
	}
	s.marks[k] = at
	m := store.ReadMarker{Account: k.account, Target: k.target, At: at}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.store.SetReadMarker(m); err != nil {
			s.post(func() { s.log.Printf("services database: read marker: %v", err) })
		}
	}()
	for _, oc := range s.clients {
		if oc.registered && oc.user != nil && oc.caps[readMarkerCap] && irc.Fold(oc.user.Account) == k.account {
			s.sendMark(oc, target, at)
		}
	}
	return true
}

// linkMark passes a marker on to the BeeIRCd servers (all but from).
func (s *Server) linkMark(from *linkConn, acc, target string, at time.Time) {
	it := &link.Bee{Source: s.cfg.Server.SID, Sub: "MARKREAD", Args: []string{acc, target, at.UTC().Format(markTime)}}
	for _, o := range s.upLinks(from) {
		for _, line := range o.codecOf().Encode(it) {
			o.send(line)
		}
	}
}

// remoteBee handles BEE lines from another BeeIRCd server.
func (s *Server) remoteBee(l *linkConn, it *link.Bee) {
	switch it.Sub {
	case "MARKREAD":
		if len(it.Args) < 3 || it.Args[0] == "" || it.Args[1] == "" {
			return
		}
		at, err := time.Parse(time.RFC3339Nano, it.Args[2])
		if err != nil {
			return
		}
		if s.setMark(it.Args[0], it.Args[1], at.UTC().Truncate(time.Millisecond)) {
			s.linkMark(l, it.Args[0], it.Args[1], at)
		}
	case "REDACT":
		s.remoteRedact(l, it)
	default:
		for _, o := range s.upLinks(l) { // a newer server's; pass it on
			for _, line := range o.codecOf().Encode(it) {
				o.send(line)
			}
		}
	}
}

package server

import (
	"fmt"
	"runtime/debug"
)

// A bug that panics while one connection's line is handled must not stop the
// whole server. The loop runs every job through runSafe; a client or link
// line that panics drops only that connection, logs the stack and tells the
// opers.

// runSafe runs one loop job. A panic is logged and reported; the loop keeps
// going.
func (s *Server) runSafe(f func()) {
	defer func() {
		if r := recover(); r != nil {
			s.reportPanic("loop job", r)
		}
	}()
	f()
}

// handleLineSafe handles one client line; a panic drops that client only.
func (s *Server) handleLineSafe(c *Client, line string) {
	defer func() {
		if r := recover(); r != nil {
			s.reportPanic(fmt.Sprintf("line from %s (%s)", c.target(), c.ip), r)
			if !c.closed {
				s.quit(c, "Internal server error")
			}
		}
	}()
	s.handleLine(c, line)
}

// handleLinkLineSafe handles one server-link line; a panic drops that link only.
func (s *Server) handleLinkLineSafe(l *linkConn, line string) {
	defer func() {
		if r := recover(); r != nil {
			s.reportPanic("link line", r)
			s.dropLink(l, "Internal server error")
		}
	}()
	s.handleLinkLine(l, line)
}

func (s *Server) reportPanic(where string, r any) {
	s.log.Printf("PANIC in %s: %v\n%s", where, r, debug.Stack())
	func() {
		defer func() { _ = recover() }() // never panic while reporting one
		s.sno('a', "Internal error in %s: %v (the server kept running; see the log)", where, r)
	}()
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/state"
)

// IRCv3 draft/message-redaction: REDACT takes back a message. The sender
// may for redactWindow, channel ops (and opers) at any time. Clients with
// the cap hide it; +H history forgets it; other BeeIRCd servers pass it on.

const (
	redactCap    = "draft/message-redaction"
	redactWindow = 15 * time.Minute
	recentMax    = 100000 // messages remembered for REDACT, at most
)

// recentMsg is who sent a message, for REDACT.
type recentMsg struct {
	uid, account string
	target       string // folded channel, or the folded nick it went to
	at           time.Time
}

// recentMsgs remembers the messages of the last redactWindow.
type recentMsgs struct {
	by    map[string]recentMsg // by msgid
	order []string
}

// noteMsg remembers msgid from u to target.
func (s *Server) noteMsg(msgid string, u *state.User, target string) {
	if msgid == "" || u == nil {
		return
	}
	r := &s.recent
	if r.by == nil {
		r.by = map[string]recentMsg{}
	}
	now := time.Now()
	for len(r.order) > 0 && (len(r.order) >= recentMax || now.Sub(r.by[r.order[0]].at) > redactWindow) {
		delete(r.by, r.order[0])
		r.order = r.order[1:]
	}
	r.by[msgid] = recentMsg{uid: u.UID, account: u.Account, target: irc.Fold(target), at: now}
	r.order = append(r.order, msgid)
}

func (s *Server) redactFail(c *Client, code string, params ...string) {
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: append([]string{"REDACT", code}, params...), Trailing: true}.String())
}

// cmdRedact is REDACT <target> <msgid> [reason].
func (s *Server) cmdRedact(c *Client, m irc.Message) {
	if !c.caps[redactCap] {
		s.reply(c, irc.ErrUnknownCommand, "REDACT", "Unknown command")
		return
	}
	if len(m.Params) < 2 {
		s.redactFail(c, "NEED_MORE_PARAMS", "Missing parameters")
		return
	}
	u := c.user
	target, msgid, reason := m.Params[0], m.Params[1], m.Param(2)
	reason = irc.Truncate(reason, s.cfg.Limits.KickLen)
	rec, known := s.recent.by[msgid]
	own := known && (rec.uid == u.UID || (u.Account != "" && rec.account == u.Account))
	fresh := known && time.Since(rec.at) <= redactWindow
	if irc.IsChannel(target) {
		ch := s.net.Channel(target)
		if ch == nil || (ch.Member(u) == nil && !u.HasMode('o')) {
			s.redactFail(c, "INVALID_TARGET", target, "You can't redact messages there")
			return
		}
		op := u.HasMode('o')
		if mem := ch.Member(u); mem != nil && mem.AtLeast(state.RankOp) {
			op = true
		}
		if !known {
			l, inHist := s.hist.store.Find(ch.Name, msgid)
			switch {
			case !inHist:
				s.redactFail(c, "UNKNOWN_MSGID", target, msgid, "This message doesn't exist or is too old")
				return
			case !op && u.Account != "" && l.Account == u.Account:
				s.redactFail(c, "REDACT_WINDOW_EXPIRED", target, msgid, strconv.Itoa(int(redactWindow.Seconds())), "Too late: you can redact your messages for "+redactMinutes())
				return
			case !op:
				s.redactFail(c, "REDACT_FORBIDDEN", target, msgid, "You can only redact your own messages")
				return
			}
		} else if rec.target != irc.Fold(ch.Name) {
			s.redactFail(c, "UNKNOWN_MSGID", target, msgid, "This message wasn't sent there")
			return
		} else if !op && !own {
			s.redactFail(c, "REDACT_FORBIDDEN", target, msgid, "You can only redact your own messages")
			return
		} else if !op && !fresh {
			s.redactFail(c, "REDACT_WINDOW_EXPIRED", target, msgid, strconv.Itoa(int(redactWindow.Seconds())), "Too late: you can redact your messages for "+redactMinutes())
			return
		}
		s.redactChannel(nil, u, ch, msgid, reason)
		s.linkRedact(nil, u.UID, ch.Name, msgid, reason)
		return
	}
	t := s.net.UserByNick(target)
	if t == nil {
		s.redactFail(c, "INVALID_TARGET", target, "No such nick")
		return
	}
	switch {
	case !known || rec.target != irc.Fold(t.Nick):
		s.redactFail(c, "UNKNOWN_MSGID", target, msgid, "This message doesn't exist or is too old")
		return
	case !own:
		s.redactFail(c, "REDACT_FORBIDDEN", target, msgid, "You can only redact your own messages")
		return
	case !fresh:
		s.redactFail(c, "REDACT_WINDOW_EXPIRED", target, msgid, strconv.Itoa(int(redactWindow.Seconds())), "Too late: you can redact your messages for "+redactMinutes())
		return
	}
	o := s.redactOut(u, t.Nick, msgid, reason)
	c.deliver(o)
	if s.ours(t.UID) {
		s.deliverTo(t, o)
	} else {
		s.linkRedact(nil, u.UID, t.UID, msgid, reason)
	}
}

func redactMinutes() string { return strconv.Itoa(int(redactWindow.Minutes())) + " minutes" }

func (s *Server) redactOut(u *state.User, target, msgid, reason string) *outMsg {
	params := []string{target, msgid}
	if reason != "" {
		params = append(params, reason)
	}
	o := s.out(u, "REDACT", params...)
	o.msg.Trailing = reason != ""
	o.needCap = redactCap
	return o
}

// redactChannel tells ch's members here and forgets the line.
func (s *Server) redactChannel(except *state.User, u *state.User, ch *state.Channel, msgid, reason string) {
	o := s.redactOut(u, ch.Name, msgid, reason)
	for _, mem := range ch.Members {
		if mem.User != except {
			s.deliverTo(mem.User, o)
		}
	}
	if s.hist.store.Remove(ch.Name, msgid) {
		s.hist.dirty = true
	}
	delete(s.recent.by, msgid)
}

// linkRedact passes a redaction to the other BeeIRCd servers.
func (s *Server) linkRedact(from *linkConn, src, target, msgid, reason string) {
	it := &link.Bee{Source: src, Sub: "REDACT", Args: []string{target, msgid, reason}}
	for _, o := range s.upLinks(from) {
		for _, line := range o.codecOf().Encode(it) {
			o.send(line)
		}
	}
}

// remoteRedact is BEE REDACT <target> <msgid> :reason from l.
func (s *Server) remoteRedact(l *linkConn, it *link.Bee) {
	if len(it.Args) < 2 {
		return
	}
	u := s.net.UserByUID(it.Source)
	if u == nil {
		return
	}
	target, msgid := it.Args[0], it.Args[1]
	reason := ""
	if len(it.Args) > 2 {
		reason = strings.TrimSpace(it.Args[2])
	}
	if irc.IsChannel(target) {
		if ch := s.net.Channel(target); ch != nil {
			s.redactChannel(nil, u, ch, msgid, reason)
		}
		s.linkRedact(l, it.Source, target, msgid, reason)
		return
	}
	t := s.net.UserByUID(target)
	if t == nil {
		return
	}
	if s.ours(t.UID) {
		s.deliverTo(t, s.redactOut(u, t.Nick, msgid, reason))
		return
	}
	s.linkRedact(l, it.Source, target, msgid, reason)
}

package server

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/cloak"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/version"
)

// capabilities are the IRCv3 features BeeIRCd offers.
var capabilities = []string{
	"account-notify", "account-tag", "away-notify", "batch", "cap-notify",
	"chghost", "draft/chathistory", "draft/no-implicit-names", "echo-message", "extended-join", "extended-monitor", "invite-notify",
	"labeled-response", "message-tags", "multi-prefix", "sasl", "server-time",
	"setname", "standard-replies", "userhost-in-names",
}

// draftCaps are the IRCv3 drafts offered while [server] ircv3_drafts is
// on.
var draftCaps = []string{readMarkerCap, preAwayCap, extISupportCap, multilineCap, redactCap, accountRegCap}

// preAwayCap lets AWAY come before registration (IRCv3 draft/pre-away).
const preAwayCap = "draft/pre-away"

// offered are the capabilities clients may ask for now.
func (s *Server) offered() []string {
	if !s.cfg.Server.IRCv3Drafts {
		return capabilities
	}
	out := append([]string(nil), capabilities...)
	for _, d := range draftCaps {
		if d == accountRegCap && s.svc.Off() {
			continue // services run on another server
		}
		out = append(out, d)
	}
	return out
}

// capValue is name as CAP LS 302 shows it, with its value.
func (s *Server) capValue(name string) string {
	switch name {
	case "sasl":
		return "sasl=PLAIN,EXTERNAL"
	case accountRegCap:
		return s.accountRegValue()
	case multilineCap:
		return multilineCap + "=max-bytes=" + strconv.Itoa(mlMaxBytes) + ",max-lines=" + strconv.Itoa(mlMaxLines)
	}
	return name
}

// capLS is the CAP LS list; CAP 302 clients also see values. sts is the
// sts value ("" when not offered); it is never in capabilities, so a REQ
// for it gets NAK as the spec wants.
func (s *Server) capLS(v302 bool, sts string) string {
	names := s.offered()
	out := make([]string, 0, len(names)+1)
	for _, c := range names {
		if v302 {
			c = s.capValue(c)
		}
		out = append(out, c)
	}
	if sts != "" {
		out = append(out, "sts="+sts)
	}
	return strings.Join(out, " ")
}

func (s *Server) supportedCap(name string) bool {
	for _, c := range s.offered() {
		if c == name {
			return true
		}
	}
	return false
}

// draftsChanged tells cap-notify clients the drafts came or went, and
// takes them from clients when they went.
func (s *Server) draftsChanged(on bool) {
	sub := "NEW"
	if !on {
		sub = "DEL"
	}
	for _, c := range s.clients {
		if !on {
			for _, d := range draftCaps {
				delete(c.caps, d)
			}
		}
		if c.caps["cap-notify"] {
			var names []string
			for _, d := range draftCaps {
				if d == accountRegCap && s.svc.Off() {
					continue
				}
				if on {
					d = s.capValue(d)
				}
				names = append(names, d)
			}
			s.capReply(c, sub, strings.Join(names, " "))
		}
	}
}

func (s *Server) cmdCap(c *Client, m irc.Message) {
	switch strings.ToUpper(m.Params[0]) {
	case "LS":
		if !c.registered {
			c.capBusy = true
		}
		v, _ := strconv.Atoi(m.Param(1))
		if v >= 302 {
			c.caps["cap-notify"] = true // implied by CAP LS 302
		}
		s.capReply(c, "LS", s.capLS(v >= 302, s.stsValue(c, v >= 302)))
	case "LIST":
		var on []string
		for _, name := range s.offered() {
			if c.caps[name] {
				on = append(on, name)
			}
		}
		s.capReply(c, "LIST", strings.Join(on, " "))
	case "REQ":
		if !c.registered {
			c.capBusy = true
		}
		req := m.Param(1)
		wanted := strings.Fields(req)
		ok := len(wanted) > 0
		for _, w := range wanted {
			if !s.supportedCap(strings.TrimPrefix(w, "-")) {
				ok = false
			}
		}
		if !ok {
			s.capReply(c, "NAK", req)
			return
		}
		for _, w := range wanted {
			if name, off := strings.CutPrefix(w, "-"); off {
				delete(c.caps, name)
			} else {
				c.caps[w] = true
			}
		}
		s.capReply(c, "ACK", req)
	case "END":
		c.capBusy = false
		s.tryRegister(c)
	default:
		s.reply(c, "410", m.Params[0], "Invalid CAP command")
	}
}

func (s *Server) capReply(c *Client, sub, text string) {
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "CAP", Params: []string{c.target(), sub, text}, Trailing: true}.String())
}

func (s *Server) cmdPass(c *Client, m irc.Message) {
	if c.registered {
		s.reply(c, irc.ErrAlreadyRegistered, "You may not reregister")
	}
	// No server password; accounts are SASL and NickServ.
}

func (s *Server) cmdNick(c *Client, m irc.Message) {
	nick := m.Param(0)
	if nick == "" {
		s.reply(c, irc.ErrNoNicknameGiven, "No nickname given")
		return
	}
	if !irc.ValidNick(nick, s.cfg.Limits.NickLen) {
		s.reply(c, irc.ErrErroneusNickname, nick, "Erroneous nickname")
		return
	}
	if services.IsReserved(nick) {
		s.reply(c, irc.ErrErroneusNickname, nick, "Reserved for services")
		return
	}
	if f, ok := s.svc.Forbidden(store.ForbidNick, nick); ok && !c.isOper() {
		s.svc.LogBanHit("sqline", f.Name, c.logMask(nick), f.SetBy, f.Reason)
		s.reply(c, irc.ErrErroneusNickname, nick, "Forbidden by the network: "+f.Reason)
		return
	}
	if q, ok := s.qlineFor(nick); ok && !c.isOper() {
		s.svc.LogBanHit("sqline", q.mask, c.logMask(nick), q.setBy, q.reason)
		s.reply(c, irc.ErrErroneusNickname, nick, "Forbidden by the network: "+q.reason)
		return
	}
	if !c.registered {
		if s.net.NickInUse(nick) {
			s.reply(c, irc.ErrNicknameInUse, nick, "Nickname is already in use")
			return
		}
		c.nick = nick
		s.tryRegister(c)
		return
	}
	u := c.user
	if nick == u.Nick {
		return
	}
	if c.nickLocked {
		s.reply(c, irc.ErrNoNickChange, "You may not change your nickname: an IRC operator locked it")
		return
	}
	if !c.isOper() && !irc.EqualFold(nick, u.Nick) {
		for _, ch := range u.Channels {
			mem := ch.Member(u)
			if ch.HasMode('N') && !mem.AtLeast(state.RankOp) {
				s.reply(c, irc.ErrNoNickChange, "Can not change nickname while on "+ch.Name+" (+N)")
				return
			}
			if !mem.AtLeast(state.RankVoice) && ch.Stops(u, state.StopNick) {
				s.reply(c, irc.ErrBanNickChange, ch.Name, "Cannot change nickname while banned on channel")
				return
			}
		}
	}
	if !s.spamUser(c, nick) {
		return
	}
	if err := s.emit(&state.NickChange{UID: u.UID, Nick: nick, TS: time.Now().Unix()}); err != nil {
		s.reply(c, irc.ErrNicknameInUse, nick, "Nickname is already in use")
		return
	}
	for _, ch := range u.Channels {
		if mem := ch.Member(u); mem != nil && !mem.Hidden {
			s.floodEvent(c, ch, 'n')
		}
	}
}

func (s *Server) cmdUser(c *Client, m irc.Message) {
	if c.registered {
		s.reply(c, irc.ErrAlreadyRegistered, "You may not reregister")
		return
	}
	if m.Params[3] == "" {
		s.reply(c, irc.ErrNeedMoreParams, "USER", "Not enough parameters")
		return
	}
	c.ident = cleanIdent(m.Params[0])
	c.realname = irc.Truncate(m.Params[3], 50)
	s.tryRegister(c)
}

// cleanIdent keeps letters, digits and . _ - and marks it with ~ because
// BeeIRCd does no ident lookups.
func cleanIdent(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < 9; i++ {
		ch := raw[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == '-' {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return "~user"
	}
	return "~" + b.String()
}

func (s *Server) cmdPing(c *Client, m irc.Message) {
	if len(m.Params) == 0 {
		s.reply(c, irc.ErrNoOrigin, "No origin specified")
		return
	}
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: "PONG", Params: []string{s.cfg.Server.Name, m.Params[0]}, Trailing: true}.String())
}

// cmdPong: handleLine already reset the ping timer. Before registration
// it may be the answer to the first PING ([server] ping_cookie).
func (s *Server) cmdPong(c *Client, m irc.Message) {
	if !c.registered && c.cookie != "" && !c.cookieOK && len(m.Params) > 0 && m.Params[len(m.Params)-1] == c.cookie {
		c.cookieOK = true
		s.tryRegister(c)
	}
}

func (s *Server) cmdQuit(c *Client, m irc.Message) {
	reason := "Quit"
	if r := m.Param(0); r != "" {
		reason = s.cfg.Messages.QuitPrefixText() + irc.Truncate(r, s.cfg.Limits.KickLen)
	}
	// [messages]: the owner's text, or plain "Quit" for someone who just
	// came. Opers keep their own.
	if mc := &s.cfg.Messages; c.registered && c.user != nil && !c.isOper() {
		switch {
		case mc.StaticQuit != "":
			reason = mc.StaticQuit
		case mc.QuitMessageMinTime.Duration > 0 && time.Since(c.user.SignOn) < mc.QuitMessageMinTime.Duration:
			reason = "Quit"
		}
	}
	s.quit(c, reason)
}

// tryRegister finishes registration once NICK, USER, CAP and the host
// lookup are all done.
func (s *Server) tryRegister(c *Client) {
	if c.registered || c.closed || c.nick == "" || c.ident == "" || !c.hostDone || c.dnsblBusy || c.capBusy || c.saslBusy || c.webircBusy || c.identBusy || c.authHeld {
		return
	}
	if s.pingCookie(c) {
		return // the rest waits for their PONG
	}
	if c.identAnswer != "" {
		c.ident = c.identAnswer // their ident server answered: no ~
	}
	if r := c.dnsblListed; r != nil {
		c.dnsblListed = nil
		if s.dnsblHit(c, *r) {
			return
		}
	}
	if c.sessionLate {
		// Over its IP's limit at connect; now the hostname is known.
		c.sessionLate = false
		if n, max := s.sessions(c.ip), s.svc.SessionLimitFor(c.ip, c.host); n > max {
			s.svc.LogSessionLimit(c.ip, max, c.logMask(c.nick))
			s.sno('a', "Client %s with IP %s rejected: maxperip limit exceeded (%d local, max %d)", c.nick, c.ip, n, max)
			s.quit(c, s.cfg.Messages.TooManyText())
			return
		}
	}
	now := time.Now()
	u := &state.User{
		UID:      c.uid,
		Nick:     c.nick,
		Ident:    c.ident,
		Host:     c.host,
		RealHost: c.host,
		IP:       c.ip,
		Realname: c.realname,
		Server:   s.cfg.Server.Name,
		TLS:      c.tls,
		CertFP:   c.certfp,
		Gateway:  c.webirc,
		SignOn:   now,
		NickTS:   now.Unix(),
		Modes:    map[byte]bool{'i': true},
	}
	s.geoFill(u)
	if s.cfg.CloakEnabled() {
		u.Modes['x'] = true
		u.Host = s.cloakFor(u)
	}
	if c.tls {
		u.Modes['z'] = true // connected with TLS (UnrealIRCd +z)
	}
	a := c.saslAccount
	c.saslAccount = nil
	if a != nil {
		u.Account = a.Name
		u.Modes['r'] = true
	}
	if s.localUsers() >= s.cfg.Limits.MaxUsers {
		s.quit(c, s.cfg.Messages.FullText())
		return
	}
	if s.jump != nil {
		s.jumpRedirect(c) // JUMPSERVER: go there instead
		return
	}
	k := s.svc.ConnectBan(c.ident, c.host, c.ip, c.realname, a != nil)
	switch {
	case k != nil && k.Soft():
		s.sno('x', "%s %s holds %s (%s@%s) for a login", store.BanWord(k.Kind), k.Mask, c.nick, c.ident, c.host)
		s.authPrompt(c, k.Reason)
		return
	case k == nil && a == nil && c.softReason != "":
		s.authPrompt(c, c.softReason)
		return
	}
	if k != nil {
		s.svc.LogBanHit(k.Kind, k.Mask, c.logMask(c.nick), k.SetBy, k.Reason)
		s.reply(c, irc.ErrYoureBannedCreep, s.cfg.Messages.BanText("You are banned from this network: "+k.Reason))
		s.sno('x', "%s %s stopped %s (%s@%s)", store.BanWord(k.Kind), k.Mask, c.nick, c.ident, c.host)
		s.banQuit(c, "Banned", k.Reason)
		return
	}
	if !s.spamUser(c, c.nick) {
		return
	}
	u.Groups = s.groupsOf(u, now)
	if why := s.antiRandom(u, now); why != "" {
		s.quit(c, why)
		return
	}
	if why := s.throttleNew(u, now); why != "" {
		s.quit(c, why)
		return
	}
	s.repAnnounce(c.ip)
	if err := s.emit(&state.UserAdd{User: u}); err != nil {
		s.reply(c, irc.ErrNicknameInUse, c.nick, "Nickname is already in use")
		c.nick = ""
		return
	}
	c.user = u
	c.registered = true
	s.doneUnregistered(c)
	s.local++
	n := s.localUsers()
	if n > s.maxLocal {
		s.maxLocal = n
	}
	s.notePeak(n)
	s.notePeakGlobal()
	s.log.Printf("connect %s (%s@%s) %s", u.Nick, u.Ident, u.RealHost, c.ip)
	connect := fmt.Sprintf("Client connecting on port %d (class %s): %s [%s\x0F]",
		c.port, connClass(u), snoMaskIP(u), u.Realname)
	if c.webirc != "" {
		connect += " (WEBIRC " + c.webirc + ")"
	}
	s.snoOnly('c', connect)
	s.svc.LogUserConnect(u)
	s.welcome(c)
	s.autoJoin(c)
	if c.preAway != "" {
		msg := c.preAway
		c.preAway = ""
		s.emit(&state.Away{UID: u.UID, Message: msg})
		s.reply(c, irc.RplNowAway, "You have been marked as being away")
	}
	s.svc.SendNews(c.uid)
	// Services take it from here (SASL account, nick check) once this
	// command is done.
}

func (s *Server) welcome(c *Client) {
	cfg := s.cfg.Server
	u := c.user
	s.reply(c, irc.RplWelcome, fmt.Sprintf("Welcome to %s, %s", cfg.Network, u.Nick))
	s.reply(c, irc.RplYourHost, fmt.Sprintf("Your host is %s, running %s", cfg.Name, version.String()))
	s.reply(c, irc.RplCreated, "This server was created "+s.created.UTC().Format("Mon Jan 2 2006 at 15:04:05 UTC"))
	s.replyBare(c, irc.RplMyInfo, cfg.Name, version.Name+"-"+version.Version, userModes, s.channelModes(), s.channelModesWithParam())
	s.sendISupport(c)
	s.lusers(c)
	s.motd(c)
	s.randomQuote(c)
	c.send(irc.Message{Source: u.Nick, Command: "MODE", Params: []string{u.Nick, u.ModeString()}}.String())
	if u.Host != u.RealHost {
		s.reply(c, irc.RplHostHidden, u.Host, "is now your displayed host")
	}
	if m := s.cfg.Server.ConnectModes; m != "" {
		s.setUserModeLine(c, c.uid, m)
	}
}

// cloakFor is u's cloaked host.
func (s *Server) cloakFor(u *state.User) string {
	if s.cfg.KeyedCloak() {
		k := s.cfg.Cloak.Keys
		keys := [3]string{k[0], k[1], k[2]}
		if s.cfg.InspCloak() {
			return cloak.InspHost(keys, u.RealHost, u.IP)
		}
		return cloak.UnrealHost(keys, s.cfg.Cloak.Prefix, u.RealHost)
	}
	return cloak.Host(s.cfg.Cloak.Secret, s.cfg.Server.Network, u.RealHost, u.IP, u.RealHost == irc.DisplayIP(u.IP))
}

// setHost changes the host others see and tells chghost clients.
func (s *Server) setHost(c *Client, host string) {
	u := c.user
	if host == u.Host {
		return
	}
	s.emit(&state.HostChange{UID: u.UID, Host: host})
	s.reply(c, irc.RplHostHidden, host, "is now your displayed host")
}

const userModes = "BDGHRTWZdghiopqrswxz"

// operOnlyModes go when someone stops being an oper.
const operOnlyModes = "HWq"

// rankEnabled reports whether this server uses rank r (owner, admin and
// halfop exist only with prefixes "~&@%+").
func (s *Server) rankEnabled(r state.Rank) bool {
	if s.cfg.FullPrefixes() {
		return true
	}
	return r == state.RankOp || r == state.RankVoice
}

// rankModes and rankPrefixes are the enabled ranks, highest first:
// "ov" and "@+", or "qaohv" and "~&@%+".
func (s *Server) rankModes() string {
	var b []byte
	for _, r := range state.Ranks {
		if s.rankEnabled(r.Rank) {
			b = append(b, r.Mode)
		}
	}
	return string(b)
}

func (s *Server) rankPrefixes() string {
	var b []byte
	for _, r := range state.Ranks {
		if s.rankEnabled(r.Rank) {
			b = append(b, r.Prefix)
		}
	}
	return string(b)
}

func (s *Server) channelModes() string {
	all := chanModesList + chanModesKey + chanModesParam + chanModesFlags + "ov"
	if s.cfg.FullPrefixes() {
		all += "qah"
	}
	return sortedLetters(all)
}

// sortedLetters sorts mode letters (capitals first, like the 004 lists).
func sortedLetters(s string) string {
	b := []byte(s)
	sort.Slice(b, func(i, j int) bool { return b[i] < b[j] })
	return string(b)
}

func (s *Server) channelModesWithParam() string {
	all := chanModesList + chanModesKey + chanModesParam + "ov"
	if s.cfg.FullPrefixes() {
		all += "qah"
	}
	return sortedLetters(all)
}

func (s *Server) isupport() []string {
	l := s.cfg.Limits
	out := []string{
		"ACCEPT=" + strconv.Itoa(acceptMax),
		"ACCOUNTEXTBAN=a",
		"AWAYLEN=" + strconv.Itoa(l.AwayLen),
		"BOT=B",
		"CALLERID=g",
		"CASEMAPPING=" + irc.Casemapping(),
		"CHANLIMIT=#:" + strconv.Itoa(l.MaxChannels),
		"CHANMODES=" + chanModesList + "," + chanModesKey + "," + chanModesParam + "," + chanModesFlags,
		"CHANNELLEN=" + strconv.Itoa(l.ChannelLen),
		"CHANTYPES=#",
		"CHATHISTORY=" + strconv.Itoa(chathistoryMax),
		"EXTBAN=~," + irc.ExtbanLetters,
		"EXCEPTS=e",
		"HOSTLEN=63",
		"INVEX=I",
		"KICKLEN=" + strconv.Itoa(l.KickLen),
		"MAXLIST=beI:" + strconv.Itoa(maxListEntries),
		"MAXTARGETS=" + strconv.Itoa(maxTargets),
		"MONITOR=" + strconv.Itoa(monitorMax),
		"MODES=" + strconv.Itoa(maxModeParams),
		"MSGREFTYPES=msgid,timestamp",
		"NETWORK=" + s.cfg.Server.Network,
		"NICKLEN=" + strconv.Itoa(l.NickLen),
		"PREFIX=(" + s.rankModes() + ")" + s.rankPrefixes(),
		"SILENCE=" + strconv.Itoa(maxSilence),
		"STATUSMSG=" + s.rankPrefixes(),
		"TARGMAX=JOIN:,KICK:4,NAMES:1,NOTICE:4,PART:,PRIVMSG:4,WHOIS:1",
		"TOPICLEN=" + strconv.Itoa(l.TopicLen),
		"USERLEN=10",
		"WATCH=" + strconv.Itoa(watchMax),
		"WHOX",
	}
	if l.UTF8Only {
		out = append(out, "UTF8ONLY")
	}
	if s.cfg.ExtJWT.On() {
		out = append(out, "EXTJWT=1")
	}
	return out
}

// sendISupport sends the 005 lines; in a draft/isupport batch for
// clients with draft/extended-isupport and batch.
func (s *Server) sendISupport(c *Client) {
	tokens := s.isupport()
	tag := ""
	if c.caps[extISupportCap] && c.caps["batch"] {
		s.batchSeq++
		id := "i" + strconv.FormatUint(s.batchSeq, 36)
		c.send(":" + s.cfg.Server.Name + " BATCH +" + id + " draft/isupport")
		tag = "@batch=" + id + " "
		defer c.send(":" + s.cfg.Server.Name + " BATCH -" + id)
	}
	for len(tokens) > 0 {
		n := min(13, len(tokens))
		p := append([]string{c.target()}, append(tokens[:n:n], "are supported by this server")...)
		c.send(tag + irc.Message{Source: s.cfg.Server.Name, Command: irc.RplISupport, Params: p, Trailing: true}.String())
		tokens = tokens[n:]
	}
}

// extISupportCap: 005 before registration and in a batch (IRCv3
// draft/extended-isupport).
const extISupportCap = "draft/extended-isupport"

// cmdISupport is ISUPPORT: the 005 lines again, also before registration.
func (s *Server) cmdISupport(c *Client, m irc.Message) {
	if !c.caps[extISupportCap] {
		if c.registered {
			s.reply(c, irc.ErrUnknownCommand, "ISUPPORT", "Unknown command")
		} else {
			s.reply(c, irc.ErrNotRegistered, "You have not registered")
		}
		return
	}
	s.sendISupport(c)
}

func (s *Server) localUsers() int { return s.local }

// notePeakGlobal keeps the most people on the whole network at once.
func (s *Server) notePeakGlobal() {
	if n, _, _ := s.net.PeopleCounts(); n > s.maxGlobal {
		s.maxGlobal = n
	}
}

func (s *Server) lusers(c *Client) {
	total, invisible, opers := s.net.PeopleCounts() // services aren't people
	local := s.localUsers()
	unknown := len(s.clients) - local
	s.notePeakGlobal()
	links := 0 // servers linked to this one directly
	for l := range s.links.conns {
		if l.up {
			links++
		}
	}
	s.reply(c, irc.RplLuserClient, fmt.Sprintf("There are %d users and %d invisible on %d servers", total-invisible, invisible, len(s.netServers())))
	if opers > 0 {
		s.reply(c, irc.RplLuserOp, strconv.Itoa(opers), "operator(s) online")
	}
	if unknown > 0 {
		s.reply(c, irc.RplLuserUnknown, strconv.Itoa(unknown), "unknown connection(s)")
	}
	s.reply(c, irc.RplLuserChannels, strconv.Itoa(s.net.ChannelCount()), "channels formed")
	s.reply(c, irc.RplLuserMe, fmt.Sprintf("I have %d clients and %d servers", local, links))
	s.reply(c, irc.RplLocalUsers, strconv.Itoa(local), strconv.Itoa(s.maxLocal), fmt.Sprintf("Current local users %d, max %d", local, s.maxLocal))
	s.reply(c, irc.RplGlobalUsers, strconv.Itoa(total), strconv.Itoa(s.maxGlobal), fmt.Sprintf("Current global users %d, max %d", total, s.maxGlobal))
}

func (s *Server) motd(c *Client) {
	lines := s.cfg.MOTDLines()
	if len(lines) == 0 {
		s.reply(c, irc.ErrNoMotd, "MOTD File is missing")
		return
	}
	s.reply(c, irc.RplMotdStart, "- "+s.cfg.Server.Name+" Message of the Day -")
	for _, l := range lines {
		s.reply(c, irc.RplMotd, "- "+l)
	}
	s.reply(c, irc.RplEndOfMotd, "End of /MOTD command.")
}

// logMask is c as nick!ident@realhost for a services log line, with nick
// for one not registered yet ("" when that is "" too).
func (c *Client) logMask(nick string) string {
	if c.user != nil {
		return c.user.Nick + "!" + c.user.TrueIdent() + "@" + c.user.RealHost
	}
	if nick == "" {
		return ""
	}
	return nick + "!" + orStar(c.ident) + "@" + c.host
}

package server

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// Reputation: a score per IP that grows by one every five minutes while
// someone from it sits in a channel of three or more (two when they are
// logged in), like UnrealIRCd's reputation module. Servers share scores
// with REPUTATION and keep the higher one, so a score earned anywhere on
// the network counts everywhere.

const (
	repCap       = 10000
	repBumpEvery = 5 * time.Minute
	repSaveEvery = 15 * time.Minute
)

type repEntry struct {
	score int
	seen  int64 // unix seconds
	mark  uint32
}

type repState struct {
	scores    map[string]*repEntry
	round     uint32
	lastBump  time.Time
	lastSave  time.Time
	written   time.Time // last good save
	since     time.Time // gathering started
	dirty     bool
	bumpEvery time.Duration // tests: short
}

func (s *Server) repOn() bool { return s.cfg.Reputation.On() }

// loadReputation fills the scores from the database.
func (s *Server) loadReputation(now time.Time) {
	r := &s.rep
	r.scores = map[string]*repEntry{}
	r.lastBump, r.lastSave = now, now
	if r.bumpEvery == 0 {
		r.bumpEvery = repBumpEvery
	}
	if !s.repOn() {
		return
	}
	all, err := s.store.Reputations()
	if err != nil {
		s.log.Printf("services database: reputation: %v", err)
	}
	for _, e := range all {
		r.scores[e.IP] = &repEntry{score: e.Score, seen: e.LastSeen.Unix()}
	}
	r.since = s.store.ReputationSince()
	if r.since.IsZero() {
		r.since = now
		if err := s.store.SetReputationSince(now); err != nil {
			s.log.Printf("services database: reputation: %v", err)
		}
	}
}

// repScore is ip's score (0 when none).
func (s *Server) repScore(ip string) int {
	if e := s.rep.scores[ip]; e != nil {
		return e.score
	}
	return 0
}

// gathering reports whether scores have been gathered for less than d.
func (s *Server) gathering(d time.Duration, now time.Time) bool {
	return !s.repOn() || now.Sub(s.rep.since) < d
}

func (s *Server) repTick(now time.Time) {
	r := &s.rep
	if !s.repOn() {
		return
	}
	if now.Sub(r.lastBump) >= r.bumpEvery {
		r.lastBump = now
		s.repBump(now)
		s.repExpire(now)
	}
	if now.Sub(r.lastSave) >= repSaveEvery {
		s.saveReputation(now)
	}
}

// biggestChannel is how many members u's biggest channel has.
func biggestChannel(u *state.User) int {
	n := 0
	for _, ch := range u.Channels {
		n = max(n, len(ch.Members))
	}
	return n
}

// repBump gives every IP with someone chatting its points: one per IP
// per round, two when one of them is logged in.
func (s *Server) repBump(now time.Time) {
	r := &s.rep
	r.round += 2
	plain, loggedIn := r.round, r.round+1
	need := s.cfg.Reputation.Members()
	for _, u := range s.net.Users() {
		if u.Service || u.IP == "" || u.IP == "0" {
			continue
		}
		if need > 0 && biggestChannel(u) < need {
			continue
		}
		e := r.scores[u.IP]
		if e == nil {
			e = &repEntry{}
			r.scores[u.IP] = e
		}
		switch {
		case e.mark != plain && e.mark != loggedIn:
			e.mark = plain
			if e.score < repCap {
				e.score++
				if u.Account != "" && e.score < repCap {
					e.score++
					e.mark = loggedIn
				}
			}
		case e.mark == plain && u.Account != "" && e.score < repCap:
			e.score++
			e.mark = loggedIn
		}
		e.seen = now.Unix()
		r.dirty = true
	}
}

// repExpire forgets IPs not seen for a while: low scores sooner.
func (s *Server) repExpire(now time.Time) {
	for ip, e := range s.rep.scores {
		age := now.Unix() - e.seen
		if (e.score <= 2 && age > 3600) || (e.score <= 6 && age > 7*86400) ||
			(e.score <= 12 && age > 30*86400) || age > 90*86400 {
			delete(s.rep.scores, ip)
			s.rep.dirty = true
		}
	}
}

func (s *Server) saveReputation(now time.Time) {
	r := &s.rep
	r.lastSave = now
	if !r.dirty || !s.repOn() {
		return
	}
	all := make([]store.Reputation, 0, len(r.scores))
	for ip, e := range r.scores {
		all = append(all, store.Reputation{IP: ip, Score: e.score, LastSeen: time.Unix(e.seen, 0)})
	}
	if err := s.store.SaveReputations(all); err != nil {
		s.log.Printf("services database: reputation: %v", err)
		return
	}
	r.dirty = false
	r.written = now
}

// repSet changes ip's score and puts its people in the right groups.
func (s *Server) repSet(ip string, score int, now time.Time) {
	e := s.rep.scores[ip]
	if e == nil {
		e = &repEntry{seen: now.Unix()}
		s.rep.scores[ip] = e
	}
	e.score = score
	s.rep.dirty = true
	for _, u := range s.net.Users() {
		if u.IP == ip {
			s.refreshGroups(u)
		}
	}
}

// repAnnounce tells the other servers our score for someone connecting.
func (s *Server) repAnnounce(ip string) {
	if !s.repOn() || ip == "" {
		return
	}
	s.linkBroadcast(nil, ":"+s.cfg.Server.SID+" REPUTATION "+ip+" "+strconv.Itoa(s.repScore(ip)))
}

// remoteReputation is ":server REPUTATION <ip> <score>" from a link; a
// "*" first means "don't answer", one last too means "set it, even
// lower" (an oper changed it).
func (s *Server) remoteReputation(l *linkConn, m irc.Message) {
	if len(m.Params) < 2 || m.Params[1] == "" || !s.repOn() {
		return
	}
	ip, raw := m.Params[0], m.Params[1]
	if net.ParseIP(ip) == nil {
		return
	}
	reply, forced := true, false
	if strings.HasPrefix(raw, "*") {
		reply = false
		raw = raw[1:]
		if strings.HasSuffix(raw, "*") && raw != "" {
			forced = true
			raw = strings.TrimSuffix(raw, "*")
		}
	}
	score, err := strconv.Atoi(raw)
	if err != nil {
		return
	}
	score = min(max(score, 0), repCap)
	now := time.Now()
	e := s.rep.scores[ip]
	if reply && e != nil && e.score > score+1 {
		l.send(":" + s.cfg.Server.SID + " REPUTATION " + ip + " *" + strconv.Itoa(e.score))
		score = e.score
	}
	switch {
	case e != nil && score > e.score, e != nil && forced && score != e.score:
		s.repSet(ip, score, now)
	case e == nil && score > 0:
		s.repSet(ip, score, now)
	}
	out := strconv.Itoa(score)
	if !reply {
		out = "*" + out
	}
	if forced {
		out += "*"
	}
	src := m.Source
	if src == "" {
		src = l.peer.SID
	}
	s.linkBroadcast(l, ":"+src+" REPUTATION "+ip+" "+out)
}

// cmdReputation is the oper REPUTATION command (UnrealIRCd's): no
// argument for the numbers, a nick or IP for one score (and a new value
// to set it), #channel for its people, <N for everyone below N.
func (s *Server) cmdReputation(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'h') {
		return
	}
	note := func(f string, a ...any) { s.notice(c, fmt.Sprintf(f, a...)) }
	if !s.repOn() {
		note("Reputation is off on this server ([reputation] enabled = false).")
		return
	}
	now := time.Now()
	if len(m.Params) == 0 || m.Params[0] == "" {
		r := &s.rep
		note("Reputation module statistics:")
		note("Recording for: %d seconds (since unixtime %d)", int64(now.Sub(r.since)/time.Second), r.since.Unix())
		if r.written.IsZero() {
			note("Last successful db write: never")
		} else {
			note("Last successful db write: %d seconds ago (unixtime %d)", int64(now.Sub(r.written)/time.Second), r.written.Unix())
		}
		note("Current number of records (IP's): %d", len(r.scores))
		note("-")
		note("Available commands:")
		note("/REPUTATION <nick>          Show reputation info about nick name")
		note("/REPUTATION <nick> <value>  Adjust the reputation score of the IP address of nick to <value>")
		note("/REPUTATION <ip>            Show reputation info about IP address")
		note("/REPUTATION <ip> <value>    Adjust the reputation score of the IP address to <value>")
		note("/REPUTATION <channel>       List users in channel along with their reputation score")
		note("/REPUTATION <NN             List users with reputation score below value NN")
		return
	}
	arg := m.Params[0]
	var ip string
	switch {
	case strings.ContainsAny(arg, ".:"):
		if net.ParseIP(arg) == nil {
			note("REPUTATION: %s is not an IP address", arg)
			return
		}
		ip = arg
	case irc.IsChannel(arg):
		ch := s.net.Channel(arg)
		if ch == nil {
			s.reply(c, irc.ErrNoSuchChannel, arg, "No such channel")
			return
		}
		note("Users and reputation scores for %s:", ch.Name)
		for _, mem := range ch.SortedMembers() {
			if !mem.User.Service {
				note("%s!%s@%s [%s] score: %d", mem.User.Nick, mem.User.Ident, mem.User.RealHost, mem.User.IP, s.repScore(mem.User.IP))
			}
		}
		note("End of list.")
		return
	case strings.HasPrefix(arg, "<"):
		below, err := strconv.Atoi(arg[1:])
		if err != nil || below < 1 {
			note("REPUTATION: Invalid search value specified. Use for example '/REPUTATION <5' to search on less-than-five")
			return
		}
		users := s.net.Users()
		sort.Slice(users, func(i, j int) bool { return irc.Fold(users[i].Nick) < irc.Fold(users[j].Nick) })
		note("Users and reputation scores <%d:", below)
		for _, u := range users {
			if !u.Service && s.repScore(u.IP) < below {
				note("%s!%s@%s [%s] score: %d", u.Nick, u.Ident, u.RealHost, u.IP, s.repScore(u.IP))
			}
		}
		note("End of list.")
		return
	default:
		u := s.net.UserByNick(arg)
		if u == nil {
			s.reply(c, irc.ErrNoSuchNick, arg, "No such nick/channel")
			return
		}
		if u.Service || u.IP == "" {
			note("No IP address information available for user '%s'.", arg)
			return
		}
		ip = u.IP
	}
	setting := len(m.Params) > 1 && m.Params[1] != ""
	if setting && !s.needFlag(c, nil, 'g') {
		return
	}
	e := s.rep.scores[ip]
	if e == nil {
		note("No reputation record found for IP %s", ip)
		return
	}
	if setting {
		v, err := strconv.Atoi(m.Params[1])
		if err != nil {
			note("REPUTATION: the new score must be a number from 0 to %d", repCap)
			return
		}
		v = min(max(v, 0), repCap)
		s.repSet(ip, v, now)
		s.linkBroadcast(nil, ":"+s.cfg.Server.SID+" REPUTATION "+ip+" *"+strconv.Itoa(v)+"*")
		note("Reputation of IP %s set to %d", ip, v)
		return
	}
	note("****************************************************")
	note("Reputation record for IP %s:", ip)
	note("    Score: %d", e.score)
	note("Last seen: %d seconds ago (unixtime: %d)", now.Unix()-e.seen, e.seen)
	note("****************************************************")
}

package server

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/passwd"
)

// The JSON-RPC admin API ([rpc]): JSON-RPC 2.0 with UnrealIRCd's method
// names, so tools written for UnrealIRCd's API work here. Three ways in:
//   - HTTPS: POST /api with HTTP Basic auth, one call per request;
//   - WebSocket on the same address and path, for many calls and for the
//     live log (log.subscribe);
//   - a local socket file, one JSON object per line, no password.
//
// Every call runs on the loop, like a command from a client.

const (
	rpcMaxBody    = 1 << 20
	rpcHTTPWait   = 30 * time.Second
	rpcFailWindow = time.Minute
	rpcFailMax    = 5
	rpcQueue      = 256 // lines waiting for a slow reader of the live log
)

// JSON-RPC error codes: the standard ones and UnrealIRCd's.
const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcNoMethod       = -32601
	rpcInvalidParams  = -32602
	rpcInternal       = -32603
	rpcDenied         = -32000
	rpcNotFound       = -1000
	rpcExists         = -1001
	rpcInvalidName    = -1002
	rpcRefused        = -1005
)

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func rpcErr(code int, format string, a ...any) *rpcError {
	return &rpcError{Code: code, Message: fmt.Sprintf(format, a...)}
}

// rpcConn is one caller: an HTTPS request, a WebSocket or a socket
// connection.
type rpcConn struct {
	name   string         // the [[rpc.user]], or "local" on the socket file
	user   config.RPCUser // rights (all on the socket file)
	issuer string         // rpc.set_issuer: who is behind the tool
	out    chan []byte    // lines to write (streams only; nil for one HTTPS call)
	stop   chan struct{}  // closed when a stream ends (streams only)
	// The live log (on the loop).
	logSources []string
	// rpc.add_timer: each timer's stop channel by timer_id (on the loop).
	timers map[string]chan struct{}
}

// by names the caller for bans, notices and the log.
func (rc *rpcConn) by() string {
	if rc.issuer != "" {
		return rc.issuer
	}
	return rc.name
}

// rpcState is what the API keeps besides the loop's own data.
type rpcState struct {
	ln, sock net.Listener
	sockPath string

	mu     sync.Mutex
	conns  map[net.Conn]bool
	okPass map[string][32]byte    // name + stored hash -> SHA-256 of the password that matched
	fails  map[string][]time.Time // wrong passwords by IP
	hashes chan struct{}          // at most two password checks at once

	subs   map[*rpcConn]bool // log.subscribe (on the loop)
	recent []rpcLogEvent     // the last lines, for log.list (on the loop)
}

// openRPC opens the API's address and socket file.
func (s *Server) openRPC() error {
	r := &s.rpc
	cfg := s.cfg.RPC
	if cfg.Listen == "" && cfg.Socket == "" {
		return nil // off: nothing is kept for it either
	}
	r.conns, r.okPass, r.fails = map[net.Conn]bool{}, map[string][32]byte{}, map[string][]time.Time{}
	r.hashes = make(chan struct{}, 2)
	r.subs = map[*rpcConn]bool{}
	if cfg.Listen != "" {
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return fmt.Errorf("rpc: listen on %s: %w", cfg.Listen, err)
		}
		r.ln = ln
	}
	if cfg.Socket != "" {
		if _, err := os.Stat(cfg.Socket); err == nil {
			if c, err := net.DialTimeout("unix", cfg.Socket, time.Second); err == nil {
				c.Close()
				return fmt.Errorf("rpc socket %s: another server is answering there", cfg.Socket)
			}
			os.Remove(cfg.Socket)
		}
		if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o750); err != nil {
			return err
		}
		ln, err := net.Listen("unix", cfg.Socket)
		if err != nil {
			return fmt.Errorf("rpc socket %s: %w", cfg.Socket, err)
		}
		os.Chmod(cfg.Socket, 0o660) // the beeircd user and its admin group
		r.sock, r.sockPath = ln, cfg.Socket
	}
	return nil
}

// RPCAddr is where the API answers over HTTPS, nil when it is off.
func (s *Server) RPCAddr() net.Addr {
	if s.rpc.ln == nil {
		return nil
	}
	return s.rpc.ln.Addr()
}

func (s *Server) startRPC() {
	if ln := s.rpc.ln; ln != nil {
		s.wg.Add(1)
		go s.rpcAccept(ln, s.tlsConf, s.rpcHTTP)
	}
	if ln := s.rpc.sock; ln != nil {
		s.wg.Add(1)
		go s.rpcAccept(ln, nil, func(conn net.Conn) {
			s.rpcStream(conn, &rpcConn{name: "local"}, "\n")
		})
	}
}

func (s *Server) closeRPC() {
	r := &s.rpc
	if r.ln != nil {
		r.ln.Close()
	}
	if r.sock != nil {
		r.sock.Close()
		os.Remove(r.sockPath)
	}
	r.mu.Lock()
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
}

func (s *Server) rpcAccept(ln net.Listener, tlsConf *tls.Config, serve func(net.Conn)) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if tlsConf != nil {
			conn = tls.Server(conn, tlsConf)
		}
		r := &s.rpc
		r.mu.Lock()
		r.conns[conn] = true
		r.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				r.mu.Lock()
				delete(r.conns, conn)
				r.mu.Unlock()
				conn.Close()
			}()
			serve(conn)
		}()
	}
}

// ---- HTTPS and WebSocket ----

func rpcHTTPAnswer(conn net.Conn, code int, ctype string, body []byte, extra string) {
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%s\r\n", code, http.StatusText(code), ctype, len(body), extra)
	conn.Write(body)
}

// rpcHTTP serves one HTTPS connection: POST /api calls, or an upgrade to
// a WebSocket.
func (s *Server) rpcHTTP(conn net.Conn) {
	// One request (its headers and body) is never bigger than this.
	capped := &cappedReader{r: conn}
	r := bufio.NewReaderSize(capped, 8192)
	ip := net.ParseIP(remoteIP(conn))
	for {
		capped.left = rpcMaxBody + 64<<10
		conn.SetDeadline(time.Now().Add(rpcHTTPWait))
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		text := func(code int, msg, extra string) {
			io.Copy(io.Discard, io.LimitReader(req.Body, rpcMaxBody))
			rpcHTTPAnswer(conn, code, "text/plain", []byte(msg+"\n"), extra)
		}
		// The WebSocket also opens at / : unrealircd-webpanel and the
		// UnrealIRCd RPC libraries connect to wss://host:port.
		upgrade := headerHas(req.Header, "Upgrade", "websocket")
		if req.URL.Path != "/api" && !(upgrade && req.URL.Path == "/") {
			text(http.StatusNotFound, "The API is at /api.", "Connection: close\r\n")
			return
		}
		name, pass, ok := req.BasicAuth()
		rc, why := (*rpcConn)(nil), "Sign in with the name and password of an [[rpc.user]] block."
		if ok {
			rc, why = s.rpcLogin(name, pass, ip)
		}
		if rc == nil {
			code := http.StatusUnauthorized
			if strings.HasPrefix(why, "Too many") {
				code = http.StatusTooManyRequests
			}
			text(code, why, "WWW-Authenticate: Basic realm=\"BeeIRCd RPC\"\r\nConnection: close\r\n")
			return
		}
		if upgrade {
			key := req.Header.Get("Sec-WebSocket-Key")
			if k, err := base64.StdEncoding.DecodeString(key); req.Method != http.MethodGet || err != nil || len(k) != 16 ||
				req.Header.Get("Sec-WebSocket-Version") != "13" {
				text(http.StatusBadRequest, "Bad WebSocket request.", "Connection: close\r\n")
				return
			}
			sum := sha1.Sum([]byte(key + wsGUID))
			fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
				base64.StdEncoding.EncodeToString(sum[:]))
			conn.SetDeadline(time.Time{})
			capped.left = 1 << 62 // a stream: each message has its own limit
			s.rpcStream(&wsConn{Conn: conn, r: r, text: true, secure: true}, rc, "\r\n")
			return
		}
		if req.Method != http.MethodPost {
			text(http.StatusMethodNotAllowed, "POST a JSON-RPC request to /api.", "Allow: POST\r\nConnection: close\r\n")
			return
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, rpcMaxBody+1))
		if err != nil || len(body) > rpcMaxBody {
			text(http.StatusRequestEntityTooLarge, "The request is too big.", "Connection: close\r\n")
			return
		}
		extra := ""
		if req.Close {
			extra = "Connection: close\r\n"
		}
		rpcHTTPAnswer(conn, http.StatusOK, "application/json", s.rpcHandle(rc, body), extra)
		if req.Close {
			return
		}
	}
}

// cappedReader reads at most left bytes, then fails.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooLong
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// rpcLogin checks an [[rpc.user]] name and password from ip. why says why
// not, for the caller.
func (s *Server) rpcLogin(name, pass string, ip net.IP) (rc *rpcConn, why string) {
	r := &s.rpc
	const wrong = "Wrong name or password."
	now := time.Now()
	key := ip.String()
	r.mu.Lock()
	recent := r.fails[key][:0]
	for _, t := range r.fails[key] {
		if now.Sub(t) < rpcFailWindow {
			recent = append(recent, t)
		}
	}
	r.fails[key] = recent
	locked := len(recent) >= rpcFailMax
	r.mu.Unlock()
	if locked {
		return nil, "Too many wrong passwords. Try again in a minute."
	}
	// One answer and one count for every refusal, so a caller can't tell
	// which names exist; only the opers are told the reason.
	fail := func(note func()) (*rpcConn, string) {
		r.mu.Lock()
		if len(r.fails) > 10000 {
			clear(r.fails)
		}
		r.fails[key] = append(r.fails[key], now)
		r.mu.Unlock()
		s.post(note)
		return nil, wrong
	}
	wrongPass := func() { s.sno('a', "RPC: wrong name or password for '%s' from %s", name, key) }
	var u config.RPCUser
	found := false
	if !s.onLoop(func() {
		for _, x := range s.cfg.RPC.Users {
			if strings.EqualFold(x.Name, name) {
				u, found = x, true
			}
		}
	}) {
		return nil, "The server is stopping."
	}
	if !found || ip == nil {
		return fail(wrongPass)
	}
	if !u.From(ip) {
		return fail(func() {
			s.snoticeEvery("rpc-address:"+u.Name, time.Minute, 'a', "RPC: '%s' may not call from %s (see ips in its [[rpc.user]] block)", u.Name, key)
		})
	}
	sum := sha256.Sum256([]byte(pass))
	cacheKey := u.Name + "\x00" + u.Password
	r.mu.Lock()
	known, have := r.okPass[cacheKey]
	r.mu.Unlock()
	if have {
		if subtle.ConstantTimeCompare(known[:], sum[:]) != 1 {
			return fail(wrongPass)
		}
		return &rpcConn{name: u.Name, user: u}, ""
	}
	// The hash is slow on purpose: never more than two at once.
	select {
	case r.hashes <- struct{}{}:
	case <-s.done:
		return nil, "The server is stopping."
	}
	ok := passwd.Check(pass, u.Password)
	<-r.hashes
	if !ok {
		return fail(wrongPass)
	}
	r.mu.Lock()
	if len(r.okPass) > 100 {
		clear(r.okPass)
	}
	r.okPass[cacheKey] = sum
	r.mu.Unlock()
	return &rpcConn{name: u.Name, user: u}, ""
}

// ---- streams: WebSocket and the socket file ----

// rpcStream reads one JSON-RPC request per line from conn and writes the
// answers, and log lines when subscribed, each ended with eol.
func (s *Server) rpcStream(conn net.Conn, rc *rpcConn, eol string) {
	rc.out = make(chan []byte, rpcQueue)
	stop := make(chan struct{})
	rc.stop = stop // ends the writer below and every rpc.add_timer timer
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			select {
			case line := <-rc.out:
				conn.SetWriteDeadline(time.Now().Add(rpcHTTPWait))
				if _, err := conn.Write(append(line, eol...)); err != nil {
					conn.Close()
					return
				}
			case <-stop:
				return
			case <-s.done:
				return
			}
		}
	}()
	defer func() {
		close(stop)
		s.onLoop(func() { delete(s.rpc.subs, rc) })
	}()
	r := bufio.NewReaderSize(conn, 65536)
	for {
		line, err := readLimited(r, rpcMaxBody)
		if err != nil {
			return
		}
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		select {
		case rc.out <- s.rpcHandle(rc, line):
		case <-s.done:
			return
		}
	}
}

// readLimited reads one line of at most max bytes.
func readLimited(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > max {
			return nil, errTooLong
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

// ---- one call ----

type rpcRequest struct {
	Version string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	ID      json.RawMessage `json:"id"`
}

type rpcResponse struct {
	Version string          `json:"jsonrpc"`
	Method  string          `json:"method,omitempty"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// rpcHandle runs one request and returns the answer as JSON.
func (s *Server) rpcHandle(rc *rpcConn, body []byte) []byte {
	var req rpcRequest
	resp := rpcResponse{Version: "2.0", ID: json.RawMessage("null")}
	answer := func() []byte {
		out, err := json.Marshal(resp)
		if err != nil {
			out, _ = json.Marshal(rpcResponse{Version: "2.0", Method: resp.Method, ID: resp.ID, Error: rpcErr(rpcInternal, "the answer could not be written")})
		}
		return out
	}
	if err := json.Unmarshal(body, &req); err != nil {
		resp.Error = rpcErr(rpcParseError, "Unparsable JSON data")
		return answer()
	}
	if len(req.ID) > 0 && len(req.ID) <= 128 {
		resp.ID = req.ID
	}
	resp.Method = req.Method
	params := bytes.TrimSpace(req.Params)
	switch {
	case req.Version != "2.0" || req.Method == "" || len(req.ID) == 0 || len(req.ID) > 128:
		resp.Method = ""
		resp.Error = rpcErr(rpcInvalidRequest, "Not a JSON-RPC 2.0 request with a method and an id")
		return answer()
	case !rpcNoParams(params) && params[0] != '{':
		resp.Error = rpcErr(rpcInvalidParams, "params must be an object")
		return answer()
	}
	m, ok := rpcMethods[req.Method]
	switch {
	case !ok:
		resp.Error = rpcErr(rpcNoMethod, "Unsupported method")
		return answer()
	case rc.name != "local" && !strings.HasPrefix(req.Method, "rpc.") && !rc.user.Allows(req.Method):
		resp.Error = rpcErr(rpcDenied, "API call denied: %s may not call %s", rc.name, req.Method)
		return answer()
	}
	if rpcNoParams(params) {
		params = []byte("{}")
	}
	if !s.onLoop(func() {
		if m.changes {
			s.sno('a', "RPC %s: %s %s", rc.by(), req.Method, irc.Truncate(string(params), 300))
		}
		resp.Result, resp.Error = m.run(s, rc, params)
		if resp.Error == nil && resp.Result == nil {
			resp.Result = true
		}
	}) {
		resp.Error = rpcErr(rpcInternal, "the server is stopping")
	}
	return answer()
}

// rpcNoParams tells if a call came without params: none, null, or an empty
// array, which is what PHP's json_encode makes of an empty params list
// (unrealircd-webpanel sends server_ban_exception.list that way).
func rpcNoParams(params []byte) bool {
	if len(params) == 0 || bytes.Equal(params, []byte("null")) {
		return true
	}
	n := len(params)
	return n >= 2 && params[0] == '[' && params[n-1] == ']' && len(bytes.TrimSpace(params[1:n-1])) == 0
}

// rpcParams reads the params object into v.
func rpcParams(params json.RawMessage, v any) *rpcError {
	if err := json.Unmarshal(params, v); err != nil {
		return rpcErr(rpcInvalidParams, "Invalid parameters: %v", err)
	}
	return nil
}

// ---- the live log ----

// rpcLogEvent is one log line as the API gives it (UnrealIRCd's fields).
type rpcLogEvent struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Subsystem string `json:"subsystem"`
	EventID   string `json:"event_id"`
	LogSource string `json:"log_source"`
	Msg       string `json:"msg"`
}

const rpcRecentLog = 500

// rpcLog hands a server notice to the API: kept for log.list and sent to
// everyone who subscribed; subsystem "link" files a link notice there. On
// the loop.
func (s *Server) rpcLog(text, subsystem string) {
	r := &s.rpc
	if r.subs == nil {
		return // the API is off
	}
	ev := rpcLogEvent{Timestamp: rpcTime(time.Now()), Level: "info", Subsystem: "server", EventID: "NOTICE", LogSource: s.cfg.Server.Name, Msg: text}
	switch {
	case subsystem == "link":
		ev.Subsystem, ev.EventID = "link", "LINK"
	case subsystem == "connect":
		ev.Subsystem, ev.EventID = "connect", "LOCAL_CLIENT_CONNECT"
	case subsystem == "quit":
		ev.Subsystem, ev.EventID = "connect", "LOCAL_CLIENT_DISCONNECT"
	case strings.HasPrefix(text, "Link "):
		ev.Subsystem, ev.EventID = "link", "LINK"
	case strings.HasPrefix(text, "RPC"):
		ev.Subsystem, ev.EventID = "rpc", "RPC_CALL"
	case strings.Contains(text, "is now a server operator of type"), strings.Contains(text, " oper account because "):
		ev.Subsystem, ev.EventID = "oper", "OPER"
	}
	r.recent = append(r.recent, ev)
	if len(r.recent) > rpcRecentLog {
		r.recent = append(r.recent[:0], r.recent[len(r.recent)-rpcRecentLog:]...)
	}
	for rc := range r.subs {
		if !rpcLogWanted(rc.logSources, ev) {
			continue
		}
		line, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "log.event", "params": ev})
		if err != nil {
			continue
		}
		select {
		case rc.out <- line:
		default: // a reader that doesn't keep up misses lines, the server never waits
		}
	}
}

// rpcLogWanted applies UnrealIRCd's source list: "all", a subsystem or an
// event id; "!name" leaves one out.
func rpcLogWanted(sources []string, ev rpcLogEvent) bool {
	want := len(sources) == 0
	for _, src := range sources {
		neg := strings.HasPrefix(src, "!")
		src = strings.TrimPrefix(src, "!")
		if src == "all" || strings.EqualFold(src, ev.Subsystem) || strings.EqualFold(src, ev.EventID) || strings.EqualFold(src, ev.Level) {
			if neg {
				return false
			}
			want = true
		}
	}
	return want
}

// rpcTime is a time the way UnrealIRCd's API writes it.
func rpcTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/spamfilter"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/version"
)

// The API's methods, with UnrealIRCd's names, parameters and answers.
// Each runs on the loop.

type rpcMethod struct {
	changes bool // changes something: opers with +s see the call
	run     func(s *Server, rc *rpcConn, params json.RawMessage) (any, *rpcError)
}

var rpcMethods map[string]rpcMethod

func init() {
	read := func(f func(*Server, *rpcConn, json.RawMessage) (any, *rpcError)) rpcMethod {
		return rpcMethod{false, f}
	}
	change := func(f func(*Server, *rpcConn, json.RawMessage) (any, *rpcError)) rpcMethod { return rpcMethod{true, f} }
	rpcMethods = map[string]rpcMethod{
		"rpc.info":       read((*Server).rpcInfo),
		"rpc.set_issuer": read((*Server).rpcSetIssuer),
		"rpc.add_timer":  read((*Server).rpcAddTimer),
		"rpc.del_timer":  read((*Server).rpcDelTimer),
		"stats.get":      read((*Server).rpcStats),

		"user.list":         read((*Server).rpcUserList),
		"user.get":          read((*Server).rpcUserGet),
		"user.set_nick":     change((*Server).rpcUserSetNick),
		"user.set_username": change((*Server).rpcUserSetUsername),
		"user.set_realname": change((*Server).rpcUserSetRealname),
		"user.set_vhost":    change((*Server).rpcUserSetVhost),
		"user.set_mode":     change((*Server).rpcUserSetMode),
		"user.join":         change((*Server).rpcUserJoin),
		"user.part":         change((*Server).rpcUserPart),
		"user.kill":         change((*Server).rpcUserKill),
		"user.quit":         change((*Server).rpcUserQuit),

		"channel.list":      read((*Server).rpcChannelList),
		"channel.get":       read((*Server).rpcChannelGet),
		"channel.set_mode":  change((*Server).rpcChannelSetMode),
		"channel.set_topic": change((*Server).rpcChannelSetTopic),
		"channel.kick":      change((*Server).rpcChannelKick),

		"server.list":        read((*Server).rpcServerList),
		"server.get":         read((*Server).rpcServerGet),
		"server.rehash":      change((*Server).rpcServerRehash),
		"server.disconnect":  change((*Server).rpcServerDisconnect),
		"server.module_list": read((*Server).rpcModuleList),

		"server_ban.list": read((*Server).rpcBanList),
		"server_ban.get":  read((*Server).rpcBanGet),
		"server_ban.add":  change((*Server).rpcBanAdd),
		"server_ban.del":  change((*Server).rpcBanDel),

		"server_ban_exception.list": read((*Server).rpcExceptList),
		"server_ban_exception.get":  read((*Server).rpcExceptGet),
		"server_ban_exception.add":  change((*Server).rpcExceptAdd),
		"server_ban_exception.del":  change((*Server).rpcExceptDel),

		"name_ban.list": read((*Server).rpcNameBanList),
		"name_ban.get":  read((*Server).rpcNameBanGet),
		"name_ban.add":  change((*Server).rpcNameBanAdd),
		"name_ban.del":  change((*Server).rpcNameBanDel),

		"spamfilter.list": read((*Server).rpcSpamList),
		"spamfilter.get":  read((*Server).rpcSpamGet),
		"spamfilter.add":  change((*Server).rpcSpamAdd),
		"spamfilter.del":  change((*Server).rpcSpamDel),

		"whowas.get": read((*Server).rpcWhowas),

		"log.subscribe":   read((*Server).rpcLogSubscribe),
		"log.unsubscribe": read((*Server).rpcLogUnsubscribe),
		"log.list":        read((*Server).rpcLogList),
	}
}

type obj = map[string]any

// ---- rpc.* and stats.* ----

func (s *Server) rpcInfo(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	methods := obj{}
	for name := range rpcMethods {
		group, _, _ := strings.Cut(name, ".")
		methods[name] = obj{"name": name, "module": "rpc/" + group, "version": version.Version}
	}
	return obj{"methods": methods}, nil
}

func (s *Server) rpcSetIssuer(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name string `json:"name"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if p.Name == "" || len(p.Name) > 32 || strings.ContainsAny(p.Name, " \t\r\n:,!@") {
		return nil, rpcErr(rpcInvalidName, "The issuer is a name of at most 32 characters without spaces")
	}
	rc.issuer = p.Name
	return true, nil
}

const (
	rpcTimerMin = 250 * time.Millisecond // UnrealIRCd's lowest every_msec
	rpcTimerMax = 32                     // timers on one connection
)

// rpcAddTimer is UnrealIRCd's rpc.add_timer: run request every every_msec
// on this connection and send each answer (with the request's id), until
// rpc.del_timer or the connection ends. unrealircd-webpanel uses it for its
// live pages; without it, the panel asks again itself.
func (s *Server) rpcAddTimer(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		TimerID   string          `json:"timer_id"`
		EveryMsec *int64          `json:"every_msec"`
		Request   json.RawMessage `json:"request"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if rc.out == nil {
		return nil, rpcErr(rpcInvalidRequest, "Timers need a connection that stays open: a WebSocket or the socket file")
	}
	switch {
	case p.TimerID == "":
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'timer_id'")
	case len(p.TimerID) > 64:
		return nil, rpcErr(rpcInvalidParams, "The timer_id is at most 64 characters")
	case p.EveryMsec == nil:
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'every_msec'")
	case time.Duration(*p.EveryMsec)*time.Millisecond < rpcTimerMin:
		return nil, rpcErr(rpcInvalidParams, "every_msec must be %d or more", rpcTimerMin.Milliseconds())
	case len(p.Request) == 0 || bytes.Equal(p.Request, []byte("null")):
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'request'")
	}
	var req rpcRequest
	if err := json.Unmarshal(p.Request, &req); err != nil || req.Version != "2.0" || req.Method == "" || len(req.ID) == 0 {
		return nil, rpcErr(rpcInvalidParams, "The request must be a JSON-RPC 2.0 request with a method and an id")
	}
	if _, ok := rpcMethods[req.Method]; !ok {
		return nil, rpcErr(rpcInvalidParams, "The request calls %s, which does not exist", req.Method)
	}
	if req.Method == "rpc.add_timer" || req.Method == "rpc.del_timer" {
		return nil, rpcErr(rpcInvalidParams, "A timer cannot add or remove timers")
	}
	if _, ok := rc.timers[p.TimerID]; ok {
		return nil, rpcErr(rpcExists, "A timer named %s is running already", p.TimerID)
	}
	if len(rc.timers) >= rpcTimerMax {
		return nil, rpcErr(rpcRefused, "At most %d timers on one connection", rpcTimerMax)
	}
	var body bytes.Buffer
	if err := json.Compact(&body, p.Request); err != nil {
		return nil, rpcErr(rpcInvalidParams, "The request is not valid JSON")
	}
	if rc.timers == nil {
		rc.timers = map[string]chan struct{}{}
	}
	cancel := make(chan struct{})
	rc.timers[p.TimerID] = cancel
	s.wg.Add(1)
	go s.rpcTimer(rc, time.Duration(*p.EveryMsec)*time.Millisecond, body.Bytes(), cancel)
	return true, nil
}

// rpcTimer runs one rpc.add_timer timer. Not on the loop: rpcHandle goes
// there itself. When the tool is not reading, a run is skipped rather than
// piling up.
func (s *Server) rpcTimer(rc *rpcConn, every time.Duration, req []byte, cancel chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-cancel:
			return
		case <-rc.stop:
			return
		case <-s.done:
			return
		}
		answer := s.rpcHandle(rc, req)
		select {
		case <-cancel:
			return // deleted while it ran: rpc.del_timer said no more
		default:
		}
		select {
		case rc.out <- answer:
		default:
		}
	}
}

func (s *Server) rpcDelTimer(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		TimerID string `json:"timer_id"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if p.TimerID == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'timer_id'")
	}
	cancel, ok := rc.timers[p.TimerID]
	if !ok {
		return nil, rpcErr(rpcNotFound, "There is no timer named %s", p.TimerID)
	}
	close(cancel)
	delete(rc.timers, p.TimerID)
	return true, nil
}

func (s *Server) rpcStats(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	total, _, opers := s.net.PeopleCounts()
	bots := 0
	countries := map[string]int{}
	for _, u := range s.net.Users() {
		switch {
		case u.Service:
			bots++
		case u.Country != "":
			countries[u.Country]++
		}
	}
	var top []obj
	for cc, n := range countries {
		top = append(top, obj{"country": cc, "count": n})
	}
	sort.Slice(top, func(i, k int) bool {
		if top[i]["count"].(int) != top[k]["count"].(int) {
			return top[i]["count"].(int) > top[k]["count"].(int)
		}
		return top[i]["country"].(string) < top[k]["country"].(string)
	})
	if len(top) > 20 {
		top = top[:20]
	}
	counts := s.svc.BanCounts()
	bans := counts[store.BanAkill] + counts[store.BanZline] + counts[store.BanShun] + len(s.svc.Klines())
	spam := len(s.svc.SpamFilters())
	return obj{
		"server":     obj{"total": len(s.netServers()), "ulined": boolInt(s.hasServices())},
		"user":       obj{"total": total + bots, "ulined": bots, "oper": opers, "record": s.maxGlobal, "countries": top},
		"channel":    obj{"total": len(s.net.Channels())},
		"server_ban": obj{"total": bans + spam + counts[store.BanEline], "server_ban": bans, "spamfilter": spam, "name_ban": len(s.rpcNameBans()), "server_ban_exception": counts[store.BanEline]},
	}, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Server) hasServices() bool {
	_, ok := s.servicesInfo()
	return ok
}

// ---- user.* ----

// rpcUser is u as UnrealIRCd's API shows a client; full adds the channels.
func (s *Server) rpcUser(u *state.User, full bool) obj {
	o := obj{
		"name":            u.Nick,
		"id":              u.UID,
		"hostname":        u.RealHost,
		"ip":              u.IP,
		"details":         u.Nick + "!" + u.TrueIdent() + "@" + u.RealHost,
		"connected_since": rpcTime(u.SignOn),
	}
	usr := obj{
		"username":   u.Ident,
		"realname":   u.Realname,
		"servername": u.Server,
		"modes":      strings.TrimPrefix(u.ModeString(), "+"),
	}
	if u.Host != u.RealHost {
		usr["vhost"] = u.Host
	}
	// Always there, as on UnrealIRCd: unrealircd-webpanel's kickban bans
	// *!*@cloakedhost, which without it would be *!*@* (everyone).
	usr["cloakedhost"] = s.userCloak(u)
	if usr["cloakedhost"] == "" {
		usr["cloakedhost"] = u.Host
	}
	if u.Account != "" {
		usr["account"] = u.Account
	}
	if u.Away != "" {
		usr["away_reason"] = u.Away
	}
	// Always there, as on UnrealIRCd (unrealircd-webpanel's Users page
	// needs it); services and people with no known address have 0.
	usr["reputation"] = 0
	if u.Service || u.Modes['S'] {
		// Services bots have +S on UnrealIRCd: the web panel's badge.
		if m := usr["modes"].(string); !strings.Contains(m, "S") {
			usr["modes"] = m + "S"
		}
	} else if u.IP != "" && s.repOn() {
		usr["reputation"] = s.repScore(u.IP)
	}
	if len(u.Groups) > 0 {
		usr["security-groups"] = u.Groups
	}
	if u.Modes['o'] {
		class, login := u.OperClass, u.OperName
		if tc := s.clientOf(u); tc != nil {
			class = tc.operClass
		}
		usr["operlogin"], usr["operclass"] = login, class
	}
	if tc := s.clientOf(u); tc != nil {
		o["server_port"] = tc.port
		o["idle_since"] = rpcTime(tc.lastMsg)
	}
	if full {
		chans := []obj{}
		for _, ch := range u.Channels {
			if mem := ch.Member(u); mem != nil {
				chans = append(chans, obj{"name": ch.Name, "level": rankLetters(mem.Ranks)})
			}
		}
		sort.Slice(chans, func(i, k int) bool { return chans[i]["name"].(string) < chans[k]["name"].(string) })
		usr["channels"] = chans
	}
	o["user"] = usr
	if u.TLS {
		t := obj{}
		if u.CertFP != "" {
			t["certfp"] = u.CertFP
		}
		o["tls"] = t
	}
	if u.Country != "" || u.ASN != 0 {
		g := obj{}
		if u.Country != "" {
			g["country_code"] = u.Country
		}
		if u.ASN != 0 {
			g["asn"], g["asname"] = u.ASN, u.ASOrg
		}
		o["geoip"] = g
	}
	return o
}

func (s *Server) rpcUserList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	users := s.net.Users()
	sort.Slice(users, func(i, k int) bool { return users[i].UID < users[k].UID })
	list := make([]obj, 0, len(users))
	for _, u := range users {
		list = append(list, s.rpcUser(u, false))
	}
	return obj{"list": list}, nil
}

// rpcNick is the "nick" parameter every user method takes.
type rpcNick struct {
	Nick string `json:"nick"`
}

// rpcFindUser finds the person a method is about, by nick or UID.
func (s *Server) rpcFindUser(nick string) (*state.User, *rpcError) {
	if nick == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'nick'")
	}
	if u := s.userByUIDOrNick(nick); u != nil {
		return u, nil
	}
	return nil, rpcErr(rpcNotFound, "Nickname not found")
}

// rpcPerson is rpcFindUser for methods that change someone: never a
// service.
func (s *Server) rpcPerson(nick string) (*state.User, *rpcError) {
	u, e := s.rpcFindUser(nick)
	if e == nil && u.Service {
		return nil, rpcErr(rpcRefused, "%s is a network service", u.Nick)
	}
	return u, e
}

func (s *Server) rpcUserGet(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcNick
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcFindUser(p.Nick)
	if e != nil {
		return nil, e
	}
	return obj{"client": s.rpcUser(u, true)}, nil
}

func (s *Server) rpcUserSetNick(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		NewNick string `json:"newnick"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	switch {
	case e != nil:
		return nil, e
	case !irc.ValidNick(p.NewNick, s.cfg.Limits.NickLen) || services.IsReserved(p.NewNick):
		return nil, rpcErr(rpcInvalidName, "New nickname contains forbidden character(s) or is too long")
	case p.NewNick == u.Nick:
		return nil, rpcErr(rpcExists, "Old nickname and new nickname are identical")
	case !irc.EqualFold(p.NewNick, u.Nick) && s.net.NickInUse(p.NewNick):
		return nil, rpcErr(rpcExists, "New nickname is already taken by another user")
	}
	if s.ours(u.UID) {
		if err := s.emit(&state.NickChange{UID: u.UID, Nick: p.NewNick, TS: time.Now().Unix()}); err != nil {
			return nil, rpcErr(rpcExists, "New nickname is already taken by another user")
		}
		return true, nil
	}
	if !s.sendRemote(u.UID, &link.ForceNick{Source: s.svcSource(), UID: u.UID, Nick: p.NewNick, TS: time.Now().Unix()}) {
		return nil, rpcErr(rpcInternal, "%s's server can't be reached", u.Nick)
	}
	return true, nil
}

func (s *Server) rpcUserSetUsername(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Username string `json:"username"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	switch {
	case e != nil:
		return nil, e
	case !validSetIdent(p.Username):
		return nil, rpcErr(rpcInvalidName, "New username contains forbidden character(s) or is too long")
	case p.Username == u.Ident:
		return nil, rpcErr(rpcExists, "Old username and new username are identical")
	}
	if tc := s.clientOf(u); tc != nil {
		s.changeHost(tc, "", p.Username)
	} else {
		s.emit(&state.HostChange{UID: u.UID, Host: u.Host, Ident: p.Username})
	}
	return true, nil
}

func (s *Server) rpcUserSetRealname(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Realname string `json:"realname"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	switch {
	case e != nil:
		return nil, e
	case p.Realname == "" || len(p.Realname) > maxRealname:
		return nil, rpcErr(rpcInvalidName, "New real name is empty or longer than %d characters", maxRealname)
	case p.Realname == u.Realname:
		return nil, rpcErr(rpcExists, "Old realname and new realname are identical")
	}
	s.emit(&state.RealnameChange{UID: u.UID, Realname: p.Realname})
	return true, nil
}

func (s *Server) rpcUserSetVhost(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Vhost string `json:"vhost"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	switch {
	case e != nil:
		return nil, e
	case !validVhost(p.Vhost):
		return nil, rpcErr(rpcInvalidName, "New vhost contains forbidden character(s) or is too long")
	case p.Vhost == u.Host:
		return nil, rpcErr(rpcExists, "Old vhost and new vhost are identical")
	}
	if tc := s.clientOf(u); tc != nil {
		s.changeHost(tc, p.Vhost, "")
	} else {
		s.emit(&state.HostChange{UID: u.UID, Host: p.Vhost})
	}
	return true, nil
}

func (s *Server) rpcUserSetMode(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Modes string `json:"modes"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	switch {
	case e != nil:
		return nil, e
	case p.Modes == "" || strings.ContainsAny(p.Modes, " \r\n"):
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'modes'")
	case strings.Contains(p.Modes, "o") && strings.HasPrefix(strings.TrimLeft(p.Modes, "-"), "+"):
		// Nobody becomes an oper through a mode: that is /OPER.
		if add := modeAdds(p.Modes, 'o'); add {
			return nil, rpcErr(rpcRefused, "User mode +o is given by /OPER only")
		}
	}
	if tc := s.clientOf(u); tc != nil {
		if s.setUserModeLine(tc, s.svcBotUID(), p.Modes) {
			return nil, rpcErr(rpcInvalidParams, "Unknown user mode in '%s' (the known ones were applied)", p.Modes)
		}
		return true, nil
	}
	if !s.sendRemote(u.UID, &link.UMode{Source: s.svcSource(), UID: u.UID, Modes: p.Modes}) {
		return nil, rpcErr(rpcInternal, "%s's server can't be reached", u.Nick)
	}
	return true, nil
}

// modeAdds reports whether a mode string like "+i-o+w" adds letter.
func modeAdds(modes string, letter byte) bool {
	add := true
	for i := 0; i < len(modes); i++ {
		switch modes[i] {
		case '+':
			add = true
		case '-':
			add = false
		case letter:
			if add {
				return true
			}
		}
	}
	return false
}

// svcBotUID is a services bot to name as the source of a change, "" when
// services are off.
func (s *Server) svcBotUID() string {
	for _, u := range s.net.Users() {
		if u.Service && s.ours(u.UID) {
			return u.UID
		}
	}
	return ""
}

func (s *Server) rpcUserJoin(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Channel string `json:"channel"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	if e != nil {
		return nil, e
	}
	names := strings.Split(p.Channel, ",")
	for _, name := range names {
		if !irc.ValidChannel(name, s.cfg.Limits.ChannelLen) {
			return nil, rpcErr(rpcInvalidName, "'%s' is not a channel name", name)
		}
	}
	for _, name := range names {
		if ch := s.net.Channel(name); ch == nil || ch.Member(u) == nil {
			host{s}.ForceJoin(u.UID, name)
		}
	}
	return true, nil
}

func (s *Server) rpcUserPart(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Channel string `json:"channel"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	if e != nil {
		return nil, e
	}
	if p.Channel == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'channel'")
	}
	for _, name := range strings.Split(p.Channel, ",") {
		ch := s.net.Channel(name)
		if ch == nil || ch.Member(u) == nil {
			continue
		}
		if s.ours(u.UID) {
			s.emit(&state.Part{UID: u.UID, Channel: ch.Name})
		} else {
			s.sendRemote(u.UID, &link.SvsPart{Source: s.svcSource(), UID: u.UID, Channel: ch.Name})
		}
	}
	return true, nil
}

func (s *Server) rpcUserKill(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Reason string `json:"reason"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	if e != nil {
		return nil, e
	}
	if p.Reason == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'reason'")
	}
	s.killUser(u, rc.by(), p.Reason)
	return true, nil
}

func (s *Server) rpcUserQuit(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		rpcNick
		Reason string `json:"reason"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	if e != nil {
		return nil, e
	}
	if p.Reason == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'reason'")
	}
	reason := irc.Truncate(p.Reason, s.cfg.Limits.KickLen)
	if tc := s.clientOf(u); tc != nil {
		s.quit(tc, reason)
	} else {
		s.killUser(u, s.cfg.Server.Name, reason)
	}
	return true, nil
}

// ---- channel.* ----

func rpcListEntries(list []state.ListEntry) []obj {
	out := make([]obj, 0, len(list))
	for _, e := range list {
		out = append(out, obj{"name": e.Mask, "set_by": e.SetBy, "set_at": rpcTime(e.SetAt)})
	}
	return out
}

// rpcChannel is ch as UnrealIRCd's API shows it: full adds the lists and
// the members, and users (object_detail_level 4) makes each member a whole
// user, as unrealircd-webpanel shows them.
func (s *Server) rpcChannel(ch *state.Channel, full, users bool) obj {
	modes, args := ch.ModeString(true)
	o := obj{
		"name":          ch.Name,
		"creation_time": rpcTime(time.Unix(ch.TS, 0)),
		"num_users":     len(ch.Members),
		"modes":         strings.TrimSpace(strings.TrimPrefix(modes, "+") + " " + strings.Join(args, " ")),
	}
	if ch.Topic != "" {
		o["topic"], o["topic_set_by"], o["topic_set_at"] = ch.Topic, ch.TopicBy, rpcTime(ch.TopicAt)
	}
	if full {
		o["bans"] = rpcListEntries(ch.Lists['b'])
		o["ban_exemptions"] = rpcListEntries(ch.Lists['e'])
		o["invite_exceptions"] = rpcListEntries(ch.Lists['I'])
		members := make([]obj, 0, len(ch.Members))
		for _, mem := range ch.Members {
			m := obj{"name": mem.User.Nick, "id": mem.User.UID}
			if users {
				m = s.rpcUser(mem.User, false)
			}
			if l := rankLetters(mem.Ranks); l != "" {
				m["level"] = l
			}
			members = append(members, m)
		}
		sort.Slice(members, func(i, k int) bool { return members[i]["id"].(string) < members[k]["id"].(string) })
		o["members"] = members
	}
	return o
}

func (s *Server) rpcChannelList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	chans := s.net.Channels()
	sort.Slice(chans, func(i, k int) bool { return irc.Fold(chans[i].Name) < irc.Fold(chans[k].Name) })
	list := make([]obj, 0, len(chans))
	for _, ch := range chans {
		list = append(list, s.rpcChannel(ch, false, false))
	}
	return obj{"list": list}, nil
}

func (s *Server) rpcFindChannel(name string) (*state.Channel, *rpcError) {
	if name == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'channel'")
	}
	if ch := s.net.Channel(name); ch != nil {
		return ch, nil
	}
	return nil, rpcErr(rpcNotFound, "Channel not found")
}

func (s *Server) rpcChannelGet(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Channel string `json:"channel"`
		Detail  *int   `json:"object_detail_level"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	ch, e := s.rpcFindChannel(p.Channel)
	if e != nil {
		return nil, e
	}
	return obj{"channel": s.rpcChannel(ch, true, p.Detail != nil && *p.Detail >= 4)}, nil
}

func (s *Server) rpcChannelSetMode(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Channel    string `json:"channel"`
		Modes      string `json:"modes"`
		Parameters string `json:"parameters"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	ch, e := s.rpcFindChannel(p.Channel)
	if e != nil {
		return nil, e
	}
	if p.Modes == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'modes'")
	}
	// Carried out as the server, with an oper's rights; what an IRC client
	// would be told comes back as the error.
	var told []string
	c := &Client{s: s, registered: true, nick: "*", caps: map[string]bool{}, operFlags: allFlags, capture: &told}
	src := &state.User{Nick: s.cfg.Server.Name, Service: true}
	s.applyChannelModes(c, src, ch, servicesRank, p.Modes, strings.Fields(p.Parameters))
	for _, line := range told {
		if m, err := irc.Parse(line); err == nil && len(m.Params) > 1 && len(m.Command) == 3 && m.Command[0] >= '4' {
			return nil, rpcErr(rpcInvalidParams, "%s", strings.Join(m.Params[1:], " "))
		}
	}
	return true, nil
}

func (s *Server) rpcChannelSetTopic(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Channel string `json:"channel"`
		Topic   string `json:"topic"`
		SetBy   string `json:"set_by"`
		SetAt   string `json:"set_at"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	ch, e := s.rpcFindChannel(p.Channel)
	if e != nil {
		return nil, e
	}
	at := time.Now()
	if p.SetAt != "" {
		t, err := time.Parse(time.RFC3339, p.SetAt)
		if err != nil {
			return nil, rpcErr(rpcInvalidParams, "'set_at' is a time like 2026-01-31T12:00:00.000Z")
		}
		at = t
	}
	by := p.SetBy
	if by == "" || strings.ContainsAny(by, " \r\n") {
		by = rc.by()
	}
	s.emit(&state.Topic{Channel: ch.Name, Text: irc.Truncate(p.Topic, s.cfg.Limits.TopicLen), By: by, At: at})
	return true, nil
}

func (s *Server) rpcChannelKick(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Channel string `json:"channel"`
		Nick    string `json:"nick"`
		Reason  string `json:"reason"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	ch, e := s.rpcFindChannel(p.Channel)
	if e != nil {
		return nil, e
	}
	u, e := s.rpcPerson(p.Nick)
	switch {
	case e != nil:
		return nil, e
	case ch.Member(u) == nil:
		return nil, rpcErr(rpcNotFound, "%s is not on %s", u.Nick, ch.Name)
	}
	reason := irc.Truncate(p.Reason, s.cfg.Limits.KickLen)
	if reason == "" {
		reason = rc.by()
	}
	s.emit(&state.Kick{UID: u.UID, Channel: ch.Name, Reason: reason})
	return true, nil
}

// ---- server.* ----

func (s *Server) rpcServer(n netServer, people map[string]int) obj {
	srv := obj{"info": n.desc, "num_users": people[n.sid]}
	if n.uplink != "" {
		srv["uplink"] = s.sidName(n.uplink)
	}
	own := obj{
		"software":  version.String(),
		"protocol":  link.UnrealProtocol,
		"usermodes": userModes,
		"chanmodes": []string{chanModesList, chanModesKey, chanModesParam, chanModesFlags},
	}
	switch r := s.links.servers[n.sid]; {
	case r != nil:
		// What the link told us: the handshake, then SINFO.
		f := obj{"software": r.software, "protocol": r.protocol}
		if r.software == "" {
			f["software"] = "unknown"
		}
		if r.umodes != "" {
			f["usermodes"] = r.umodes
		}
		if groups := strings.Split(r.chanmodes, ","); len(groups) == 4 {
			f["chanmodes"] = groups
		}
		srv["features"] = f
		if !r.boot.IsZero() {
			srv["boot_time"] = rpcTime(r.boot)
		}
	default:
		// Us, and services and jupes, which run inside us. UnrealIRCd's
		// features: unrealircd-webpanel builds its channel mode editor
		// from chanmodes (the four CHANMODES groups).
		srv["boot_time"] = rpcTime(s.created)
		srv["features"] = own
	}
	// "ip" is null as UnrealIRCd sends it for its own server (we do not
	// keep link addresses); without the key unrealircd-webpanel warns.
	return obj{"name": n.name, "id": n.sid, "ip": nil, "server": srv}
}

func (s *Server) rpcPeoplePerServer() map[string]int {
	out := map[string]int{}
	for _, u := range s.net.Users() {
		out[uidServer(u.UID)]++
	}
	return out
}

func (s *Server) rpcServerList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	people := s.rpcPeoplePerServer()
	list := []obj{}
	for _, n := range s.netServers() {
		list = append(list, s.rpcServer(n, people))
	}
	return obj{"list": list}, nil
}

func (s *Server) rpcServerGet(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Server string `json:"server"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	for _, n := range s.netServers() {
		if p.Server == "" || strings.EqualFold(p.Server, n.name) || p.Server == n.sid {
			return obj{"server": s.rpcServer(n, s.rpcPeoplePerServer())}, nil
		}
	}
	return nil, rpcErr(rpcNotFound, "Server not found")
}

func (s *Server) rpcServerRehash(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Server string `json:"server"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if p.Server != "" && !strings.EqualFold(p.Server, s.cfg.Server.Name) && p.Server != s.cfg.Server.SID {
		return nil, rpcErr(rpcRefused, "Only the server you are calling can be rehashed: ask %s itself", p.Server)
	}
	r, err := s.rehash("RPC " + rc.by())
	if err != nil {
		return obj{"success": false, "log": []string{err.Error()}}, nil
	}
	return obj{"success": true, "log": []string{rehashSummary(r)}}, nil
}

// rpcServerDisconnect is UnrealIRCd's server.disconnect: SQUIT by the
// tool. link is a server name (or SID); a server further away is split off
// too, and a jupe is lifted.
func (s *Server) rpcServerDisconnect(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Link   string `json:"link"`
		Reason string `json:"reason"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	switch {
	case p.Link == "":
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'link'")
	case strings.EqualFold(p.Link, s.cfg.Server.Name) || p.Link == s.cfg.Server.SID:
		return nil, rpcErr(rpcInvalidParams, "%s is the server you are calling: it cannot disconnect from itself", s.cfg.Server.Name)
	}
	name := p.Link
	if r, ok := s.links.servers[p.Link]; ok {
		name = r.name
	}
	reason := irc.Truncate(strings.TrimSpace(p.Reason), 300)
	if reason == "" {
		reason = "Disconnected by RPC " + rc.by()
	}
	if _, ok := s.squitBy("RPC "+rc.by(), s.cfg.Server.SID, name, reason); !ok {
		return nil, rpcErr(rpcNotFound, "Server not found")
	}
	return true, nil
}

func (s *Server) rpcModuleList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	// Everything is built in, so the list is the server itself.
	return obj{"list": []obj{{"name": "beeircd", "description": "BeeIRCd: every feature is built in, there are no loadable modules",
		"author": "BajuBesi Labs", "version": version.String(), "third_party": false, "permanent": true}}}, nil
}

// ---- server_ban.* and server_ban_exception.* ----

// rpcBanTypes are UnrealIRCd's ban types and ours. A Z-line is always
// network-wide here.
var rpcBanTypes = map[string]string{"gline": store.BanAkill, "gzline": store.BanZline, "zline": store.BanZline, "shun": store.BanShun, "kline": store.BanKline}

var rpcBanNames = map[string][2]string{
	store.BanAkill: {"gline", "G-Line"}, store.BanZline: {"gzline", "Global Z-Line"}, store.BanShun: {"shun", "Shun"},
	store.BanKline: {"kline", "K-Line"}, store.BanEline: {"except", "Exception"},
}

func durShortWords(d time.Duration) string {
	if d <= 0 {
		return "permanent"
	}
	return durShort(d)
}

// rpcStamps adds set_at_string and expire_at_string as UnrealIRCd writes
// them (asctime in UTC, "Never" for no end): unrealircd-webpanel shows
// these in its Set On and Expires columns.
func rpcStamps(o obj, setAt, expires time.Time) {
	o["set_at_string"] = setAt.UTC().Format(time.ANSIC)
	o["expire_at_string"] = "Never"
	if !expires.IsZero() {
		o["expire_at_string"] = expires.UTC().Format(time.ANSIC)
	}
}

func rpcBan(b store.NetBan) obj {
	n := rpcBanNames[b.Kind]
	o := obj{
		"type":            n[0],
		"type_string":     n[1],
		"name":            b.Mask,
		"reason":          b.Reason,
		"set_by":          b.SetBy,
		"set_at":          rpcTime(b.SetAt),
		"set_in_config":   false,
		"duration_string": "permanent",
	}
	if !b.Expires.IsZero() {
		o["expire_at"] = rpcTime(b.Expires)
		o["duration_string"] = durShortWords(b.Expires.Sub(b.SetAt))
	}
	if b.Kind == store.BanEline {
		o["exception_types"] = "kGzZs"
	}
	rpcStamps(o, b.SetAt, b.Expires)
	return o
}

// rpcBans are the live bans of kind.
func (s *Server) rpcBans(kind string) []store.NetBan {
	if kind == store.BanKline {
		return s.svc.Klines()
	}
	return s.svc.PanelBans(kind)
}

func (s *Server) rpcBanList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	list := []obj{}
	for _, kind := range []string{store.BanAkill, store.BanKline, store.BanZline, store.BanShun} {
		for _, b := range s.rpcBans(kind) {
			list = append(list, rpcBan(b))
		}
	}
	return obj{"list": list}, nil
}

type rpcBanParams struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	Reason         string `json:"reason"`
	DurationString string `json:"duration_string"`
	ExpireAt       string `json:"expire_at"`
	SetBy          string `json:"set_by"`
}

// kind reads p.Type; exception: the exception methods have no type.
func (p rpcBanParams) kind(exception bool) (string, *rpcError) {
	switch {
	case p.Name == "":
		return "", rpcErr(rpcInvalidParams, "Missing parameter: 'name'")
	case exception:
		return store.BanEline, nil
	case p.Type == "":
		return "", rpcErr(rpcInvalidParams, "Missing parameter: 'type'")
	}
	kind, ok := rpcBanTypes[strings.ToLower(p.Type)]
	if !ok {
		return "", rpcErr(rpcInvalidParams, "Invalid type: '%s' (gline, kline, gzline, zline or shun)", p.Type)
	}
	return kind, nil
}

// life is how long the ban holds: 0 = until removed.
func (p rpcBanParams) life() (time.Duration, *rpcError) {
	switch {
	case p.ExpireAt != "":
		t, err := time.Parse(time.RFC3339, p.ExpireAt)
		if err != nil || !t.After(time.Now()) {
			return 0, rpcErr(rpcInvalidParams, "'expire_at' is a time in the future like 2026-01-31T12:00:00.000Z")
		}
		return time.Until(t), nil
	case p.DurationString == "" || p.DurationString == "0" || strings.EqualFold(p.DurationString, "permanent"):
		return 0, nil
	}
	if n, err := strconv.Atoi(p.DurationString); err == nil && n > 0 {
		return time.Duration(n) * time.Second, nil
	}
	// UnrealIRCd's form joins units: unrealircd-webpanel sends 0w1d0h, and
	// 0w0d0h for until removed.
	if d, err := parseShortDuration(p.DurationString); err == nil {
		return d, nil
	}
	if strings.Trim(strings.ToLower(p.DurationString), "0wdhms") == "" && strings.Contains(p.DurationString, "0") {
		return 0, nil
	}
	d, err := parseLife(p.DurationString)
	if err != nil {
		return 0, rpcErr(rpcInvalidParams, "Invalid duration_string: use 30m, 12h, 7d, seconds, or 0 for until removed")
	}
	return d, nil
}

// rpcFindBan finds the live ban of kind on name.
func (s *Server) rpcFindBan(kind, name string) (store.NetBan, bool) {
	for _, b := range s.rpcBans(kind) {
		if strings.EqualFold(b.Mask, name) || strings.EqualFold(b.Mask, "*@"+name) {
			return b, true
		}
	}
	return store.NetBan{}, false
}

func (s *Server) rpcBanGetKind(params json.RawMessage, exception bool) (any, *rpcError) {
	var p rpcBanParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	kind, e := p.kind(exception)
	if e != nil {
		return nil, e
	}
	b, ok := s.rpcFindBan(kind, p.Name)
	if !ok {
		return nil, rpcErr(rpcNotFound, "Ban not found")
	}
	return obj{"tkl": rpcBan(b)}, nil
}

func (s *Server) rpcBanAddKind(rc *rpcConn, params json.RawMessage, exception bool) (any, *rpcError) {
	var p rpcBanParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	kind, e := p.kind(exception)
	if e != nil {
		return nil, e
	}
	life, e := p.life()
	if e != nil {
		return nil, e
	}
	if p.Reason == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'reason'")
	}
	by := rc.by()
	if p.SetBy != "" && !strings.ContainsAny(p.SetBy, " \r\n") && len(p.SetBy) <= 64 {
		by = p.SetBy
	}
	if _, there := s.rpcFindBan(kind, p.Name); there {
		return nil, rpcErr(rpcExists, "A ban with that mask already exists")
	}
	if kind == store.BanKline {
		mask := strings.ToLower(p.Name)
		user, hostPart, ok := strings.Cut(mask, "@")
		if !ok || user == "" || hostPart == "" || strings.Trim(hostPart, "*?.") == "" {
			return nil, rpcErr(rpcInvalidName, "A K-line is on user@host with a real host part")
		}
		if err := s.svc.AddKline(mask, p.Reason, by, life); err != nil {
			s.log.Printf("services database: %v", err)
			return nil, rpcErr(rpcInternal, "The K-line couldn't be saved")
		}
		for _, o := range s.clients {
			if u := o.user; u != nil && !o.closed && !u.Service && !o.isOper() && irc.MatchUserHost(mask, u.TrueIdent(), u.RealHost, u.IP) {
				s.svc.LogBanHit(store.BanKline, mask, o.logMask(o.nick), by, p.Reason)
				s.reply(o, irc.ErrYoureBannedCreep, s.cfg.Messages.BanText("You are banned from this server: "+p.Reason))
				s.banQuit(o, "K-Lined", p.Reason)
			}
		}
	} else if _, _, problem := s.svc.BanVia(by, "RPC", kind, p.Name, p.Reason, life); problem != "" {
		return nil, rpcErr(rpcInvalidName, "%s", problem)
	}
	b, ok := s.rpcFindBan(kind, p.Name)
	if !ok {
		// Stored under the mask the server made of the name.
		if list := s.rpcBans(kind); len(list) > 0 {
			sort.SliceStable(list, func(i, k int) bool { return list[i].SetAt.After(list[k].SetAt) })
			b = list[0]
		}
	}
	return obj{"tkl": rpcBan(b)}, nil
}

func (s *Server) rpcBanDelKind(rc *rpcConn, params json.RawMessage, exception bool) (any, *rpcError) {
	var p rpcBanParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	kind, e := p.kind(exception)
	if e != nil {
		return nil, e
	}
	b, ok := s.rpcFindBan(kind, p.Name)
	if !ok {
		return nil, rpcErr(rpcNotFound, "Ban not found")
	}
	if kind == store.BanKline {
		if gone, err := s.svc.DelKline(b.Mask); err != nil || !gone {
			return nil, rpcErr(rpcInternal, "The K-line couldn't be removed")
		}
	} else if _, problem := s.svc.BanDelVia(rc.by(), "RPC", kind, b.Mask); problem != "" {
		return nil, rpcErr(rpcInternal, "%s", problem)
	}
	return obj{"tkl": rpcBan(b)}, nil
}

func (s *Server) rpcBanGet(rc *rpcConn, p json.RawMessage) (any, *rpcError) {
	return s.rpcBanGetKind(p, false)
}
func (s *Server) rpcBanAdd(rc *rpcConn, p json.RawMessage) (any, *rpcError) {
	return s.rpcBanAddKind(rc, p, false)
}
func (s *Server) rpcBanDel(rc *rpcConn, p json.RawMessage) (any, *rpcError) {
	return s.rpcBanDelKind(rc, p, false)
}

func (s *Server) rpcExceptList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	list := []obj{}
	for _, b := range s.rpcBans(store.BanEline) {
		list = append(list, rpcBan(b))
	}
	return obj{"list": list}, nil
}
func (s *Server) rpcExceptGet(rc *rpcConn, p json.RawMessage) (any, *rpcError) {
	return s.rpcBanGetKind(p, true)
}
func (s *Server) rpcExceptAdd(rc *rpcConn, p json.RawMessage) (any, *rpcError) {
	return s.rpcBanAddKind(rc, p, true)
}
func (s *Server) rpcExceptDel(rc *rpcConn, p json.RawMessage) (any, *rpcError) {
	return s.rpcBanDelKind(rc, p, true)
}

// ---- name_ban.* ----
// UnrealIRCd's name bans (Q-lines) are our nick and channel forbids
// (/os sqline, /os forbid chan, /qline). Q-lines that came over a link
// from an UnrealIRCd server are listed too, but are removed there.

func rpcNameBan(name, reason, setBy string, setAt, expires time.Time) obj {
	o := obj{
		"type":            "qline",
		"type_string":     "Q-Line",
		"name":            name,
		"reason":          reason,
		"set_by":          setBy,
		"set_at":          rpcTime(setAt),
		"set_in_config":   false,
		"duration_string": "permanent",
	}
	if !expires.IsZero() {
		o["expire_at"] = rpcTime(expires)
		o["duration_string"] = durShortWords(expires.Sub(setAt))
	}
	rpcStamps(o, setAt, expires)
	return o
}

// rpcNameBans are ours, then the live ones from links.
func (s *Server) rpcNameBans() []obj {
	list := []obj{}
	for _, f := range s.svc.NameBans() {
		list = append(list, rpcNameBan(f.Name, f.Reason, f.SetBy, f.SetAt, f.Expires))
	}
	now := time.Now().Unix()
	for _, q := range s.links.qlines {
		if q.expires == 0 || q.expires > now {
			var exp time.Time
			if q.expires > 0 {
				exp = time.Unix(q.expires, 0)
			}
			list = append(list, rpcNameBan(q.mask, q.reason, q.setBy, time.Unix(q.setAt, 0), exp))
		}
	}
	return list
}

func (s *Server) rpcFindNameBan(name string) (obj, bool) {
	for _, o := range s.rpcNameBans() {
		if irc.Fold(o["name"].(string)) == irc.Fold(name) {
			return o, true
		}
	}
	return nil, false
}

func (s *Server) rpcNameBanList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	return obj{"list": s.rpcNameBans()}, nil
}

func (s *Server) rpcNameBanGet(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcBanParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if p.Name == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'name'")
	}
	o, ok := s.rpcFindNameBan(p.Name)
	if !ok {
		return nil, rpcErr(rpcNotFound, "Ban not found")
	}
	return obj{"tkl": o}, nil
}

func (s *Server) rpcNameBanAdd(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcBanParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if p.Name == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'name'")
	}
	life, e := p.life()
	if e != nil {
		return nil, e
	}
	if p.Reason == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'reason'")
	}
	if s.svc.Off() {
		return nil, rpcErr(rpcInternal, "Name bans are kept by the services, which are off on this server")
	}
	if _, there := s.rpcFindNameBan(p.Name); there {
		return nil, rpcErr(rpcExists, "A ban with that name already exists")
	}
	by := rc.by()
	if p.SetBy != "" && !strings.ContainsAny(p.SetBy, " \r\n") && len(p.SetBy) <= 64 {
		by = p.SetBy
	}
	if _, problem := s.svc.NameBanVia(by, "RPC", p.Name, p.Reason, life); problem != "" {
		return nil, rpcErr(rpcInvalidName, "%s", problem)
	}
	o, ok := s.rpcFindNameBan(p.Name)
	if !ok {
		return nil, rpcErr(rpcInternal, "The name ban couldn't be saved")
	}
	return obj{"tkl": o}, nil
}

func (s *Server) rpcNameBanDel(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcBanParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if p.Name == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'name'")
	}
	o, ok := s.rpcFindNameBan(p.Name)
	if !ok {
		return nil, rpcErr(rpcNotFound, "Ban not found")
	}
	if problem := s.svc.NameBanDelVia(rc.by(), "RPC", o["name"].(string)); problem != "" {
		// Not ours: a Q-line from a linked UnrealIRCd server.
		return nil, rpcErr(rpcDenied, "%s was set on another server: remove it there", o["name"])
	}
	return obj{"tkl": o}, nil
}

// ---- spamfilter.* ----

func (s *Server) rpcSpam(f spamfilter.Filter) obj {
	h := s.svc.SpamHitsOf(f.ID)
	o := obj{
		"type":                "spamfilter",
		"type_string":         "Spamfilter",
		"name":                f.Match,
		"match_type":          f.Type,
		"ban_action":          f.Action,
		"ban_duration":        int64(f.BanTime / time.Second),
		"ban_duration_string": durShortWords(f.BanTime),
		"spamfilter_targets":  f.Targets,
		"reason":              f.Reason,
		"set_by":              f.SetBy,
		"set_at":              rpcTime(f.SetAt),
		"set_in_config":       false,
		"hits":                h.Count,
	}
	if !f.Expires.IsZero() {
		o["expire_at"] = rpcTime(f.Expires)
	}
	rpcStamps(o, f.SetAt, f.Expires)
	return o
}

type rpcSpamParams struct {
	Name        string `json:"name"`
	MatchType   string `json:"match_type"`
	Targets     string `json:"spamfilter_targets"`
	BanAction   string `json:"ban_action"`
	BanDuration string `json:"ban_duration"`
	Reason      string `json:"reason"`
	SetBy       string `json:"set_by"`
}

// find is the rule p names: the same match, type, targets and action.
func (s *Server) rpcFindSpam(p rpcSpamParams) (spamfilter.Filter, *rpcError) {
	for _, name := range []struct{ v, n string }{{p.Name, "name"}, {p.MatchType, "match_type"}, {p.Targets, "spamfilter_targets"}, {p.BanAction, "ban_action"}} {
		if name.v == "" {
			return spamfilter.Filter{}, rpcErr(rpcInvalidParams, "Missing parameter: '%s'", name.n)
		}
	}
	targets, err := spamfilter.NormTargets(p.Targets)
	if err != nil {
		return spamfilter.Filter{}, rpcErr(rpcInvalidParams, "Invalid spamfilter_targets: %v", err)
	}
	for _, f := range s.svc.SpamFilters() {
		if f.Match == p.Name && strings.EqualFold(f.Type, p.MatchType) && f.Targets == targets && strings.EqualFold(f.Action, p.BanAction) {
			return f, nil
		}
	}
	return spamfilter.Filter{}, rpcErr(rpcNotFound, "Spamfilter not found")
}

func (s *Server) rpcSpamList(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	list := []obj{}
	for _, f := range s.svc.SpamFilters() {
		list = append(list, s.rpcSpam(f))
	}
	return obj{"list": list}, nil
}

func (s *Server) rpcSpamGet(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcSpamParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	f, e := s.rpcFindSpam(p)
	if e != nil {
		return nil, e
	}
	return obj{"tkl": s.rpcSpam(f)}, nil
}

func (s *Server) rpcSpamAdd(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcSpamParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if _, e := s.rpcFindSpam(p); e == nil {
		return nil, rpcErr(rpcExists, "A spamfilter with that regex+action+target already exists")
	} else if e.Code != rpcNotFound {
		return nil, e
	}
	if p.Reason == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'reason'")
	}
	f := spamfilter.Filter{Type: strings.ToLower(p.MatchType), Match: p.Name, Targets: p.Targets, Action: strings.ToLower(p.BanAction), Reason: p.Reason}
	if spamfilter.Bans(f.Action) && p.BanDuration != "" && p.BanDuration != "0" {
		d, err := spamDuration(p.BanDuration)
		if err != nil {
			return nil, rpcErr(rpcInvalidParams, "Invalid ban_duration: %v", err)
		}
		f.BanTime = d
	}
	by := rc.by()
	if p.SetBy != "" && !strings.ContainsAny(p.SetBy, " \r\n") && len(p.SetBy) <= 64 {
		by = p.SetBy
	}
	// A tool can't be asked "add it anyway?": a rule that would also catch
	// normal chat is refused, as for an oper who says no.
	got, err := s.svc.AddSpamFilter(f, by, false)
	var unsafe *services.SafetyError
	switch {
	case errors.As(err, &unsafe):
		return nil, rpcErr(rpcRefused, "That rule would also catch normal chat (like '%s'); narrow the match", strings.Join(unsafe.Lines, "', '"))
	case errors.Is(err, services.ErrSpamDuplicate):
		return nil, rpcErr(rpcExists, "A spamfilter with that regex+action+target already exists")
	case err != nil:
		return nil, rpcErr(rpcInvalidParams, "%s", upperFirst(err.Error()))
	}
	return obj{"tkl": s.rpcSpam(got)}, nil
}

func (s *Server) rpcSpamDel(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcSpamParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	f, e := s.rpcFindSpam(p)
	if e != nil {
		return nil, e
	}
	o := s.rpcSpam(f)
	if _, err := s.svc.DelSpamFilter(f.ID, rc.by()); err != nil {
		return nil, rpcErr(rpcInternal, "%s", upperFirst(err.Error()))
	}
	return obj{"tkl": o}, nil
}

// ---- whowas.get ----

func (s *Server) rpcWhowas(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Nick string `json:"nick"`
		IP   string `json:"ip"`
	}
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if p.Nick == "" && p.IP == "" {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'nick' or 'ip'")
	}
	list := []obj{}
	for i := len(s.whowas) - 1; i >= 0 && len(list) < 100; i-- {
		e := s.whowas[i]
		if p.Nick != "" && !irc.Match(p.Nick, e.nick) || p.IP != "" && !irc.Match(p.IP, e.host) {
			continue
		}
		list = append(list, obj{"name": e.nick, "event": "quit", "logoff_time": rpcTime(e.at),
			"user": obj{"username": e.ident, "realname": e.realname, "vhost": e.host, "servername": e.server}})
	}
	return obj{"list": list}, nil
}

// ---- log.* ----

type rpcLogParams struct {
	Sources []string `json:"sources"`
}

func (s *Server) rpcLogSubscribe(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcLogParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	if rc.out == nil {
		return nil, rpcErr(rpcInvalidRequest, "The live log needs a connection that stays open: a WebSocket or the socket file")
	}
	if len(p.Sources) == 0 {
		return nil, rpcErr(rpcInvalidParams, "Missing parameter: 'sources' (like [\"all\"])")
	}
	rc.logSources = p.Sources
	s.rpc.subs[rc] = true
	return true, nil
}

func (s *Server) rpcLogUnsubscribe(rc *rpcConn, _ json.RawMessage) (any, *rpcError) {
	delete(s.rpc.subs, rc)
	rc.logSources = nil
	return true, nil
}

func (s *Server) rpcLogList(rc *rpcConn, params json.RawMessage) (any, *rpcError) {
	var p rpcLogParams
	if e := rpcParams(params, &p); e != nil {
		return nil, e
	}
	list := []rpcLogEvent{}
	for _, ev := range s.rpc.recent {
		if rpcLogWanted(p.Sources, ev) {
			list = append(list, ev)
		}
	}
	return obj{"list": list}, nil
}

package server

import (
	"bytes"
	"encoding/base64"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/cloak"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/store"
)

const (
	saslChunk = 400  // AUTHENTICATE lines carry at most this much
	saslMax   = 8192 // a whole SASL message, decoded or not
)

// cmdAuthenticate is SASL PLAIN: the client sends account and password
// during connect, so it is identified before it joins anything.
func (s *Server) cmdAuthenticate(c *Client, m irc.Message) {
	if !c.caps["sasl"] {
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
		return
	}
	if s.accountID(c) != 0 || c.saslAccount != nil {
		s.reply(c, irc.ErrSaslAlready, "You have already authenticated using SASL")
		return
	}
	arg := m.Params[0]
	if s.svc.Off() {
		s.saslRelay(c, arg) // services run on another server
		return
	}
	if arg == "*" {
		c.resetSASL()
		s.reply(c, irc.ErrSaslAborted, "SASL authentication aborted")
		return
	}
	if c.saslMech == "" {
		switch mech := strings.ToUpper(arg); mech {
		case "PLAIN", "EXTERNAL":
			c.saslMech = mech
			c.send("AUTHENTICATE +")
		default:
			s.reply(c, irc.RplSaslMechs, "PLAIN,EXTERNAL", "are available SASL mechanisms")
			s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
		}
		return
	}
	if arg != "+" {
		c.saslBuf.WriteString(arg)
	}
	// One line over 400 bytes is 905; a whole message over the limit is
	// a plain failure (904), as irctest, Ergo and InspIRCd have it.
	if len(arg) > saslChunk {
		c.resetSASL()
		s.reply(c, irc.ErrSaslTooLong, "SASL message too long")
		return
	}
	if c.saslBuf.Len() > saslMax {
		c.resetSASL()
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed: message too long")
		return
	}
	if len(arg) == saslChunk {
		return // more is coming
	}
	raw, err := base64.StdEncoding.DecodeString(c.saslBuf.String())
	mech := c.saslMech
	c.resetSASL()
	if mech == "EXTERNAL" {
		s.saslExternal(c, string(raw), err)
		return
	}
	parts := bytes.Split(raw, []byte{0})
	if err != nil || len(parts) != 3 || len(parts[1]) == 0 {
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
		return
	}
	authz, authc, pw := string(parts[0]), string(parts[1]), string(parts[2])
	if authz != "" && !irc.EqualFold(authz, authc) {
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
		return
	}
	s.plainLogin(c, authc, pw, func(fail string) {
		if fail != "" {
			s.reply(c, irc.ErrSaslFail, fail)
		}
		s.tryRegister(c)
	})
}

// plainLogin checks authc's password for c (SASL PLAIN and /AUTH). On
// success saslDone logs them in; done gets "" or the failure words.
func (s *Server) plainLogin(c *Client, authc, pw string, done func(fail string)) {
	const failed = "SASL authentication failed"
	outcome := func(a *store.Account, r services.PwResult) string {
		switch r {
		case services.PwOK:
			return s.saslDone(c, a)
		case services.PwLocked:
			return failed + ": too many wrong passwords, try again later"
		}
		return failed
	}
	a, err := s.store.AccountByNick(authc)
	if err == nil && a == nil && s.svc.OutsideCreates(authc) {
		// Not known here yet: the outside login source may know them.
		c.saslBusy = true
		s.svc.OutsideLogin(&c.pwBusy, func() bool { return c.closed }, authc, c.ip, pw, func(made *store.Account, r services.PwResult) {
			c.saslBusy = false
			done(outcome(made, r))
		})
		return
	}
	if err != nil || a == nil {
		done(failed)
		return
	}
	if s.useChatKey(a, pw, time.Now()) { // the Hive Panel's Chat tab
		done(s.saslDone(c, a))
		return
	}
	c.saslBusy = true
	s.svc.CheckLogin(&c.pwBusy, func() bool { return c.closed }, a, c.ip, pw, func(r services.PwResult) {
		c.saslBusy = false
		done(outcome(a, r))
	})
}

// saslDone logs c in to a, or returns why not.
func (s *Server) saslDone(c *Client, a *store.Account) string {
	fresh, err := s.store.AccountByID(a.ID)
	if err != nil || fresh == nil {
		return "SASL authentication failed"
	}
	// The same doors as NS IDENTIFY: a suspended account stays shut, and
	// max_logins counts SASL logins too.
	if fresh.Suspended(time.Now()) {
		return "SASL authentication failed: account " + fresh.Name + " is suspended"
	}
	if s.accountID(c) != fresh.ID && s.svc.LoginsFull(fresh.ID) {
		return "SASL authentication failed: account " + fresh.Name + " has reached the maximum number of simultaneous logins"
	}
	if c.registered {
		s.svc.LoginSASL(c.uid, fresh) // sends 900 and 903
		return ""
	}
	c.saslAccount = fresh
	host := c.host
	if s.cfg.CloakEnabled() {
		host = cloak.Host(s.cfg.Cloak.Secret, s.cfg.Server.Network, c.host, c.ip, c.host == irc.DisplayIP(c.ip))
	}
	mask := c.target() + "!" + c.ident + "@" + host
	s.reply(c, irc.RplLoggedIn, mask, fresh.Name, "You are now logged in as "+fresh.Name)
	c.authHeld = false // logged in: a soft ban lets them pass
	if !c.authCmd {
		s.reply(c, irc.RplSaslSuccess, "SASL authentication successful")
	}
	return ""
}

// saslExternal logs in with the TLS client certificate: the account whose
// NickServ CERT list has its fingerprint. authz, when given, must be that
// account.
func (s *Server) saslExternal(c *Client, authz string, decodeErr error) {
	who := c.host + " (" + c.ip + ")"
	a := s.store.AccountByCert(c.certfp)
	switch {
	case decodeErr != nil || c.certfp == "":
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
	case a == nil:
		s.svc.LogSASLExternal(who, "", c.certfp, false)
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
	case authz != "" && !irc.EqualFold(authz, a.Name) || a.Suspended(time.Now()):
		s.svc.LogSASLExternal(who, "", c.certfp, false)
		s.reply(c, irc.ErrSaslFail, "SASL authentication failed")
	default:
		s.svc.LogSASLExternal(who, a.Name, c.certfp, true)
		if fail := s.saslDone(c, a); fail != "" {
			s.reply(c, irc.ErrSaslFail, fail)
		}
	}
	s.tryRegister(c)
}

func (c *Client) resetSASL() {
	c.saslMech = ""
	c.authRelay = ""
	c.authCmd = false
	c.saslBuf.Reset()
}

package server

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// Security groups (UnrealIRCd's security-group): named sets of people,
// like known-users (logged in, or a reputation score of 25). Each server
// works out the groups of everyone it sees and keeps them on the user,
// for ~G: bans, the new-user throttle, [[restrict]] and [spamfilter].

// groupDepth stops groups that name each other going round forever.
const groupDepth = 8

// inGroup reports whether u is in the group called name.
func (s *Server) inGroup(u *state.User, name string, now time.Time, depth int) bool {
	if depth > groupDepth {
		return false
	}
	if strings.EqualFold(name, config.UnknownUsers) {
		return !s.inGroup(u, "known-users", now, depth+1)
	}
	for _, g := range s.cfg.Groups() {
		if strings.EqualFold(g.Name, name) {
			return !s.groupMatch(u, g.Exclude, now, depth) && s.groupMatch(u, g.GroupMatch, now, depth)
		}
	}
	return false
}

// groupMatch reports whether any item of m covers u.
func (s *Server) groupMatch(u *state.User, m config.GroupMatch, now time.Time, depth int) bool {
	c := s.clientOf(u)
	score := s.repScore(u.IP)
	up := now.Sub(u.SignOn)
	switch {
	case m.Identified && u.Account != "",
		m.WebIRC && u.Gateway != "",
		m.WebSocket && c != nil && c.websocket,
		m.TLS && (u.TLS || u.HasMode('z')),
		m.ReputationScore > 0 && score >= m.ReputationScore,
		m.ReputationBelow > 0 && score < m.ReputationBelow,
		m.ConnectTime.Duration > 0 && up >= m.ConnectTime.Duration,
		m.ConnectBelow.Duration > 0 && up < m.ConnectBelow.Duration,
		c != nil && slices.Contains(m.ServerPort, c.port):
		return true
	}
	for _, mask := range m.Mask {
		if state.MatchUser(mask, u) {
			return true
		}
	}
	if ip := net.ParseIP(u.IP); ip != nil {
		for _, r := range m.IP {
			if n, err := config.ParseCIDR(r); err == nil && n.Contains(ip) {
				return true
			}
		}
	}
	for _, o := range m.SecurityGroup {
		if s.inGroup(u, o, now, depth+1) {
			return true
		}
	}
	return false
}

// groupsOf is every group u is in: known-users or unknown-users first.
func (s *Server) groupsOf(u *state.User, now time.Time) []string {
	if u.Service {
		return nil
	}
	known := s.inGroup(u, "known-users", now, 0)
	out := []string{config.UnknownUsers}
	if known {
		out[0] = "known-users"
	}
	for _, g := range s.cfg.Groups() {
		if !strings.EqualFold(g.Name, "known-users") && s.inGroup(u, g.Name, now, 0) {
			out = append(out, strings.ToLower(g.Name))
		}
	}
	return out
}

// refreshGroups works out u's groups again.
func (s *Server) refreshGroups(u *state.User) {
	if u != nil {
		u.Groups = s.groupsOf(u, time.Now())
	}
}

// groupTick refreshes everyone's groups once a minute (connect_time and
// reputation change as time goes by).
func (s *Server) groupTick(now time.Time) {
	if now.Sub(s.lastGroups) < time.Minute {
		return
	}
	s.lastGroups = now
	for _, u := range s.net.Users() {
		u.Groups = s.groupsOf(u, now)
	}
}

// groupsAfter refreshes the groups of whoever ev changed.
func (s *Server) groupsAfter(ev state.Event) {
	switch e := ev.(type) {
	case *state.UserAdd:
		s.refreshGroups(e.User)
		if e.User.Server != s.cfg.Server.Name && s.netjoin == nil {
			s.throttleRemote(e.User)
		}
	case *state.Login:
		s.refreshGroups(s.net.UserByUID(e.UID))
	case *state.UserMode:
		s.refreshGroups(s.net.UserByUID(e.UID))
	}
}

// inAnyGroup reports whether u is in one of names.
func (s *Server) inAnyGroup(u *state.User, names []string, now time.Time) bool {
	for _, n := range names {
		if s.inGroup(u, n, now, 0) {
			return true
		}
	}
	return false
}

// whoisSecurity adds the reputation and security group lines opers see.
func (s *Server) whoisGroups(u *state.User, reply func(code string, p ...string)) {
	if gs := s.groupsOf(u, time.Now()); len(gs) > 0 {
		reply(irc.RplWhoisSpecial, u.Nick, "is in security-groups: "+strings.Join(gs, ","))
	}
}

func (s *Server) whoisReputation(u *state.User, reply func(code string, p ...string)) {
	if s.repOn() && u.IP != "" {
		reply(irc.RplWhoisSpecial, u.Nick, "is using an IP with a reputation score of "+strconv.Itoa(s.repScore(u.IP)))
	}
}

// ---- the new-user throttle ([connthrottle]) ----

type newUserThrottle struct {
	localStart, globalStart time.Time
	local, global           int
	off                     bool // THROTTLE OFF
	refused                 int  // since it last started refusing
	refusing                bool
}

// throttleOff says why the new-user throttle isn't running, "" = it is.
func (s *Server) throttleOff(now time.Time) string {
	t := s.cfg.ConnThrottle
	switch {
	case !t.On():
		return "it is off in the config"
	case s.nut.off:
		return "an oper turned it off (THROTTLE ON turns it back on)"
	case now.Sub(s.created) < t.Delay():
		return "the server started less than " + t.Delay().String() + " ago"
	case s.gathering(t.GatherTime(), now):
		return "reputation is still being gathered (" + t.GatherTime().String() + " first)"
	}
	return ""
}

// throttleNew decides whether a new person may finish connecting: ""
// means yes, else the reason they are closed with.
func (s *Server) throttleNew(u *state.User, now time.Time) string {
	t := s.cfg.ConnThrottle
	if s.throttleOff(now) != "" || s.inAnyGroup(u, t.ExceptGroups(), now) {
		return ""
	}
	ln, lper, lok, gn, gper, gok := t.Limits()
	n := &s.nut
	if lok && now.Sub(n.localStart) >= lper {
		n.localStart, n.local = now, 0
	}
	if gok && now.Sub(n.globalStart) >= gper {
		n.globalStart, n.global = now, 0
	}
	if (lok && n.local >= ln) || (gok && n.global >= gn) {
		n.refused++
		if !n.refusing {
			n.refusing = true
			s.sno('a', "[ConnThrottle] Connection throttling has been ACTIVATED due to a HIGH CONNECTION RATE.")
			s.sno('a', "[ConnThrottle] Users with IP addresses that have not been seen before will be rejected above the set connection rate. Known users can still get in.")
		}
		s.snoticeEvery("connthrottle-refused", time.Minute, 'a', "[ConnThrottle] %d new connections refused so far", n.refused)
		return t.Message()
	}
	if n.refusing && n.local == 0 && n.global == 0 {
		n.refusing = false
		s.sno('a', "[ConnThrottle] Connection throttling ended: %d people were refused.", n.refused)
		n.refused = 0
	}
	n.local++
	n.global++
	return ""
}

// throttleRemote counts someone new connecting on another server.
func (s *Server) throttleRemote(u *state.User) {
	now := time.Now()
	t := s.cfg.ConnThrottle
	if s.throttleOff(now) != "" || s.inAnyGroup(u, t.ExceptGroups(), now) {
		return
	}
	_, _, _, _, gper, gok := t.Limits()
	if !gok {
		return
	}
	if now.Sub(s.nut.globalStart) >= gper {
		s.nut.globalStart, s.nut.global = now, 0
	}
	s.nut.global++
}

// cmdThrottle is THROTTLE [STATUS|ON|OFF|RESET] for opers.
func (s *Server) cmdThrottle(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'h') {
		return
	}
	now := time.Now()
	sub := strings.ToUpper(m.Param(0))
	if sub != "" && sub != "STATUS" && !s.needFlag(c, nil, 'g') {
		return
	}
	switch sub {
	case "", "STATUS":
		ln, lper, lok, gn, gper, gok := s.cfg.ConnThrottle.Limits()
		if why := s.throttleOff(now); why != "" {
			s.notice(c, "New-user throttle: not running ("+why+").")
		} else {
			s.notice(c, "New-user throttle: running.")
		}
		rate := func(ok bool, n int, per time.Duration, have int) string {
			if !ok {
				return "off"
			}
			return fmt.Sprintf("%d of %d in %d seconds", have, n, int(per/time.Second))
		}
		s.notice(c, "This server: "+rate(lok, ln, lper, s.nut.local)+". The network: "+rate(gok, gn, gper, s.nut.global)+".")
		s.notice(c, "Never throttled: "+strings.Join(s.cfg.ConnThrottle.ExceptGroups(), ", ")+".")
		if s.nut.refusing {
			s.notice(c, fmt.Sprintf("Refusing now: %d people refused.", s.nut.refused))
		}
	case "OFF":
		s.nut.off = true
		s.sno('a', "%s turned the new-user throttle off", c.user.Nick)
	case "ON":
		s.nut.off = false
		s.sno('a', "%s turned the new-user throttle on", c.user.Nick)
	case "RESET":
		s.nut = newUserThrottle{off: s.nut.off}
		s.sno('a', "%s reset the new-user throttle counts", c.user.Nick)
	default:
		s.notice(c, "THROTTLE [STATUS|ON|OFF|RESET]")
	}
}

// ---- [[restrict]] ----

// restrictWhy says why c may not do kind yet ("" = it may), with r the
// block and up how long c has been connected.
func (s *Server) restrictWhy(c *Client, kind string) (config.Restrict, bool) {
	if c.isOper() || c.user == nil {
		return config.Restrict{}, false
	}
	r, ok := s.cfg.RestrictFor(kind)
	if !ok {
		return r, false
	}
	now := time.Now()
	if r.ConnectTime.Duration > 0 && now.Sub(c.user.SignOn) >= r.ConnectTime.Duration {
		return r, false
	}
	if s.inAnyGroup(c.user, r.Except, now) {
		return r, false
	}
	return r, true
}

func secs(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second), 10) }

// restrictedCommand reports (and answers) a whole command c may not use yet.
func (s *Server) restrictedCommand(c *Client, cmd string) bool {
	r, stop := s.restrictWhy(c, strings.ToLower(cmd))
	if !stop {
		return false
	}
	if r.ConnectTime.Duration > 0 {
		s.reply(c, irc.ErrUnknownCommand, cmd, "You must be connected for at least "+secs(r.ConnectTime.Duration)+" seconds before you can use this command")
	} else {
		s.reply(c, irc.ErrUnknownCommand, cmd, "This command is disabled by the network administrator")
	}
	return true
}

// restrictedMessage is why c may not send a message (or notice) to a
// channel or a person yet, "" = it may.
func (s *Server) restrictedMessage(c *Client, verb string, toChannel bool) string {
	notice := verb == "NOTICE"
	kind, what, to := "private-message", "message", "user"
	if toChannel {
		kind, to = "channel-message", "channel"
	}
	if notice {
		kind = strings.Replace(kind, "message", "notice", 1)
		what = "notice"
	}
	r, stop := s.restrictWhy(c, kind)
	if !stop {
		return ""
	}
	if r.ConnectTime.Duration > 0 {
		return "You cannot send " + what + "s to " + to + "s until you've been connected for " + secs(r.ConnectTime.Duration) + " seconds or more"
	}
	return "Sending of " + what + "s to " + to + "s been disabled by the network administrators"
}

// restrictedCreate is why c may not make a new channel yet, "" = it may.
func (s *Server) restrictedCreate(c *Client) string {
	r, stop := s.restrictWhy(c, "channel-create")
	if !stop {
		return ""
	}
	if r.ConnectTime.Duration > 0 {
		return "You cannot create new channels until you have been connected for " + secs(r.ConnectTime.Duration) + " seconds or more."
	}
	return "Creation of new channels has been restricted by the network administrator."
}

// groupOfMask is the group a ~G: entry (maybe inside ~q: or ~t:) names,
// "" when there is none.
func groupOfMask(mask string) string {
	i := strings.LastIndex(mask, "~G:")
	if i < 0 {
		return ""
	}
	return mask[i+3:]
}

// Package server is the IRC server: it accepts connections, runs every
// command and keeps the network state.
//
// One goroutine (the loop) owns all state. Each connection has a reader
// goroutine that hands lines to the loop as closures, and a writer goroutine
// that drains the connection's send queue. Nothing but the loop touches
// state, so there are no locks around it.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/gate"
	"github.com/fhazal/beeircd/internal/history"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/tlsutil"
)

// Server is one running BeeIRCd.
type Server struct {
	cfg         *config.Config
	mailOK      mailTested // the last test mail that went through (Hive Panel)
	log         *log.Logger
	net         *state.Network
	clients     map[string]*Client // by UID, registered or not
	events      chan func()
	done        chan struct{}
	listeners   []listener
	created     time.Time
	whowas      []whowasEntry
	whowasDirty bool // entries not saved yet (whowasdb.go)
	whowasSaved time.Time
	rpc         rpcState                 // the JSON-RPC admin API (rpc.go)
	jump        *jumpServer              // JUMPSERVER: where people are sent, nil = off
	targetFlood map[string]*[3]targetWin // [targetfloodprot]: messages to each channel and person
	spamRep     spamReports              // [[spamreport]]: recent reports (spamreport.go)
	targetSwept time.Time
	identPort   int // where ident servers listen (113; tests change it)
	maxLocal    int
	maxGlobal   int // most people on the network at once (LUSERS)
	// Hive Panel Spotlight (spotlight.go): when each person last talked
	// in each channel (times only), and today's most people at once.
	talk       map[*state.Channel]map[string]int64
	talkRoom   map[*state.Channel]*roomTalk // lines per minute and order of the last line
	talkSeq    uint64
	talkSwept  time.Time
	dayPeak    int
	dayPeakAt  time.Time
	toKill     []*Client
	local      int              // registered clients here
	perIP      map[string]int   // connections per IP (session limit)
	opers      map[*Client]bool // opered clients here (server notices)
	dirty      []*Client        // clients with output to wake their writer for
	sinceFlush int              // loop jobs since the last flushWrites
	msgSeq     uint64
	batchSeq   uint64
	sinks      []func(state.Event) // get every event after it was applied
	beforeEmit func(state.Event)   // tests: runs before each event
	timedBans  []timedBan          // ~t: channel list entries waiting to lift
	// Channel modes: flood guard counters (by folded channel),
	// parsed +f values, flood modes waiting to lift, +J rejoin blocks.
	floods      map[string]*chanFloodState
	floodCache  map[string]floodSet
	floodUnsets []floodUnset
	floodSwept  time.Time
	floodBoot   time.Duration // join floods aren't counted this long after start
	rejoinBlock map[string]time.Time
	// held are the clients with lines waiting for a password check (O1).
	held map[*Client]struct{}
	hist histState // channel history (+H, CHATHISTORY)
	// marks are the read markers of accounts (draft/read-marker).
	marks map[markKey]time.Time
	ml    *mlOut // the multiline message being delivered
	// recent are the last minutes' messages, for REDACT.
	recent recentMsgs
	// 7a connect throttle and unregistered caps; throttleSkip says which
	// IPs skip them (LAN), replaceable in tests.
	throttle     connThrottle
	throttleSkip func(ip string) bool
	noticeAt     map[string]time.Time // snoticeEvery
	// Control socket, reloadable certificate, today's safety counts.
	ctl         net.Listener
	certs       *tlsutil.Reloader
	certChecked time.Time
	certErr     string
	safe        safetyState
	acme        acmeState                   // 7c Let's Encrypt renewal
	upd         updState                    // 7e daily release check
	geo         geoState                    // country and ASN lookups
	quitReason  string                      // set by `beeircd update` before it restarts the server
	chatKeys    map[string]chatKey          // one-time SASL keys for the Hive Panel's Chat tab (chatkey.go)
	watchers    map[string]map[*Client]bool // MONITOR: folded nick -> clients watching it
	loop        loopStats                   // how long each piece of loop work took
	links       linkState                   // server links
	netjoin     *netjoinBatch               // set while a link's burst is handled
	netsplit    *netjoinBatch               // set while the users of a split server quit
	origin      *linkOrigin                 // where the next emitted event came from
	banFrom     *linkConn                   // the link a ban change came from, while it is applied
	wg          sync.WaitGroup
	hand        handState // passing the clients on to the next server process (handover.go)

	// Services. The store is shared: the server reads oper entries and
	// SASL accounts from it, services own the rest.
	store     *store.Store
	svc       *services.Services
	adminServ *state.User // AdminServ is the server's own bot

	tlsConf    *tls.Config
	lmu        sync.Mutex // guards listeners against Addrs from other goroutines
	stopAfter  int        // stopRestart or stopDie once AdminServ asked
	stopReason string

	// acc runs the client ports' accept loops in one process. Behind the
	// gate (internal/gate) the gate holds the client ports instead; gate
	// is nil when this process holds them itself.
	acc       *acceptor
	gate      *gate.Child
	certFiles *gate.TLSFiles // the certificate the gate loads for TLS ports
	certGen   int            // bumped after each certificate reload, for the gate
	gateDeny  gateDenyState  // the IPs the gate refuses before TLS (gatedeny.go)

	// resolve looks up a hostname for an IP; replaceable in tests.
	resolve func(ctx context.Context, ip string) (string, bool)
	// lookupA answers DNSBL queries; replaceable in tests.
	lookupA func(ctx context.Context, name string) ([]string, error)
	// dnsblSkip says which IPs are never looked up; replaceable in tests.
	dnsblSkip func(ip string) bool
	dnsbl     dnsblState

	// panelGone keeps the password hash of oper entries the Hive Panel
	// removed, so its Undo brings the password back too.
	panelGone map[int64]string

	rep        repState        // reputation scores (reputation.go)
	nut        newUserThrottle // [connthrottle] counts (secgroup.go)
	lastGroups time.Time       // when everyone's security groups were last worked out
}

type listener struct {
	net.Listener // plain TCP; TLS is added per connection
	tls          bool
	addr         string // as written in the config
	proxy        bool   // PROXY protocol header first (WebSocket: X-Forwarded-For)
	proxyFrom    []*net.IPNet
	websocket    bool
	origins      []string
	tlsConf      *tls.Config // captured: accept goroutines must not read Server.tlsConf
	conf         config.Listen
}

// newListener sets up a client port as conf says, on ln.
func newListener(conf config.Listen, ln net.Listener, tlsConf *tls.Config) listener {
	l := listener{Listener: ln, tls: conf.TLS, addr: conf.Address, proxy: conf.Proxy, tlsConf: tlsConf,
		websocket: conf.WebSocket, origins: conf.Origins, conf: conf}
	for _, m := range conf.ProxyFrom {
		n, _ := config.ParseCIDR(m) // checked by config.Check
		l.proxyFrom = append(l.proxyFrom, n)
	}
	return l
}

const (
	stopRestart  = 1
	stopDie      = 2
	stopHandover = 3 // the clients went to the next server process (handover.go)
)

// ErrRestart is returned by Serve when an admin asked for a restart.
var ErrRestart = errors.New("restart requested")

// New opens the configured ports. Call Serve to start answering.
func New(cfg *config.Config, logger *log.Logger) (*Server, error) {
	return newServer(cfg, logger, nil, nil)
}

// NewBehindGate is New for the server process the gate runs: the gate
// (child's other end) holds the client ports, this process the rest. When
// the gate passes on the clients of the server process before this one,
// they are taken over (handover.go); ErrHandoverBroken means that broke
// half-way and the process should end.
func NewBehindGate(cfg *config.Config, logger *log.Logger, child *gate.Child) (*Server, error) {
	var r *resume
	if h := child.Handover(); h != nil {
		r = resumeFromGate(child, h)
	}
	return newServer(cfg, logger, child, r)
}

func newServer(cfg *config.Config, logger *log.Logger, child *gate.Child, r *resume) (*Server, error) {
	s := &Server{
		gate:         child,
		hand:         handState{freeze: make(chan struct{})},
		cfg:          cfg,
		log:          logger,
		net:          state.NewNetwork(cfg.Server.SID),
		clients:      make(map[string]*Client),
		watchers:     make(map[string]map[*Client]bool),
		perIP:        make(map[string]int),
		opers:        make(map[*Client]bool),
		events:       make(chan func(), 1024),
		done:         make(chan struct{}),
		created:      time.Now(),
		floods:       make(map[string]*chanFloodState),
		floodCache:   make(map[string]floodSet),
		floodBoot:    floodBootDelay,
		rejoinBlock:  make(map[string]time.Time),
		held:         make(map[*Client]struct{}),
		resolve:      lookupHost,
		lookupA:      lookupA,
		dnsblSkip:    dnsblSkipped,
		throttle:     newConnThrottle(),
		throttleSkip: dnsblSkipped,
		noticeAt:     make(map[string]time.Time),
		dnsbl:        dnsblState{cache: make(map[string]dnsblResult), hits: make(map[string]int), off: make(map[string]bool)},
	}
	s.acc = &acceptor{log: logger, wg: &s.wg, done: s.done, hand: s.handToLoop}
	if err := os.MkdirAll(filepath.Dir(cfg.Services.Database), 0o750); err != nil {
		return nil, err
	}
	irc.SetCasemapping(cfg.Server.Casemapping) // before any name is stored
	s.setupHistory()
	db, err := store.Open(cfg.Services.Database)
	if err != nil {
		return nil, err
	}
	s.store = db
	s.loadReadMarkers()
	s.loadReputation(time.Now())
	s.loadWhowas(time.Now())
	for _, n := range db.Notes() {
		logger.Printf("services database: %s", n)
	}
	svc, err := services.New(host{s}, cfg, logger, s.net, db)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("services database: %w", err)
	}
	s.svc = svc
	svc.OnSecretDone(s.releaseHeld)
	svc.OnBanChange(s.linkBanChanged)
	svc.OnSpamChange(s.linkSpamChanged)
	svc.SetGeoLookup(func(ip string) (string, uint32) {
		if !s.cfg.GeoIP.On() {
			return "", 0
		}
		in := s.geo.set.Lookup(ip)
		return in.Country, in.ASN
	})
	svc.OnOperData(func() { s.syncQlines(); s.syncExcepts(); s.gateDenyChanged() })
	s.sinks = append(s.sinks, svc.Event)
	svc.OnServerHelp(s.helpLines)
	svc.Start()
	s.adminServ = svc.AddBot("AdminServ", "as", "Admin Services",
		"AdminServ changes the server while it runs; changes are saved to beeircd.conf. Commands:", 'a', s.adminServCommands())
	svc.AddCommands("OperServ", s.operServExtras())
	svc.SyncLogChannel("")
	if cfg.Services.Admin != "" && len(cfg.Services.AdminHosts) == 0 {
		logger.Printf("warning: [services] admin_hosts is empty, so the admin %s may /oper from any host (with the oper password)", cfg.Services.Admin)
		if cfg.Services.AdminPassword == "" {
			logger.Printf("warning: [services] admin_password is empty too: %s can't /oper until it is set (beeircd mkpasswd, then rehash)", cfg.Services.Admin)
		}
	}
	svc.Flush()
	var tlsConf *tls.Config
	if cfg.NeedsTLS() {
		var err error
		// With Let's Encrypt a stand-in self-signed pair lets the TLS
		// ports open at once; the real one replaces it in the background.
		files := gate.TLSFiles{Cert: cfg.TLS.Cert, Key: cfg.TLS.Key, SelfSigned: cfg.TLS.SelfSigned || cfg.TLS.ACME, Host: cfg.TLS.Domains(cfg.Server.Name)[0]}
		certs, err := tlsutil.NewReloader(files.Cert, files.Key, files.SelfSigned, files.Host)
		if err != nil {
			db.Close()
			return nil, err
		}
		s.certs, s.certChecked, s.certFiles = certs, time.Now(), &files
		tlsConf = certs.Config()
		s.tlsConf = tlsConf
	}
	if err := s.openPorts(cfg.Listen); err != nil {
		s.closeListeners(false)
		db.Close()
		return nil, err
	}
	if err := s.linkSetup(); err != nil {
		s.closeListeners(false)
		db.Close()
		return nil, err
	}
	// Without the socket the server still runs; only the admin commands
	// can't reach it.
	if err := s.openControl(); err != nil {
		logger.Printf("warning: %v; beeircd status, backup and rehash won't reach this server", err)
	}
	if err := s.openRPC(); err != nil {
		s.closeRPC()
		s.closeControl()
		s.closeListeners(false)
		db.Close()
		return nil, err
	}
	if r != nil {
		// Last, when nothing else can stop this server from starting.
		if err := s.takeOver(r); err != nil {
			s.closeRPC()
			s.closeControl()
			s.closeListeners(false)
			db.Close()
			return nil, err
		}
	}
	return s, nil
}

// Addrs returns the address of each open port, in config order.
func (s *Server) Addrs() []net.Addr {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	out := make([]net.Addr, len(s.listeners))
	for i, l := range s.listeners {
		out[i] = l.Addr()
	}
	return out
}

// Serve runs until ctx is cancelled, then closes every connection.
func (s *Server) Serve(ctx context.Context) error {
	s.lmu.Lock()
	if s.gate != nil {
		s.wg.Add(1)
		go s.gateLoop()
	} else {
		for _, l := range s.listeners {
			s.wg.Add(1)
			go s.acceptLoop(l)
		}
	}
	s.lmu.Unlock()
	if s.links.ln != nil {
		s.wg.Add(1)
		go s.linkAcceptLoop(s.links.ln)
	}
	if s.ctl != nil {
		s.wg.Add(1)
		go s.controlLoop()
	}
	s.startRPC()
	if s.cfg.TLS.ACME && s.certs != nil {
		s.wg.Add(1)
		go s.acmeLoop(s.acmeConfig())
	}
	s.startUpdateCheck()
	s.startGeoIP()
	s.startPlaceLookup()
	s.log.Printf("%s ready on %d port(s)", s.cfg.Server.Name, len(s.listeners))
	tick := time.NewTicker(s.tickEvery())
	defer tick.Stop()
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	// Links get their own 1 s tick: autoconnect and pings shouldn't wait
	// for the client tick, which can be 15 s.
	var linkTick <-chan time.Time
	if s.links.ln != nil {
		lt := time.NewTicker(time.Second)
		defer lt.Stop()
		linkTick = lt.C
		s.linkTick(time.Now())
	}
	s.svc.Expire(time.Now())
	for {
		select {
		case <-ctx.Done():
			reason := "Server shutting down"
			if s.quitReason != "" {
				reason = s.quitReason
			}
			s.shutdown(reason)
			return nil
		case f := <-s.events:
			start := time.Now()
			s.runSafe(f)
			s.svc.Flush()
			s.loop.add(time.Since(start))
			s.reap()
			// Wake writers when the batch is done, or every 64 jobs so a
			// busy server never holds output back for long.
			if s.sinceFlush++; s.sinceFlush >= 64 {
				s.flushWrites()
			} else if len(s.events) == 0 {
				// Let readers with lines waiting hand them in first, so
				// more work lands in this batch (InspIRCd handles every
				// ready socket in one pass).
				runtime.Gosched()
				if len(s.events) == 0 {
					s.flushWrites()
				}
			}
			if s.stopAfter == stopHandover {
				s.finishHandover()
				return ErrHandover
			}
			if s.stopAfter != 0 {
				reason := "Server shutting down"
				if s.stopAfter == stopRestart {
					reason = "Server restarting"
				}
				if s.stopReason != "" {
					reason += " (" + s.stopReason + ")"
				}
				s.shutdown(reason)
				if s.stopAfter == stopRestart {
					return ErrRestart
				}
				return nil
			}
		case now := <-tick.C:
			s.checkTimeouts(now)
			s.expireTimedBans(now)
			s.floodTick(now)
			s.historyTick(now)
			s.throttleTick(now)
			s.repTick(now)
			s.whowasTick(now)
			s.antiSpamTick(now)
			s.groupTick(now)
			s.certTick(now)
			s.svc.Tick(now)
			s.svc.ExpireDue(now)
			s.reap()
			s.flushWrites()
		case now := <-linkTick:
			s.notePeakGlobal() // people coming in over links
			s.linkTick(now)
			s.svc.ExpireDue(now)
			s.reap()
			s.flushWrites()
		case now := <-hourly.C:
			s.svc.Expire(now)
			s.reap()
			s.flushWrites()
		}
	}
}

// flushWrites wakes the writer of every client that has new output.
func (s *Server) flushWrites() {
	for _, c := range s.dirty {
		c.dirty = false
		select {
		case c.notify <- struct{}{}:
		default:
		}
	}
	clear(s.dirty)
	s.dirty = s.dirty[:0]
	s.sinceFlush = 0
}

// tickEvery checks timeouts often enough for the shortest one.
func (s *Server) tickEvery() time.Duration {
	l := s.cfg.Limits
	d := min(l.PingInterval.Duration, l.PingTimeout.Duration, l.RegisterTimeout.Duration, s.cfg.Services.IdentifyWithin.Duration, s.cfg.Services.KillQuick.Duration)
	d /= 4
	switch {
	case d < 20*time.Millisecond:
		d = 20 * time.Millisecond
	case d > 15*time.Second:
		d = 15 * time.Second
	}
	return d
}

// acceptor runs the accept loops of the client ports and the slow first
// steps (PROXY header, TLS wrap, WebSocket upgrade) off the loop. hand gets
// each connection once it is ready for IRC: the server's loop in one
// process, or the server process behind the gate (Front). False from hand
// means it was not taken (stopping); the acceptor then closes it. refuse
// (the gate's Front only) closes a client the server refuses anyway
// before any TLS or WebSocket work: on TLS and WebSocket ports, once the
// client's address is known (after a PROXY header). On a WebSocket port
// behind a proxy the address comes with the HTTP request: refuseIP does it
// there.
type acceptor struct {
	log    *log.Logger
	wg     *sync.WaitGroup
	done   <-chan struct{}
	hand   func(conn net.Conn, isTLS bool) bool
	refuse func(conn net.Conn, l listener) bool
	// refuseIP (the gate only) does the same for the visitor address a
	// proxy gives on a WebSocket port, once the HTTP request is read.
	refuseIP func(ip net.IP, conn net.Conn, l listener) bool
}

// acceptLoop starts the accept loop of one client port.
func (s *Server) acceptLoop(l listener) { s.acc.acceptLoop(l) }

func (a *acceptor) acceptLoop(l listener) {
	defer a.wg.Done()
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			a.log.Printf("accept: %v", err)
			select {
			case <-time.After(100 * time.Millisecond):
				continue
			case <-a.done:
				return
			}
		}
		// Nagle on, like InspIRCd and UnrealIRCd: the kernel merges the many
		// small lines a busy channel sends into fewer packets. Go turns it
		// off by default, which costs a packet (and a trip through the
		// firewall) per line.
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.SetNoDelay(false)
		}
		if a.refuse != nil && !l.proxy && (l.tls || l.websocket) && a.refuse(conn, l) {
			continue
		}
		if l.websocket {
			a.wg.Add(1)
			go a.acceptWebSocket(conn, l)
			continue
		}
		if l.proxy {
			a.wg.Add(1)
			go a.acceptProxied(conn, l)
			continue
		}
		if l.tls {
			conn = tls.Server(conn, l.tlsConf)
		}
		if !a.hand(conn, l.tls) {
			conn.Close()
			return
		}
	}
}

// handToLoop gives a ready client connection to the loop; false once the
// server is stopping.
func (s *Server) handToLoop(conn net.Conn, isTLS bool) bool {
	select {
	case s.events <- func() { s.newClient(conn, isTLS) }:
		return true
	case <-s.done:
		return false
	}
}

// post hands f to the loop; it gives up when the server is stopping.
func (s *Server) post(f func()) {
	select {
	case s.events <- f:
	case <-s.done:
	}
}

// closeListeners closes the ports and the gate link. With closeGatePorts
// (a real stop) the gate closes its client ports too; without it (newServer
// failed) the gate keeps them for the next server it starts.
func (s *Server) closeListeners(closeGatePorts bool) {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	for _, l := range s.listeners {
		l.Close()
	}
	if s.gate != nil {
		if closeGatePorts {
			s.gate.Sync(gate.Spec{})
		}
		s.gate.Close()
	}
}

func (s *Server) shutdown(reason string) {
	s.log.Printf("stopping: %s", reason)
	snap := s.historySnapshot() // before everyone quits and channels go
	close(s.done)
	s.closeListeners(true)
	s.closeLinks(reason)
	s.closeControl()
	s.closeRPC()
	for _, c := range s.clients {
		s.quit(c, reason)
	}
	s.finishStop(snap)
}

// finishStop is the end of every stop: it waits for the connections to
// close, saves what is kept across restarts and closes the database.
func (s *Server) finishStop(snap history.Snapshot) {
	finished := make(chan struct{})
	go func() { s.wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		s.log.Printf("some connections did not close in time")
	}
	s.saveHistorySnapshot(snap)
	s.svc.SaveSeen()
	s.saveReputation(time.Now())
	s.saveWhowas(time.Now())
	s.svc.CloseOutside()
	s.svc.CloseLogFile()
	if err := s.store.Close(); err != nil {
		s.log.Printf("closing services database: %v", err)
	}
	s.log.Printf("%s stopped", s.cfg.Server.Name)
}

// reap disconnects clients whose send queue overflowed.
func (s *Server) reap() {
	s.reapLinks()
	for len(s.toKill) > 0 {
		kill := s.toKill
		s.toKill = nil
		for _, c := range kill {
			s.quit(c, "SendQ exceeded")
		}
	}
}

func (s *Server) checkTimeouts(now time.Time) {
	lim := s.cfg.Limits
	for _, c := range s.clients {
		if c.closed {
			continue
		}
		if !c.registered {
			if c.authHeld {
				if now.After(c.authUntil) {
					s.authExpired(c)
				}
				continue
			}
			if now.Sub(c.connectedAt) > lim.RegisterTimeout.Duration {
				s.quit(c, "Registration timed out")
			}
			continue
		}
		if c.pingSent.IsZero() {
			if now.Sub(c.lastRecv) > lim.PingInterval.Duration {
				c.pingSent = now
				c.send("PING :" + s.cfg.Server.Name)
			}
		} else if now.Sub(c.pingSent) > lim.PingTimeout.Duration {
			s.quit(c, fmt.Sprintf("Ping timeout: %d seconds", int(now.Sub(c.lastRecv).Seconds())))
		}
	}
}

// lookupHost does a reverse lookup and keeps the name only when it points
// back at the same IP.
func lookupHost(ctx context.Context, ip string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return "", false
	}
	name := trimDot(names[0])
	if !validHostname(name) {
		return "", false
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		return "", false
	}
	for _, a := range addrs {
		if a == ip {
			return name, true
		}
	}
	return "", false
}

func trimDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}

func validHostname(h string) bool {
	if h == "" || len(h) > 63 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

package server

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
)

// Server notice letters (snomasks), with InspIRCd 4's meanings. An oper
// with user mode +s gets the server notices whose letter is in their mask.
//
//	a announcements and everything else    r rehash
//	c/C client connects here / elsewhere   q/Q quits here / elsewhere
//	k/K kills here / for other servers     o/O opers here / elsewhere
//	x/X bans set here / from other servers f spam filter
//	d DNSBL                                l/L server links / further away
//	n/N nick changes here / elsewhere      t STATS requests
//	g/G oper chat (GLOBOPS) here / elsewhere
//	v oper override
const (
	// snomaskLetters are all the letters a mask may hold.
	snomaskLetters = "acdfgklnoqrtvxCGKLNOQX"
	// snomaskDefault is what +s without letters gives: everything opers
	// got before snomasks, so n, N, t, C, Q and v are off.
	snomaskDefault = "acdfgkloqrxGKLOX"
)

// snoCategory is the word that starts a server notice with letter, like
// InspIRCd 4 ("*** CONNECT: Client connecting ..."): a capital letter is the
// same news from another server, so only the letters InspIRCd words that way
// get a REMOTE prefix.
func snoCategory(letter byte) string {
	switch letter {
	case 'c':
		return "CONNECT"
	case 'C':
		return "REMOTECONNECT"
	case 'q':
		return "QUIT"
	case 'Q':
		return "REMOTEQUIT"
	case 'o', 'O':
		return "OPER"
	case 'x', 'X':
		return "XLINE"
	case 'k', 'K':
		return "KILL"
	case 'r':
		return "REHASH"
	case 't':
		return "STATS"
	case 'l':
		return "LINK"
	case 'L':
		return "REMOTELINK"
	case 'f':
		return "FILTER"
	case 'd':
		return "DNSBL"
	case 'n':
		return "NICK"
	case 'N':
		return "REMOTENICK"
	case 'g', 'G':
		return "GLOBOPS"
	case 'v':
		return "OVERRIDE"
	}
	return "ANNOUNCEMENT"
}

// applySnomask changes the mask cur by change: "+cq-k" adds c and q and
// takes k away, "cqk" (no sign) adds, "+*" adds every letter and "-*" takes
// them all away. Unknown letters are left out. The
// result lists the letters lowercase first, then uppercase.
func applySnomask(cur, change string) string {
	var set [128]bool
	for i := 0; i < len(cur); i++ {
		set[cur[i]&0x7f] = true
	}
	add := true
	for i := 0; i < len(change); i++ {
		switch l := change[i]; {
		case l == '+':
			add = true
		case l == '-':
			add = false
		case l == '*':
			for j := 0; j < len(snomaskLetters); j++ {
				set[snomaskLetters[j]] = add
			}
		case strings.IndexByte(snomaskLetters, l) >= 0:
			set[l] = add
		}
	}
	var b strings.Builder
	for _, from := range []byte{'a', 'A'} {
		for l := from; l < from+26; l++ {
			if set[l] && strings.IndexByte(snomaskLetters, l) >= 0 {
				b.WriteByte(l)
			}
		}
	}
	return b.String()
}

// snoMask is c's server notice mask: its own letters, or the default when
// it has +s without any set (a +s that came another way than MODE or
// /OPER).
func (c *Client) snoMask() string {
	if c.snomask == "" {
		return snomaskDefault
	}
	return c.snomask
}

// wantsSno reports whether c gets server notices with letter.
func (c *Client) wantsSno(letter byte) bool {
	return c.user != nil && c.isOper() && c.user.Modes['s'] && strings.IndexByte(c.snoMask(), letter) >= 0
}

// replySnomask sends c its mask as 008, like InspIRCd.
func (s *Server) replySnomask(c *Client) {
	s.reply(c, irc.RplSnomask, "+"+c.snoMask(), "Server notice mask")
}

// snoSubsystem is the admin API log subsystem for notices with letter
// ("" lets rpcLog tell by the text).
func snoSubsystem(letter byte) string {
	switch letter {
	case 'l', 'L':
		return "link"
	case 'c':
		return "connect"
	case 'q':
		return "quit"
	}
	return ""
}

// setUserModeLine is setUserModes for a mode line from beeircd.conf or an
// API: "+s +cq" is the modes and then their arguments.
func (s *Server) setUserModeLine(c *Client, srcUID, line string) bool {
	w := strings.Fields(line)
	if len(w) == 0 {
		return s.setUserModes(c, srcUID, "")
	}
	return s.setUserModes(c, srcUID, w[0], w[1:]...)
}

// snoWho is how a server notice names u, like InspIRCd 4: its real mask
// and IP, "nick (ident@host) [ip]".
func snoWho(u *state.User) string {
	return u.Nick + " (" + u.TrueIdent() + "@" + u.RealHost + ") [" + u.IP + "]"
}

// snoRealMask is u's real mask, "nick!ident@host", the way InspIRCd 4's
// connect, quit and kill notices name a user (GetRealMask).
func snoRealMask(u *state.User) string {
	return u.Nick + "!" + u.TrueIdent() + "@" + u.RealHost
}

// snoMaskIP is the real mask and IP, "nick!ident@host (ip)", as InspIRCd 4's
// connect and quit notices give them.
func snoMaskIP(u *state.User) string {
	return snoRealMask(u) + " (" + u.IP + ")"
}

// snoDate is a time the way InspIRCd 4's notices give it ("Thu 19 Nov 2026
// 11:00:00"), in UTC.
func snoDate(t time.Time) string {
	return t.UTC().Format("Mon 2 Jan 2006 15:04:05")
}

// connClass is the class a connect notice names: BeeIRCd has no connect
// classes, so it is the user's first security group (known-users or
// unknown-users).
func connClass(u *state.User) string {
	if len(u.Groups) > 0 {
		return u.Groups[0]
	}
	return "unknown-users"
}

// snoOperUp is InspIRCd 4's oper-up notice after who (snoWho): "is now a
// server operator of type <b>Network Administrator</b> (using account
// <b>name</b>)." (core_oper.cpp), without the account part when there is
// none (a remote oper, opertype.cpp without ~name).
func snoOperUp(who, rank, account string) string {
	if account == "" {
		return who + " is now a server operator of type \x02" + rank + "\x02."
	}
	return who + " is now a server operator of type \x02" + rank + "\x02 (using account \x02" + account + "\x02)."
}

// operFail is the server notice for a failed /OPER as account by u,
// worded like InspIRCd 4: why says what went wrong ("they specified the
// wrong password").
func (s *Server) operFail(letter byte, u *state.User, account, why string) {
	s.sno(letter, "%s failed to log into the \x02%s\x02 oper account because %s.", snoWho(u), account, why)
}

// operFailWhy is the reason for operFail from the answer the services
// server gave a /OPER relayed to it. wrongPw is the [messages]
// reject_password text, matched as well as the built-in one.
func operFailWhy(answer, wrongPw string) string {
	switch {
	case answer == config.DefaultRejectPassword, answer == wrongPw:
		return "they specified the wrong password"
	case strings.HasPrefix(answer, "Too many wrong passwords"):
		return "they tried too many wrong passwords"
	case strings.HasPrefix(answer, "The login server can't be reached"):
		return "the login server can't be reached"
	case strings.HasPrefix(answer, "Your oper entry is disabled"):
		return "their oper account is disabled"
	case strings.HasPrefix(answer, "No oper password is set"):
		return "no oper password is set yet"
	case strings.HasPrefix(answer, "No oper entry for you from this host"):
		return "they are connecting from the wrong user@host"
	}
	return "the services server said: " + answer
}

// serverSynced reports whether the server with SID sid has finished its
// burst: notices about its users coming and going (C, Q, N, O) are left
// out while a link is bursting, like InspIRCd's quiet bursts.
func (s *Server) serverSynced(sid string) bool {
	r := s.links.servers[sid]
	return r != nil && r.synced
}

// snoBanAdded is InspIRCd's notice for a new ban: "nick added a timed
// G-line on mask, expires in 1 hour (on <date>): reason", or "a permanent
// G-line" when expires is zero. The time it names is the ban's own length,
// expires less setAt, like InspIRCd's ADDLINE duration.
func (s *Server) snoBanAdded(letter byte, by, kind, mask, reason string, setAt, expires time.Time) {
	if !expires.IsZero() {
		life := expires.Sub(setAt).Round(time.Second)
		if life < time.Second {
			life = time.Second
		}
		s.sno(letter, "%s added a timed %s on %s, expires in %s (on %s): %s",
			by, store.BanWord(kind), mask, longDuration(life), snoDate(expires), reason)
		return
	}
	s.sno(letter, "%s added a permanent %s on %s: %s", by, store.BanWord(kind), mask, reason)
}

// snoBanRemoved is InspIRCd's notice for a removed ban: "nick removed
// G-line on mask: reason" (ending at the mask when there is no reason).
func (s *Server) snoBanRemoved(letter byte, by, kind, mask, reason string) {
	if reason == "" {
		s.sno(letter, "%s removed %s on %s", by, store.BanWord(kind), mask)
		return
	}
	s.sno(letter, "%s removed %s on %s: %s", by, store.BanWord(kind), mask, reason)
}

// snoNick is InspIRCd's nick change notice, "User old changed their
// nickname to new": n for people here, N for people elsewhere (not while
// their server is still bursting). Services bots are left out.
func (s *Server) snoNick(u *state.User, old string) {
	if u.Service || old == u.Nick {
		return
	}
	sid := uidServer(u.UID)
	switch {
	case sid == s.cfg.Server.SID:
		s.snoOnly('n', "User "+old+" changed their nickname to "+u.Nick)
	case s.serverSynced(sid):
		s.snoOnly('N', "User "+old+" changed their nickname to "+u.Nick)
	}
}

// snoRemoteQuit is InspIRCd's notice for someone elsewhere leaving,
// "Client exiting on server X: nick!ident@host (ip) [reason]". Netsplits
// don't come here; neither do services bots or servers still bursting.
func (s *Server) snoRemoteQuit(u *state.User, reason string) {
	if u.Service || s.ours(u.UID) || !s.serverSynced(uidServer(u.UID)) {
		return
	}
	s.snoOnly('Q', "Client exiting on server "+u.Server+": "+snoMaskIP(u)+" ["+reason+"]")
}

package server

import (
	"fmt"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/spamfilter"
	"github.com/fhazal/beeircd/internal/store"
)

// The spam filter (after 1.0): every PRIVMSG, NOTICE,
// PART, QUIT, TOPIC and AWAY from a local person goes past the rules
// before the command runs, and so do nick!user@host:realname at connect
// and on a nick change. Opers and Exceptions (ELINE) are never filtered;
// [spamfilter] except channels neither.

// spamNoticeEvery is how often one rule may tell the opers.
const spamNoticeEvery = 10 * time.Second

// spamSkip reports whether c is never filtered.
func (s *Server) spamSkip(c *Client) bool {
	return c.isOper() || c.user == nil || c.user.Service || s.svc.SpamExempt(c.user) ||
		s.inAnyGroup(c.user, s.cfg.SpamFilter.ExceptGroups, time.Now())
}

// spamCheck runs the rules on m from c. It returns false when the command
// must not run at all; it may take targets or a reason out of m.
func (s *Server) spamCheck(c *Client, m *irc.Message) bool {
	set := s.svc.SpamSet()
	if set == nil || s.spamSkip(c) {
		return true
	}
	switch m.Command {
	case "PRIVMSG", "NOTICE":
		if len(m.Params) < 2 || m.Params[1] == "" {
			return true
		}
		var keep []string
		for _, target := range strings.Split(m.Params[0], ",") {
			name := strings.TrimLeft(target, s.rankPrefixes())
			t := byte(spamfilter.Private)
			switch {
			case irc.IsChannel(name) && m.Command == "NOTICE":
				t = spamfilter.ChannelNotice
			case irc.IsChannel(name):
				t = spamfilter.Channel
			case m.Command == "NOTICE":
				t = spamfilter.PrivateNotice
			}
			if irc.IsChannel(name) && s.cfg.SpamExcept(name) {
				keep = append(keep, target)
				continue
			}
			switch s.spamAct(c, t, target, m.Params[1]) {
			case spamPass:
				keep = append(keep, target)
			case spamGone:
				return false
			}
		}
		if len(keep) == 0 {
			return false
		}
		m.Params[0] = strings.Join(keep, ",")
	case "PART":
		if len(m.Params) < 2 || m.Params[1] == "" || s.allExcept(m.Params[0]) {
			return true
		}
		switch s.spamAct(c, spamfilter.Part, m.Params[0], m.Params[1]) {
		case spamStop:
			m.Params = m.Params[:1] // they still leave, without the text
		case spamGone:
			return false
		}
	case "QUIT":
		if len(m.Params) < 1 || m.Params[0] == "" {
			return true
		}
		switch s.spamAct(c, spamfilter.Quit, "", m.Params[0]) {
		case spamStop:
			m.Params = nil
		case spamGone:
			return false
		}
	case "TOPIC":
		if len(m.Params) < 2 || m.Params[1] == "" || s.cfg.SpamExcept(m.Params[0]) {
			return true
		}
		return s.spamAct(c, spamfilter.Topic, m.Params[0], m.Params[1]) == spamPass
	case "AWAY":
		if len(m.Params) < 1 || m.Params[0] == "" {
			return true
		}
		return s.spamAct(c, spamfilter.Away, "", m.Params[0]) == spamPass
	}
	return true
}

// allExcept reports whether every channel in list is on the except list.
func (s *Server) allExcept(list string) bool {
	for _, ch := range strings.Split(list, ",") {
		if !s.cfg.SpamExcept(ch) {
			return false
		}
	}
	return true
}

type spamOutcome int

const (
	spamPass spamOutcome = iota // nothing caught it, or only warned
	spamStop                    // this text is dropped
	spamGone                    // the person is gone or shunned: drop everything
)

// spamAct checks text for target letter t (to: the target, for notices)
// and carries out the first rule that catches it.
func (s *Server) spamAct(c *Client, t byte, to, text string) spamOutcome {
	r := s.svc.SpamSet().First(t, text)
	if r == nil || !spamfilter.Known(r.Action) {
		return spamPass
	}
	return s.spamDo(c, r, t, to, text)
}

// spamDo carries out rule r on c.
func (s *Server) spamDo(c *Client, r *spamfilter.Rule, t byte, to, text string) spamOutcome {
	now := time.Now()
	s.svc.SpamHit(r.ID, now)
	s.snoticeEvery("spamfilter:"+r.Key(), spamNoticeEvery, 'f', "%s", spamNotice(c, r, t, to, now))
	reason := r.Reason
	if r.Action != spamfilter.Warn {
		s.svc.LogBanHit("spamfilter", r.Match, c.logMask(c.nick), r.SetBy, reason)
	}
	switch r.Action {
	case spamfilter.Kill, spamfilter.TempShun, spamfilter.Shun, spamfilter.Gline, spamfilter.Kline, spamfilter.Gzline, spamfilter.Zline:
		s.autoSpamReport(c, reason)
	}
	switch r.Action {
	case spamfilter.Warn:
		return spamPass
	case spamfilter.Block:
		if t == spamfilter.Quit || t == spamfilter.Part {
			return spamStop // the quit or part still happens
		}
		s.stdReply(c, "FAIL", spamCommand(t), "SPAMFILTER_BLOCKED", "Your message to "+orStr(to, "the server")+" was blocked: "+reason, "")
		return spamStop
	case spamfilter.Kill:
		s.quit(c, "Spam filter: "+reason)
		return spamGone
	case spamfilter.TempShun:
		c.tempShun = true
		return spamGone
	case spamfilter.Shun:
		s.svc.SpamBan(store.BanShun, c.ip, reason, r.BanTime)
		return spamGone
	case spamfilter.Gline, spamfilter.Kline:
		s.svc.SpamBan(store.BanAkill, c.ip, reason, r.BanTime)
		s.banQuit(c, "Banned", reason)
		return spamGone
	case spamfilter.Gzline, spamfilter.Zline:
		s.svc.SpamBan(store.BanZline, c.ip, reason, r.BanTime)
		s.quit(c, "Z-lined: "+reason)
		return spamGone
	}
	return spamPass
}

// spamUser checks nick!user@host:realname (connect or nick change) and
// reports whether c may go on with nick.
func (s *Server) spamUser(c *Client, nick string) bool {
	set := s.svc.SpamSet()
	if set.Empty(spamfilter.User) || c.isOper() || s.svc.SpamExemptMask(c.ident, c.host, c.ip) {
		return true
	}
	ident, host, realname := c.ident, c.host, c.realname
	if c.user != nil {
		ident, host, realname = c.user.TrueIdent(), c.user.RealHost, c.user.Realname
	}
	r := set.First(spamfilter.User, nick+"!"+ident+"@"+host+":"+realname)
	if r == nil || !spamfilter.Known(r.Action) {
		return true
	}
	switch out := s.spamDo(c, r, spamfilter.User, "", nick); {
	case out == spamPass:
		return true
	case c.closed:
		return false
	case !c.registered && r.Action == spamfilter.Block:
		s.quit(c, "Spam filter: "+r.Reason) // a blocked nick can't connect
		return false
	case !c.registered && (r.Action == spamfilter.TempShun || r.Action == spamfilter.Shun):
		return true // in, but shunned
	case c.registered && r.Action == spamfilter.Block:
		s.reply(c, irc.ErrErroneusNickname, nick, "Nick refused by the spam filter: "+r.Reason)
	}
	return false
}

// spamNotice is InspIRCd's filter notice for rule r catching c: "nick
// had their message to #chat filtered as it matched <pattern> (<reason>)",
// "WARNING: nick's message to #chat matched ...", "nick was killed because
// ...", "nick!ident@host (ip) was G-lined for 1 hour (expires on <date>)
// because ...".
func spamNotice(c *Client, r *spamfilter.Rule, t byte, to string, now time.Time) string {
	nick := orStr(c.nick, "*")
	who := nick + "!" + orStr(c.ident, "*") + "@" + c.host + " (" + c.ip + ")"
	if c.user != nil {
		nick, who = c.user.Nick, snoWho(c.user)
	}
	msg := "message to " + to
	switch t {
	case spamfilter.Channel, spamfilter.Private, spamfilter.ChannelNotice, spamfilter.PrivateNotice:
	case spamfilter.User:
		msg = "NICK message"
	default:
		msg = strings.ToUpper(spamfilter.TargetWords[t]) + " message"
	}
	matched := fmt.Sprintf("matched %s (%s)", r.Match, r.Reason)
	banned := func(word string) string {
		if r.BanTime <= 0 {
			return fmt.Sprintf("%s was %s permanently because their %s %s", who, word, msg, matched)
		}
		return fmt.Sprintf("%s was %s for %s (expires on %s) because their %s %s",
			who, word, longDuration(r.BanTime), snoDate(now.Add(r.BanTime)), msg, matched)
	}
	switch r.Action {
	case spamfilter.Warn:
		return fmt.Sprintf("WARNING: %s's %s %s", nick, msg, matched)
	case spamfilter.Block:
		return fmt.Sprintf("%s had their %s filtered as it %s", nick, msg, matched)
	case spamfilter.Kill:
		return fmt.Sprintf("%s was killed because their %s %s", nick, msg, matched)
	case spamfilter.TempShun:
		return fmt.Sprintf("%s was shunned until they reconnect because their %s %s", who, msg, matched)
	case spamfilter.Shun:
		return banned("shunned")
	case spamfilter.Gline:
		return banned("G-lined")
	case spamfilter.Kline:
		return banned("K-lined")
	case spamfilter.Gzline, spamfilter.Zline:
		return banned("Z-lined")
	}
	return fmt.Sprintf("%s's %s %s", nick, msg, matched)
}

// spamCommand is the command a spam filter target letter comes from.
func spamCommand(t byte) string {
	switch t {
	case spamfilter.Channel, spamfilter.Private:
		return "PRIVMSG"
	case spamfilter.ChannelNotice, spamfilter.PrivateNotice:
		return "NOTICE"
	case spamfilter.Topic:
		return "TOPIC"
	case spamfilter.Away:
		return "AWAY"
	}
	return "*"
}

package server

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/spamfilter"
)

// /SPAMFILTER, UnrealIRCd's syntax (oper flag k):
//
//	/SPAMFILTER                                   lists the rules (= STATS F)
//	/SPAMFILTER add [-simple|-regex] [-force] <targets> <action> <ban-time|-> <reason> <match ...>
//	/SPAMFILTER del <id>                          or the same words as add
//	/SPAMFILTER test <targets> <text ...>         which rules would catch text
//
// The reason uses _ for spaces, as on UnrealIRCd. Without -force a rule
// that would also catch normal chat is refused (the safety net).

const rplStatsSpamF = "229" // UnrealIRCd RPL_STATSSPAMF

func init() {
	commands["SPAMFILTER"] = command{0, false, (*Server).cmdSpamfilter}
}

func (s *Server) cmdSpamfilter(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'k') {
		return
	}
	say := func(format string, a ...any) { s.notice(c, "*** Spamfilter: "+fmt.Sprintf(format, a...)) }
	p := m.Params
	if len(p) == 0 {
		s.statsSpam(c)
		s.reply(c, rplEndOfStats, "F", "End of /STATS report")
		return
	}
	switch strings.ToLower(p[0]) {
	case "add", "+":
		f, force, err := parseSpamAdd(p[1:])
		if err != nil {
			say("%v", err)
			say("Syntax: /SPAMFILTER add [-simple|-regex] [-force] <targets> <action> <ban-time|-> <reason> <match>")
			return
		}
		got, err := s.svc.AddSpamFilter(f, c.user.Nick, force)
		var safe *services.SafetyError
		switch {
		case errors.As(err, &safe):
			say("Not added: %v. Narrow the match, or add -force if you are sure.", err)
		case errors.Is(err, services.ErrSpamDuplicate):
			say("Rule %d is the same already.", got.ID)
		case err != nil:
			say("Not added: %v.", err)
		default:
			say("Added rule %d: %s", got.ID, services.Describe(got))
		}
	case "del", "-":
		if len(p) < 2 {
			say("Syntax: /SPAMFILTER del <id> (ids are in /STATS F), or the same words as add")
			return
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(p[1], "#"), 10, 64)
		if err != nil {
			// Not an id: the words of add name the rule, like InspIRCd.
			id, err = s.spamFindRule(p[1:])
			if err != nil {
				say("%v.", err)
				return
			}
		}
		f, err := s.svc.DelSpamFilter(id, c.user.Nick)
		if err != nil {
			say("%v.", err)
			return
		}
		say("Removed rule %d: %s", f.ID, services.Describe(f))
	case "test":
		if len(p) < 3 {
			say("Syntax: /SPAMFILTER test <targets> <text>")
			return
		}
		targets, err := spamfilter.NormTargets(p[1])
		if err != nil {
			say("%v.", err)
			return
		}
		text := strings.Join(p[2:], " ")
		hits := s.spamTest(targets, text)
		if len(hits) == 0 {
			say("Nothing would catch that.")
			return
		}
		for _, h := range hits {
			say("Rule %d would catch it (%s): %s", h.ID, spamfilter.TargetWords[h.target], services.Describe(h.Filter))
		}
	default:
		say("Use add, del or test. /STATS F lists the rules.")
	}
}

// spamFindRule is the id of the rule that the words of an add ("-simple p
// block - reason word") describe: the one with the same type, targets,
// action and match (the same reason and ban time first, when two differ).
func (s *Server) spamFindRule(words []string) (int64, error) {
	f, _, err := parseSpamAdd(words)
	if err != nil {
		if len(words) == 1 {
			return 0, fmt.Errorf("%q is not a rule id (ids are in /STATS F)", words[0])
		}
		return 0, err
	}
	if f.Targets, err = spamfilter.NormTargets(f.Targets); err != nil {
		return 0, err
	}
	if f.Reason == "" {
		f.Reason = "Spam is not allowed here"
	}
	var id int64
	for _, have := range s.svc.SpamFilters() {
		if have.Key() != f.Key() {
			continue
		}
		if have.Reason == f.Reason && have.BanTime == f.BanTime {
			return have.ID, nil
		}
		if id == 0 {
			id = have.ID
		}
	}
	if id == 0 {
		return 0, errors.New("there is no spam filter like that (ids are in /STATS F)")
	}
	return id, nil
}

type spamTestHit struct {
	spamfilter.Filter
	target byte
}

// spamTest is every rule that would catch text for any of targets.
func (s *Server) spamTest(targets, text string) []spamTestHit {
	var out []spamTestHit
	seen := map[int64]bool{}
	set := s.svc.SpamSet()
	for i := 0; i < len(targets); i++ {
		for _, r := range set.All(targets[i], text) {
			if !seen[r.ID] {
				seen[r.ID] = true
				out = append(out, spamTestHit{r.Filter, targets[i]})
			}
		}
	}
	return out
}

// parseSpamAdd reads the words after "add".
func parseSpamAdd(p []string) (spamfilter.Filter, bool, error) {
	f := spamfilter.Filter{Type: spamfilter.Simple}
	force := false
	for len(p) > 0 && strings.HasPrefix(p[0], "-") && len(p[0]) > 1 {
		switch strings.ToLower(p[0]) {
		case "-simple":
			f.Type = spamfilter.Simple
		case "-regex":
			f.Type = spamfilter.Regex
		case "-force":
			force = true
		default:
			return f, false, fmt.Errorf("%s is not an option (-simple, -regex, -force)", p[0])
		}
		p = p[1:]
	}
	if len(p) < 5 {
		return f, false, errors.New("not enough words")
	}
	f.Targets, f.Action = p[0], strings.ToLower(p[1])
	if p[2] != "-" && p[2] != "0" {
		d, err := spamDuration(p[2])
		if err != nil {
			return f, false, err
		}
		f.BanTime = d
	}
	f.Reason = spamfilter.DecodeReason(p[3])
	f.Match = strings.Join(p[4:], " ")
	return f, force, nil
}

// spamDuration reads 1d, 2h, 30m or seconds.
func spamDuration(v string) (time.Duration, error) {
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second, nil
	}
	d, err := parseShortDuration(v)
	if err != nil || d < time.Minute {
		return 0, fmt.Errorf("%q is not a ban time (like 30m, 1h, 1d, - for until removed)", v)
	}
	return d, nil
}

// parseShortDuration reads 1w2d3h4m5s.
func parseShortDuration(v string) (time.Duration, error) {
	var total time.Duration
	n := 0
	digits := false
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if ch >= '0' && ch <= '9' {
			n = n*10 + int(ch-'0')
			digits = true
			if n > 1e7 {
				return 0, errors.New("too long")
			}
			continue
		}
		unit := map[byte]time.Duration{'w': 7 * 24 * time.Hour, 'd': 24 * time.Hour, 'h': time.Hour, 'm': time.Minute, 's': time.Second}[ch|0x20]
		if unit == 0 || !digits {
			return 0, errors.New("bad duration")
		}
		total += time.Duration(n) * unit
		n, digits = 0, false
	}
	if digits || total == 0 {
		return 0, errors.New("bad duration")
	}
	return total, nil
}

// statsSpam is STATS F: one 229 line per rule, UnrealIRCd's fields
// (F type targets action setby expire setat ban-time reason :match) with
// BeeIRCd's rule id and hit count before the match.
func (s *Server) statsSpam(c *Client) {
	now := time.Now()
	for _, f := range s.svc.SpamFilters() {
		exp := "0"
		if !f.Expires.IsZero() {
			exp = strconv.FormatInt(int64(f.Expires.Sub(now)/time.Second), 10)
		}
		h := s.svc.SpamHitsOf(f.ID)
		s.reply(c, rplStatsSpamF, "F", f.Type, f.Targets, f.Action, f.SetBy, exp,
			strconv.FormatInt(int64(now.Sub(f.SetAt)/time.Second), 10), strconv.FormatInt(int64(f.BanTime/time.Second), 10),
			spamfilter.EncodeReason(f.Reason), fmt.Sprintf("#%d", f.ID), strconv.Itoa(h.Count), f.Match)
	}
}

package server

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/link"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/spamfilter"
)

// Spam filter rules over links: UnrealIRCd's TKL F, the same to BeeIRCd
// and UnrealIRCd 6 servers. Every change goes to every link, the burst
// sends the whole list, and each server checks its own people.

// spamItem writes rule f for the wire.
func (s *Server) spamItem(f spamfilter.Filter, add bool) *link.SpamFilter {
	it := &link.SpamFilter{Source: s.cfg.Server.SID, Add: add, Targets: f.Targets, Action: spamfilter.ActionLetter(f.Action),
		SetBy: orStr(f.SetBy, s.cfg.Server.Name), SetAt: f.SetAt.Unix(), BanTime: int64(f.BanTime / time.Second),
		Reason: f.Reason, MatchType: f.Type, Match: f.Match}
	if !f.Expires.IsZero() {
		it.Expires = f.Expires.Unix()
	}
	return it
}

// linkSpamChanged sends a rule change of ours to every link (services
// call it, see OnSpamChange).
func (s *Server) linkSpamChanged(f spamfilter.Filter, add bool) {
	if spamfilter.ActionLetter(f.Action) == 0 {
		return
	}
	it := s.spamItem(f, add)
	for _, o := range s.upLinks(nil) {
		for _, line := range o.codecOf().Encode(it) {
			o.send(line)
		}
	}
}

// spamBurst is the rule list for a new link.
func (s *Server) spamBurst(l *linkConn) []string {
	var out []string
	cd := l.codecOf()
	for _, f := range s.svc.SpamFilters() {
		if spamfilter.ActionLetter(f.Action) != 0 {
			out = append(out, cd.Encode(s.spamItem(f, true))...)
		}
	}
	return out
}

// remoteSpam is a TKL F from l: kept, used here and passed on.
func (s *Server) remoteSpam(l *linkConn, raw irc.Message, it *link.SpamFilter) {
	action := spamfilter.ActionOf(it.Action)
	if action == "" || (it.MatchType != spamfilter.Simple && it.MatchType != spamfilter.Regex) {
		for _, o := range s.upLinks(l) {
			o.send(raw.String()) // not ours to keep; servers further on may know it
		}
		return
	}
	f := spamfilter.Filter{Type: it.MatchType, Match: it.Match, Targets: it.Targets, Action: action,
		BanTime: time.Duration(it.BanTime) * time.Second, Reason: irc.Truncate(it.Reason, 4*spamfilter.MaxReason),
		SetBy: it.SetBy, SetAt: time.Unix(it.SetAt, 0)}
	if it.SetAt == 0 {
		f.SetAt = time.Now()
	}
	if it.Expires > 0 {
		f.Expires = time.Unix(it.Expires, 0)
	}
	if !s.svc.RemoteSpamFilter(f, it.Add) {
		return
	}
	for _, o := range s.upLinks(l) {
		for _, line := range o.codecOf().Encode(it) {
			o.send(line)
		}
	}
	if l.eos {
		by, _, _ := strings.Cut(f.SetBy, "!") // the nick, like InspIRCd
		if it.Add {
			s.sno('f', "%s added filter %s", by, services.FilterNotice(f))
		} else {
			s.sno('f', "%s removed filter '%s': %s", by, f.Match, f.Reason)
		}
	}
}

package server

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/version"
)

// Spam reports, like UnrealIRCd's spamreport block and /SPAMREPORT: an
// oper (or a spam filter rule that removes someone) sends a spammer's IP
// to DroneBL or to any web address. LAN addresses, opers and people an
// EXCEPTION BAN covers are never reported.

// droneBLRPC is DroneBL's RPC2 address (a dronebl block's url overrides it).
const droneBLRPC = "https://dronebl.org/RPC2"

// spamReportAgain is how long the same IP isn't sent to the same place again.
const spamReportAgain = time.Hour

// spamReportTimeout bounds one report.
const spamReportTimeout = 15 * time.Second

// spamReports is what the loop remembers about reports.
type spamReports struct {
	sent map[string][]time.Time // block name -> times of recent reports
	last map[string]time.Time   // block name + " " + ip -> last report
}

// spamTarget is who a report is about.
type spamTarget struct {
	ip, nick, ident, host string
	oper                  bool
}

// spamReportClient is the HTTP client reports use. Reports are rare, so
// no connection is kept open between them.
var spamReportClient = &http.Client{Timeout: spamReportTimeout, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}}

// spamTargetOf finds who /SPAMREPORT names: a nick on the network or an IP.
func (s *Server) spamTargetOf(arg string) (spamTarget, string) {
	if p := net.ParseIP(arg); p != nil {
		return spamTarget{ip: p.String()}, ""
	}
	u := s.net.UserByNick(arg)
	if u == nil {
		return spamTarget{}, "No one is using the nick " + arg + "."
	}
	if u.Service {
		return spamTarget{}, u.Nick + " is a service."
	}
	if u.IP == "" || net.ParseIP(u.IP) == nil {
		return spamTarget{}, "No address is known for " + u.Nick + "."
	}
	return spamTarget{ip: net.ParseIP(u.IP).String(), nick: u.Nick, ident: u.TrueIdent(), host: u.RealHost, oper: u.HasMode('o')}, ""
}

// spamWho is "203.0.113.9 (spammer42)" or just the IP.
func (t spamTarget) who() string {
	if t.nick != "" {
		return t.ip + " (" + t.nick + ")"
	}
	return t.ip
}

// reportSpam sends t to the [[spamreport]] blocks that are on (only the
// one called only, when given). reason goes in the report. auto is a
// report from the spam filter: only blocks with auto_report =
// ["spamfilter"] take it. done gets one line per block (or why nothing
// was sent) on the loop, once every report has an answer.
func (s *Server) reportSpam(t spamTarget, only, reason string, auto bool, done func([]string)) {
	if done == nil {
		done = func([]string) {}
	}
	switch {
	case s.dnsblSkip(t.ip):
		done([]string{t.who() + " is a local network address; those are never reported."})
		return
	case t.oper:
		done([]string{t.nick + " is an oper; opers are never reported."})
		return
	case s.svc.Exempt(t.ident, t.host, t.ip):
		done([]string{t.who() + " is covered by an EXCEPTION BAN, so it isn't reported."})
		return
	}
	var blocks []config.SpamReport
	for _, r := range s.cfg.SpamReports {
		if !r.On() || auto && !r.Auto("spamfilter") || only != "" && !strings.EqualFold(r.Name, only) {
			continue
		}
		blocks = append(blocks, r)
	}
	if len(blocks) == 0 {
		switch {
		case only != "":
			done([]string{"No spam report place called " + only + " is on. /SPAMREPORT alone sends to every one."})
		case len(s.cfg.SpamReports) == 0:
			done([]string{"No spam report place is set up. Add a [[spamreport]] block to beeircd.conf (see ADMIN.md)."})
		default:
			done([]string{"Every spam report place is turned off."})
		}
		return
	}
	if s.spamRep.sent == nil {
		s.spamRep = spamReports{sent: map[string][]time.Time{}, last: map[string]time.Time{}}
	}
	now := time.Now()
	lines := make([]string, len(blocks))
	waiting := 0
	for i, r := range blocks {
		key := strings.ToLower(r.Name)
		if at, ok := s.spamRep.last[key+" "+t.ip]; ok && now.Sub(at) < spamReportAgain {
			lines[i] = t.ip + " was sent to " + r.Name + " less than an hour ago."
			continue
		}
		if r.Type == "dronebl" && r.RPCKey == "" {
			lines[i] = r.Name + " has no rpckey yet. Get one at https://dronebl.org/rpckey_signup, then: /msg AdminServ SPAMREPORT KEY " + r.Name + " <key>"
			continue
		}
		n, per := r.Rate()
		recent := s.spamRep.sent[key][:0]
		for _, at := range s.spamRep.sent[key] {
			if now.Sub(at) < per {
				recent = append(recent, at)
			}
		}
		s.spamRep.sent[key] = recent
		if len(recent) >= n {
			lines[i] = fmt.Sprintf("%s has had its %d reports in %s; try again shortly.", r.Name, n, lengthWords(per))
			continue
		}
		s.spamRep.sent[key] = append(recent, now)
		s.spamRep.last[key+" "+t.ip] = now
		waiting++
		go func(i int, r config.SpamReport) {
			err := sendSpamReport(r, t, reason)
			s.post(func() {
				if err != nil {
					delete(s.spamRep.last, strings.ToLower(r.Name)+" "+t.ip)
					lines[i] = "Reporting " + t.who() + " to " + r.Name + " failed: " + err.Error()
					s.sno('a', "Spam report of %s to %s failed: %v", t.who(), r.Name, err)
				} else {
					lines[i] = "Reported " + t.who() + " to " + r.Name + "."
					s.sno('a', "Reported %s to %s (%s)", t.who(), r.Name, reason)
				}
				if waiting--; waiting == 0 {
					done(lines)
				}
			})
		}(i, r)
	}
	if waiting == 0 {
		done(lines)
	}
}

// sendSpamReport makes one report (off the loop).
func sendSpamReport(r config.SpamReport, t spamTarget, reason string) error {
	ctx, cancel := context.WithTimeout(context.Background(), spamReportTimeout)
	defer cancel()
	if r.Type == "dronebl" {
		return sendDroneBL(ctx, r, t, reason)
	}
	fill := strings.NewReplacer("$ip", url.QueryEscape(t.ip), "$nick", url.QueryEscape(t.nick), "$reason", url.QueryEscape(reason))
	req, err := http.NewRequestWithContext(ctx, r.Method, fill.Replace(r.URL), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "BeeIRCd/"+version.Version)
	resp, err := spamReportClient.Do(req)
	if err != nil {
		return reportNetErr(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the address answered %s", resp.Status)
	}
	return nil
}

// droneBLAnswer is DroneBL's RPC2 reply.
type droneBLAnswer struct {
	Type    string `xml:"type,attr"`
	Code    string `xml:"code"`
	Message string `xml:"message"`
}

// sendDroneBL adds t.ip to DroneBL with RPC2.
func sendDroneBL(ctx context.Context, r config.SpamReport, t spamTarget, reason string) error {
	comment := "Spam on IRC"
	if reason != "" {
		comment += ": " + irc.Truncate(reason, 200)
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\n" + `<request key="`)
	xml.EscapeText(&b, []byte(r.RPCKey))
	b.WriteString(`"`)
	if r.Staging {
		b.WriteString(` staging="1"`)
	}
	fmt.Fprintf(&b, `><add ip="%s" type="%d" comment="`, t.ip, r.Class)
	xml.EscapeText(&b, []byte(comment))
	b.WriteString(`"/></request>`)
	to := droneBLRPC
	if r.URL != "" {
		to = r.URL
	}
	req, err := http.NewRequestWithContext(ctx, "POST", to, strings.NewReader(b.String()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/xml")
	req.Header.Set("User-Agent", "BeeIRCd/"+version.Version)
	resp, err := spamReportClient.Do(req)
	if err != nil {
		return reportNetErr(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var a droneBLAnswer
	if err := xml.Unmarshal(body, &a); err != nil {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("DroneBL answered %s", resp.Status)
		}
		return fmt.Errorf("DroneBL's answer wasn't one I know")
	}
	switch {
	case a.Type == "success":
		return nil
	case strings.TrimSpace(a.Message) != "":
		return fmt.Errorf("DroneBL says: %s", strings.TrimSpace(a.Message))
	}
	return fmt.Errorf("DroneBL said no (%s)", orStr(strings.TrimSpace(a.Code), a.Type))
}

// reportNetErr drops the URL from an http error, so a key in it never shows.
func reportNetErr(err error) error {
	if ue, ok := err.(*url.Error); ok {
		if ue.Timeout() {
			return fmt.Errorf("no answer in %s", lengthWords(spamReportTimeout))
		}
		return ue.Err
	}
	return err
}

// cmdSpamReport is SPAMREPORT <nick|ip> [name] (opers, flag k).
func (s *Server) cmdSpamReport(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, 'k') {
		return
	}
	t, problem := s.spamTargetOf(m.Params[0])
	if problem != "" {
		s.notice(c, "*** "+problem)
		return
	}
	by := c.user.Nick
	s.reportSpam(t, m.Param(1), "reported by "+by, false, func(lines []string) {
		if c.closed {
			return
		}
		for _, l := range lines {
			s.notice(c, "*** "+l)
		}
	})
}

// autoSpamReport reports someone a spam filter rule just removed or
// banned, to the places with auto_report = ["spamfilter"].
func (s *Server) autoSpamReport(c *Client, reason string) {
	if len(s.cfg.SpamReports) == 0 || c.isOper() {
		return
	}
	t := spamTarget{ip: c.ip, nick: c.nick, ident: c.ident, host: c.host}
	if c.user != nil {
		t.nick, t.ident, t.host = c.user.Nick, c.user.TrueIdent(), c.user.RealHost
	}
	if p := net.ParseIP(t.ip); p != nil {
		t.ip = p.String()
	}
	s.reportSpam(t, "", "spam filter: "+reason, true, nil)
}

// spamReportBlock is the [[spamreport]] block called name, or nil.
func (s *Server) spamReportBlock(name string) *config.SpamReport {
	for i := range s.cfg.SpamReports {
		if strings.EqualFold(s.cfg.SpamReports[i].Name, name) {
			return &s.cfg.SpamReports[i]
		}
	}
	return nil
}

// editSpamReport changes the [[spamreport]] block called name in
// beeircd.conf (adding a dronebl one when add and there is none) and
// takes the saved blocks into use.
func (s *Server) editSpamReport(name string, add bool, key, value string) string {
	if s.cfg.Path == "" {
		return "This server wasn't started from a config file, so this can't be saved."
	}
	fresh, err := config.Edit(s.cfg.Path, func(d *config.Doc) error {
		if b := s.spamReportBlock(name); b != nil {
			if !d.SetBlockKey("spamreport", "name", b.Name, key, value) {
				return fmt.Errorf("the [[spamreport]] block %s isn't in %s as written", b.Name, s.cfg.Path)
			}
			return nil
		}
		if !add {
			return fmt.Errorf("there is no spam report place called %s", name)
		}
		d.SetBlock("spamreport", []config.KV{{Key: "name", Value: config.Quote(name)}, {Key: "type", Value: `"dronebl"`}, {Key: key, Value: value}})
		return nil
	})
	if err != nil {
		s.log.Printf("AdminServ: %v", err)
		return "Not saved: " + err.Error()
	}
	s.cfg.SpamReports = fresh.SpamReports
	return ""
}

// setSpamReportKey saves (or with key "" removes) the DroneBL key of the
// place called name; who is for HISTORY, which never gets the key.
func (s *Server) setSpamReportKey(who, name, key string) (string, string) {
	if !validSpamName(name) {
		return "", "Name the place with letters, digits, - and _, like dronebl."
	}
	if b := s.spamReportBlock(name); b != nil && b.Type != "dronebl" {
		return "", b.Name + " is an http place; it has no rpckey."
	}
	if key != "" && (len(key) > 200 || strings.ContainsAny(key, "\"'<>&\\ \t")) {
		return "", "That doesn't look like a DroneBL key."
	}
	if key == "" && s.spamReportBlock(name) == nil {
		return "", "There is no spam report place called " + name + "."
	}
	old := "no key"
	if b := s.spamReportBlock(name); b != nil && b.RPCKey != "" {
		old = "key set"
	}
	if p := s.editSpamReport(name, true, "rpckey", config.Quote(key)); p != "" {
		return "", p
	}
	now := "no key"
	if key != "" {
		now = "key set"
	}
	s.recordBy(who, "spamreport", s.spamReportBlock(name).Name+" rpckey", old, now)
	if key == "" {
		return "The DroneBL key of " + name + " is removed.", ""
	}
	return "The DroneBL key of " + name + " is saved. /SPAMREPORT <nick|ip> now sends there.", ""
}

// setSpamReportStaging turns DroneBL's test list on or off for name.
func (s *Server) setSpamReportStaging(who, name string, on bool) (string, string) {
	b := s.spamReportBlock(name)
	switch {
	case b == nil:
		return "", "There is no spam report place called " + name + "."
	case b.Type != "dronebl":
		return "", b.Name + " is an http place; staging is for DroneBL."
	}
	old := map[bool]string{true: "on", false: "off"}[b.Staging]
	if p := s.editSpamReport(name, false, "staging", fmt.Sprint(on)); p != "" {
		return "", p
	}
	now := map[bool]string{true: "on", false: "off"}[on]
	s.recordBy(who, "spamreport", s.spamReportBlock(name).Name+" staging", old, now)
	if on {
		return "Reports to " + name + " go to DroneBL's test list now (nothing is really listed).", ""
	}
	return "Reports to " + name + " go to the real DroneBL list now.", ""
}

func validSpamName(n string) bool {
	if n == "" || len(n) > 30 {
		return false
	}
	for _, r := range strings.ToLower(n) {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// spamReportLine describes a place for LIST and the panel (never the key).
func spamReportLine(r config.SpamReport) string {
	parts := []string{r.Type}
	if r.Type == "dronebl" {
		if r.RPCKey == "" {
			parts = append(parts, "no key yet")
		} else {
			parts = append(parts, "key set")
		}
		parts = append(parts, fmt.Sprintf("class %d", r.Class))
		if r.Staging {
			parts = append(parts, "test list (staging)")
		}
	} else if u, err := url.Parse(r.URL); err == nil {
		parts = append(parts, u.Host)
	}
	n, per := r.Rate()
	parts = append(parts, fmt.Sprintf("at most %d per %s", n, lengthWords(per)))
	if r.Auto("spamfilter") {
		parts = append(parts, "spam filter reports on its own")
	}
	if !r.On() {
		parts = append(parts, "off")
	}
	return strings.Join(parts, " · ")
}

// asSpamReport is AdminServ SPAMREPORT.
func asSpamReport(s *Server, c *Client, args []string) {
	if !s.needFlag(c, s.adminServ, 'a') {
		return
	}
	sub := strings.ToUpper(services.ArgAt(args, 0))
	name := services.ArgAt(args, 1)
	var msg, problem string
	switch sub {
	case "", "LIST":
		if len(s.cfg.SpamReports) == 0 {
			s.as(c, "No spam report places. Add one: /as spamreport key dronebl <your DroneBL key>")
			return
		}
		s.as(c, "Spam report places:")
		for _, r := range s.cfg.SpamReports {
			s.as(c, "  %-16s %s", r.Name, spamReportLine(r))
		}
		return
	case "KEY":
		key := services.ArgAt(args, 2)
		if name == "" || key == "" {
			s.as(c, "Syntax: SPAMREPORT KEY <name> <rpckey|OFF>")
			return
		}
		if strings.EqualFold(key, "off") {
			key = ""
		}
		msg, problem = s.setSpamReportKey(s.changedBy(c), name, key)
		if problem == "" {
			s.audit(c, s.adminServ, "SPAMREPORT KEY %s", name)
		}
	case "STAGING":
		on, ok := onOff(services.ArgAt(args, 2))
		if name == "" || !ok {
			s.as(c, "Syntax: SPAMREPORT STAGING <name> ON|OFF")
			return
		}
		msg, problem = s.setSpamReportStaging(s.changedBy(c), name, on)
		if problem == "" {
			s.audit(c, s.adminServ, "SPAMREPORT STAGING %s %s", name, map[bool]string{true: "ON", false: "OFF"}[on])
		}
	default:
		s.as(c, "Syntax: SPAMREPORT LIST | KEY <name> <rpckey|OFF> | STAGING <name> ON|OFF")
		return
	}
	if problem != "" {
		s.as(c, "%s", problem)
		return
	}
	s.as(c, "%s", msg)
}

package server

import (
	"sort"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/state"
)

// Hive Panel Spotlight. The server remembers only WHEN each
// person last said something in each channel, never what; entries older
// than talkWindow are dropped. Today's busiest moment is the most local
// people at once since midnight.

const (
	talkWindow = 5 * time.Minute
	talkSweep  = time.Minute // how often old entries are dropped
	newWithin  = 7 * 24 * time.Hour
	maxYears   = 3
)

// roomTalk counts a room's lines in the last 5 minutes (one slot a minute)
// and remembers the order of its last line (the clock can tie).
type roomTalk struct {
	min [5]int64 // the minute each slot counts
	n   [5]int32
	seq uint64
}

// lines is how many lines the room had in the last 5 minutes.
func (r *roomTalk) lines(nowMin int64) int {
	t := 0
	for i := range r.min {
		if r.min[i] > nowMin-5 {
			t += int(r.n[i])
		}
	}
	return t
}

// noteTalk records that uid said something in ch (plain PRIVMSG only).
func (s *Server) noteTalk(ch *state.Channel, uid string) {
	now := time.Now()
	if s.talk == nil {
		s.talk = make(map[*state.Channel]map[string]int64)
		s.talkRoom = make(map[*state.Channel]*roomTalk)
	}
	r := s.talkRoom[ch]
	if r == nil {
		r = &roomTalk{}
		s.talkRoom[ch] = r
	}
	s.talkSeq++
	r.seq = s.talkSeq
	minute := now.Unix() / 60
	if i := minute % 5; r.min[i] != minute {
		r.min[i], r.n[i] = minute, 1
	} else {
		r.n[i]++
	}
	m := s.talk[ch]
	if m == nil {
		m = make(map[string]int64)
		s.talk[ch] = m
	}
	m[uid] = now.UnixNano()
	if now.Sub(s.talkSwept) > talkSweep {
		s.sweepTalk(now)
	}
}

// sweepTalk drops what is older than talkWindow, and channels that are
// gone.
func (s *Server) sweepTalk(now time.Time) {
	s.talkSwept = now
	old := now.Add(-talkWindow).UnixNano()
	for ch, m := range s.talk {
		if s.net.Channel(ch.Name) != ch {
			delete(s.talk, ch)
			delete(s.talkRoom, ch)
			continue
		}
		for uid, t := range m {
			if t < old {
				delete(m, uid)
			}
		}
		if len(m) == 0 {
			delete(s.talk, ch)
			delete(s.talkRoom, ch)
		}
	}
}

// notePeak keeps today's most local people at once.
func (s *Server) notePeak(n int) {
	now := time.Now()
	y, m, d := now.Date()
	if py, pm, pd := s.dayPeakAt.Date(); py != y || pm != m || pd != d {
		s.dayPeak, s.dayPeakAt = 0, time.Time{}
	}
	if n > s.dayPeak {
		s.dayPeak, s.dayPeakAt = n, now
	}
}

// spotlight builds the Spotlight card's stories.
func (s *Server) spotlight(now time.Time) control.Spotlight {
	var sp control.Spotlight
	s.sweepTalk(now)
	// Most people talking; on a tie, the most lines; then the room that
	// talked last.
	var best *state.Channel
	bestN, bestLines, bestSeq := 0, 0, uint64(0)
	nowMin := now.Unix() / 60
	for ch, m := range s.talk {
		if ch.HasMode('s') || ch.HasMode('p') {
			continue // secret and private rooms are never shown
		}
		r := s.talkRoom[ch]
		n, lines := len(m), r.lines(nowMin)
		if n > bestN || n == bestN && (lines > bestLines || lines == bestLines && r.seq > bestSeq) {
			best, bestN, bestLines, bestSeq = ch, n, lines, r.seq
		}
	}
	if best != nil {
		sp.Room = &control.SpotRoom{Name: best.Name, Talkers: bestN, Members: len(best.Members), Topic: best.Topic}
	}
	if y, m, d := s.dayPeakAt.Date(); s.dayPeak > 0 {
		if ny, nm, nd := now.Date(); ny == y && nm == m && nd == d {
			sp.DayPeak = &control.SpotPeak{People: s.dayPeak, At: s.dayPeakAt}
		}
	}
	newest, years := s.store.SpotlightAccounts(now, now.Add(-newWithin), maxYears)
	if newest != nil {
		sp.Newest = &control.SpotMember{Name: newest.Name, Since: newest.When}
	}
	for _, a := range years {
		sp.Anniversaries = append(sp.Anniversaries, control.SpotMember{Name: a.Name, Since: a.When, Years: a.Years})
	}
	sort.SliceStable(sp.Anniversaries, func(i, j int) bool { return sp.Anniversaries[i].Years > sp.Anniversaries[j].Years })
	return sp
}

package server

// A per-IP connect throttle (UnrealIRCd
// anti-flood connect-flood, InspIRCd connectban) and caps on connections
// that haven't finished logging in. Both run before any DNS or DNSBL work.

import (
	"time"
)

const (
	// throttleStrikes refusals within throttleStrikeWindow earn a ZLINE
	// for throttleBanTime.
	throttleStrikes      = 3
	throttleStrikeWindow = 10 * time.Minute
	throttleBanTime      = 10 * time.Minute
	// throttleMaxIPs bounds the table; a flood from more IPs than this
	// just starts it over.
	throttleMaxIPs = 50000
)

type ipHits struct {
	start   time.Time   // the current counting window began
	n       int         // connections in it
	refused []time.Time // recent refusals, for the ZLINE
}

type connThrottle struct {
	hits      map[string]*ipHits
	unreg     map[string]int // unregistered connections per IP
	unregAll  int
	lastSweep time.Time
}

func newConnThrottle() connThrottle {
	return connThrottle{hits: make(map[string]*ipHits), unreg: make(map[string]int), lastSweep: time.Now()}
}

// throttleExempt: LAN and loopback IPs, ELINEs and session exceptions skip
// the throttle and the unregistered caps (the same rules as DNSBL).
func (s *Server) throttleExempt(ip string) bool {
	return s.throttleSkip(ip) || s.svc.DnsblExempt(ip) || s.webircGateway(ip)
}

// admitConn decides whether a new connection may go on; "" means yes, else
// the reason it is closed with.
func (s *Server) admitConn(c *Client, now time.Time) string {
	lim := s.cfg.Limits
	if !s.throttleExempt(c.ip) {
		if s.throttleCount(c.ip, now) {
			return "Throttled: reconnecting too fast, try again later"
		}
		if s.throttle.unreg[c.ip] >= lim.MaxUnregisteredPerIP {
			return "Too many connections from your IP still logging in"
		}
		if s.throttle.unregAll >= lim.MaxUnregistered {
			s.snoticeEvery("unreg-full", time.Minute, 'a', "%d connections are logging in at once (max_unregistered); new ones are refused", s.throttle.unregAll)
			return "The server is busy, try again in a moment"
		}
	}
	c.unregCounted = true
	s.throttle.unreg[c.ip]++
	s.throttle.unregAll++
	return ""
}

// throttleCount counts a connection from ip (not exempt) and reports
// whether the connect throttle refuses it. The gate's early refusals of a
// throttled IP come here too, so they count the same.
func (s *Server) throttleCount(ip string, now time.Time) bool {
	n, per, ok := s.cfg.Limits.ConnectLimit()
	if !ok {
		return false
	}
	t := &s.throttle
	h := t.hits[ip]
	if h == nil {
		if len(t.hits) >= throttleMaxIPs {
			t.hits = make(map[string]*ipHits)
		}
		h = &ipHits{start: now}
		t.hits[ip] = h
	}
	if now.Sub(h.start) >= per {
		h.start, h.n = now, 0
	}
	h.n++
	if h.n <= n {
		return false
	}
	s.throttled(ip, h, n, per, now)
	s.gateLearn(ip)
	return true
}

// throttled notes a refusal and bans an IP that keeps at it.
func (s *Server) throttled(ip string, h *ipHits, n int, per time.Duration, now time.Time) {
	keep := h.refused[:0]
	for _, t := range h.refused {
		if now.Sub(t) < throttleStrikeWindow {
			keep = append(keep, t)
		}
	}
	h.refused = append(keep, now)
	s.safety().Throttled++
	if len(h.refused) == 1 {
		s.sno('a', "Throttled %s: more than %d connections in %d seconds", ip, n, int(per/time.Second))
	}
	if len(h.refused) >= throttleStrikes {
		h.refused = nil
		s.svc.ThrottleBan(ip, "Reconnecting too fast", throttleBanTime)
		s.safety().Zlined++
		s.svc.LogThrottle(ip, throttleStrikes, throttleStrikeWindow, throttleBanTime)
		s.sno('a', "ZLINE %s for %d minutes: throttled %d times in %d minutes", ip, int(throttleBanTime/time.Minute), throttleStrikes, int(throttleStrikeWindow/time.Minute))
	}
}

// doneUnregistered takes c off the unregistered count (it logged in or
// left).
func (s *Server) doneUnregistered(c *Client) {
	if !c.unregCounted {
		return
	}
	c.unregCounted = false
	t := &s.throttle
	if t.unreg[c.ip]--; t.unreg[c.ip] <= 0 {
		delete(t.unreg, c.ip)
	}
	t.unregAll--
}

// throttleTick forgets IPs that have been quiet for a while.
func (s *Server) throttleTick(now time.Time) {
	t := &s.throttle
	if now.Sub(t.lastSweep) < time.Minute {
		return
	}
	t.lastSweep = now
	_, per, _ := s.cfg.Limits.ConnectLimit()
	idle := max(per, throttleStrikeWindow)
	for ip, h := range t.hits {
		if now.Sub(h.start) >= idle {
			delete(t.hits, ip)
		}
	}
	s.syncGateDeny() // drops gate entries that ran out
	// snoticeEvery keys (some per address) wait a minute at most.
	for k, at := range s.noticeAt {
		if now.Sub(at) >= 10*time.Minute {
			delete(s.noticeAt, k)
		}
	}
}

// snoticeEvery sends a server notice with letter at most once per every
// for key, so a flood can't turn into a notice flood.
func (s *Server) snoticeEvery(key string, every time.Duration, letter byte, format string, args ...any) {
	now := time.Now()
	if last, ok := s.noticeAt[key]; ok && now.Sub(last) < every {
		return
	}
	s.noticeAt[key] = now
	s.sno(letter, format, args...)
}

package server

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
)

// User modes B d D R T p H W z Z q (UnrealIRCd letters and
// rules), KNOCK, SILENCE, SETNAME/CHGNAME, SETHOST/SETIDENT/CHGHOST/
// CHGIDENT and the SA commands.

const (
	maxSilence  = 32 // SILENCE entries per person (005 SILENCE=32)
	knockLimit  = 3  // KNOCKs per person ...
	knockWindow = time.Minute
	maxRealname = 50
	maxIdentLen = 10
	maxVhostLen = 63
	saFlag      = 'a' // SAJOIN SAPART SANICK SAMODE SATOPIC, and the tools in opertools.go
	chgFlag     = 'h' // SETHOST SETIDENT CHGHOST CHGIDENT CHGNAME
)

// isCTCP is UnrealIRCd's IsACTCP: a CTCP that isn't ACTION or DCC.
func isCTCP(text string) bool {
	return strings.HasPrefix(text, "\x01") && !strings.HasPrefix(text, "\x01ACTION ") && !strings.HasPrefix(text, "\x01DCC ")
}

// refusesMessage says why t's user modes refuse a private message from c
// ("" = allowed), like UnrealIRCd's privdeaf, regonlymsg, noctcp and
// secureonlymsg. Opers get past +D, +T and +R.
func (s *Server) refusesMessage(c *Client, t *state.User, verb, text string) string {
	u := c.user
	if t == u || t.Service || u.Service {
		return ""
	}
	oper := c.isOper()
	switch {
	case t.HasMode('D') && !oper:
		return "User does not accept private messages"
	case t.HasMode('R') && u.Account == "" && !oper:
		return "You must identify to a registered nick to private message this user"
	case t.HasMode('T') && !oper && verb != "TAGMSG" && isCTCP(text):
		return "User does not accept CTCPs"
	case t.HasMode('Z') && !u.TLS && !oper:
		return "You must be connected via TLS to message this user"
	case u.HasMode('Z') && !t.TLS && !oper:
		return "Recipient is not connected via TLS and you are +Z"
	}
	return ""
}

// silenced reports whether t's SILENCE list holds a mask matching u.
func (s *Server) silenced(t *state.User, u *state.User) bool {
	tc := s.clientOf(t)
	if tc == nil || len(tc.silence) == 0 || u.Service {
		return false
	}
	for _, mask := range tc.silence {
		if irc.Match(mask, u.Nick+"!"+u.Ident+"@"+u.Host) || irc.Match(mask, u.Nick+"!"+u.TrueIdent()+"@"+u.RealHost) {
			return true
		}
	}
	return false
}

// silenceMask turns "nick", "nick!user", "user@host" into a full mask, as
// UnrealIRCd's pretty_mask does.
func silenceMask(m string) string {
	switch {
	case strings.Contains(m, "!") && strings.Contains(m, "@"):
	case strings.Contains(m, "!"):
		m += "@*"
	case strings.Contains(m, "@"):
		m = "*!" + m
	case strings.Contains(m, "."):
		m = "*!*@" + m
	default:
		m += "!*@*"
	}
	return irc.NormalizeMask(m)
}

// cmdSilence is SILENCE [+|-mask]: a server-side ignore for private
// messages, notices and invites (UnrealIRCd numerics 271/272/511).
func (s *Server) cmdSilence(c *Client, m irc.Message) {
	arg := m.Param(0)
	if arg == "" {
		for _, mask := range c.silence {
			s.reply(c, irc.RplSileList, mask)
		}
		s.reply(c, irc.RplEndOfSileList, "End of Silence List")
		return
	}
	action := arg[0]
	if action == '+' || action == '-' {
		arg = arg[1:]
	} else if !strings.ContainsAny(arg, "@.!*") && s.net.UserByNick(arg) == nil {
		s.reply(c, irc.ErrNoSuchNick, arg, "No such nick/channel")
		return
	} else {
		action = '+'
	}
	if arg == "" {
		return
	}
	mask := silenceMask(arg)
	if action == '-' {
		for i, e := range c.silence {
			if irc.EqualFold(e, mask) {
				c.silence = append(c.silence[:i:i], c.silence[i+1:]...)
				c.send(":" + c.user.Prefix() + " SILENCE -" + mask)
				return
			}
		}
		return
	}
	for _, e := range c.silence {
		if irc.Match(e, mask) {
			return // already covered
		}
	}
	if len(c.silence) >= maxSilence {
		s.reply(c, irc.ErrSileListFull, mask, "Your silence list is full")
		return
	}
	c.silence = append(c.silence, mask)
	c.send(":" + c.user.Prefix() + " SILENCE +" + mask)
}

// cmdKnock is KNOCK #chan [reason]: asks the ops of a channel you can't
// get into (+i, +k, or full +l) to let you in. +K forbids it, bans stop
// it, and it counts toward +f k.
func (s *Server) cmdKnock(c *Client, m irc.Message) {
	u := c.user
	name := m.Params[0]
	reason := m.Param(1)
	if reason == "" {
		reason = "no reason specified"
	}
	reason = irc.Truncate(reason, s.cfg.Limits.KickLen)
	ch := s.net.Channel(name)
	if ch == nil {
		s.reply(c, irc.ErrCannotKnock, "Cannot knock on "+name+" (Channel does not exist!)")
		return
	}
	refuse := func(why string) { s.reply(c, irc.ErrCannotKnock, "Cannot knock on "+ch.Name+" ("+why+")") }
	full := ch.HasMode('l') && len(ch.Members) >= ch.Limit
	switch {
	case ch.Member(u) != nil:
		refuse("You're already there!")
	case ch.HasMode('K'):
		refuse("No knocks are allowed! (+K)")
	case !ch.HasMode('i') && !ch.HasMode('k') && !full:
		refuse("Channel is not invite only!")
	case ch.IsBanned(u):
		refuse("You're banned!")
	case !c.can('g') && !s.knockAllowed(c):
		refuse("You are KNOCK flooding")
	default:
		text := "[Knock] by " + u.Prefix() + " (" + reason + ")"
		for _, mem := range ch.Members {
			if mem.AtLeast(state.RankOp) && !mem.User.Service {
				if tc := s.clientOf(mem.User); tc != nil {
					tc.send(":" + s.cfg.Server.Name + " NOTICE @" + ch.Name + " :" + text)
				}
			}
		}
		s.notice(c, "Knocked on "+ch.Name)
		s.floodEvent(c, ch, 'k')
	}
}

// knockAllowed keeps the KNOCK flood limit for c.
func (s *Server) knockAllowed(c *Client) bool {
	now := time.Now()
	kept := c.knocks[:0]
	for _, t := range c.knocks {
		if now.Sub(t) < knockWindow {
			kept = append(kept, t)
		}
	}
	c.knocks = kept
	if len(c.knocks) >= knockLimit {
		return false
	}
	c.knocks = append(c.knocks, now)
	return true
}

// cmdSetname is IRCv3 SETNAME: change your own real name.
func (s *Server) cmdSetname(c *Client, m irc.Message) {
	name := m.Params[0]
	if name == "" || len(name) > maxRealname {
		c.send(":" + s.cfg.Server.Name + " FAIL SETNAME INVALID_REALNAME :Real names may be at most 50 characters long")
		return
	}
	if !c.caps["setname"] {
		defer s.notice(c, "Your real name is now "+name)
	}
	s.emit(&state.RealnameChange{UID: c.uid, Realname: name})
}

// opTarget finds the person an oper command is about (not a service).
func (s *Server) opTarget(c *Client, nick string) *Client {
	t := s.net.UserByNick(nick)
	if t == nil {
		s.reply(c, irc.ErrNoSuchNick, nick, "No such nick/channel")
		return nil
	}
	if t.Service {
		s.reply(c, irc.ErrNoPrivileges, "Cannot use this command on a network service")
		return nil
	}
	tc := s.clientOf(t)
	if tc == nil {
		s.reply(c, irc.ErrNoSuchNick, nick, "No such nick/channel")
	}
	return tc
}

// cmdChgname is CHGNAME <nick> <realname> (opers with flag h).
func (s *Server) cmdChgname(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, chgFlag) {
		return
	}
	if len(m.Params) < 2 || m.Params[1] == "" {
		s.reply(c, irc.ErrNeedMoreParams, "CHGNAME", "Not enough parameters")
		return
	}
	if len(m.Params[1]) > maxRealname {
		s.stdReply(c, "FAIL", "CHGNAME", "INVALID_REALNAME", "Real names may be at most 50 characters long", "*** ChgName Error: Requested realname too long -- rejected.")
		return
	}
	t := s.chgTarget(c, m.Params[0])
	if t == nil {
		return
	}
	s.sno('a', "CHGNAME: %s changed the realname of %s to be %s", c.user.Nick, t.Nick, m.Params[1])
	s.emit(&state.RealnameChange{UID: t.UID, Realname: m.Params[1]})
}

// chgTarget finds the person CHGHOST, CHGIDENT or CHGNAME acts on, here or
// on another server (the change then goes out over the links); nil after
// replying when there is nobody to change.
func (s *Server) chgTarget(c *Client, nick string) *state.User {
	t := s.userByUIDOrNick(nick)
	if t == nil {
		s.reply(c, irc.ErrNoSuchNick, nick, "No such nick/channel")
		return nil
	}
	if t.Service {
		s.reply(c, irc.ErrNoPrivileges, "Cannot use this command on a network service")
		return nil
	}
	return t
}

// chgHost sets someone's host or ident: through changeHost for people here
// (they get 396), or as a change the links carry to their own server.
func (s *Server) chgHost(t *state.User, host, ident string) {
	if tc := s.clientOf(t); tc != nil {
		s.changeHost(tc, host, ident)
		return
	}
	if host == "" {
		host = t.Host
	}
	if host == t.Host && (ident == "" || ident == t.Ident) {
		return
	}
	s.emit(&state.HostChange{UID: t.UID, Host: host, Ident: ident})
}

// validVhost is UnrealIRCd's rule for SETHOST/CHGHOST: a-z, A-Z, 0-9, '-'
// and '.', at most 63 characters.
func validVhost(h string) bool {
	return validHostname(h) && len(h) <= maxVhostLen && h[0] != '.' && h[0] != '-'
}

// validSetIdent is UnrealIRCd's rule for SETIDENT/CHGIDENT.
func validSetIdent(id string) bool {
	if id == "" || len(id) > maxIdentLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.' || ch == '~' || ch == '_') {
			return false
		}
	}
	return true
}

// changeHost gives t a new displayed host and/or ident (chghost, 396).
func (s *Server) changeHost(t *Client, host, ident string) {
	u := t.user
	if host == "" {
		host = u.Host
	}
	if host == u.Host && (ident == "" || ident == u.Ident) {
		return
	}
	s.emit(&state.HostChange{UID: u.UID, Host: host, Ident: ident})
	s.reply(t, irc.RplHostHidden, host, "is now your displayed host")
}

func (s *Server) cmdSethost(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, chgFlag) {
		return
	}
	host := m.Params[0]
	if !validVhost(host) {
		s.stdReply(c, "FAIL", "SETHOST", "INVALID_HOST", "A host may only contain a-z, A-Z, 0-9, '-' and '.' (at most 63)", "*** /SetHost Error: A hostname may only contain a-z, A-Z, 0-9, '-' & '.' (at most 63).", host)
		return
	}
	if host == c.user.Host {
		s.stdReply(c, "FAIL", "SETHOST", "HOST_UNCHANGED", "That is already your host", "*** /SetHost Error: requested host is same as current host.", host)
		return
	}
	s.changeHost(c, host, "")
	s.notice(c, "Your nick!user@host-mask is now ("+c.user.Prefix()+")")
	s.sno('a', "%s used SETHOST to change their displayed host to %s", c.user.Nick, host)
}

func (s *Server) cmdSetident(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, chgFlag) {
		return
	}
	id := m.Params[0]
	if !validSetIdent(id) {
		s.stdReply(c, "FAIL", "SETIDENT", "INVALID_IDENT", "A username may only contain a-z, A-Z, 0-9, '-', '_', '~' and '.' (at most 10)", "*** /SETIDENT Error: A username may contain a-z, A-Z, 0-9, '-', '_', '~' & '.' (at most 10).", id)
		return
	}
	s.changeHost(c, "", id)
	s.notice(c, "Your nick!user@host-mask is now ("+c.user.Prefix()+")")
	s.sno('a', "%s used SETIDENT to change their username to %s", c.user.Nick, id)
}

func (s *Server) cmdChghost(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, chgFlag) {
		return
	}
	host := m.Params[1]
	if !validVhost(host) {
		s.stdReply(c, "FAIL", "CHGHOST", "INVALID_HOST", "A host may only contain a-z, A-Z, 0-9, '-' and '.' (at most 63)", "*** /ChgHost Error: A hostname may contain a-z, A-Z, 0-9, '-' & '.' - Please only use them", host)
		return
	}
	t := s.chgTarget(c, m.Params[0])
	if t == nil {
		return
	}
	s.chgHost(t, host, "")
	s.sno('a', "CHGHOST: %s changed the virtual hostname of %s (%s@%s) to be %s", c.user.Nick, t.Nick, t.TrueIdent(), t.RealHost, host)
}

func (s *Server) cmdChgident(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, chgFlag) {
		return
	}
	id := m.Params[1]
	if !validSetIdent(id) {
		s.stdReply(c, "FAIL", "CHGIDENT", "INVALID_IDENT", "A username may only contain a-z, A-Z, 0-9, '-', '_', '~' and '.' (at most 10)", "*** /ChgIdent Error: A ident may contain a-z, A-Z, 0-9, '-', '_', '~' & '.' - Please only use them", id)
		return
	}
	t := s.chgTarget(c, m.Params[0])
	if t == nil {
		return
	}
	s.chgHost(t, "", id)
	s.sno('a', "CHGIDENT: %s changed the username of %s (%s@%s) to be %s", c.user.Nick, t.Nick, t.TrueIdent(), t.RealHost, id)
}

// ---- SA commands (oper flag a) ----

func (s *Server) cmdSajoin(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) || s.relayOper(c, m, false) {
		return
	}
	t := s.opTarget(c, m.Params[0])
	if t == nil {
		return
	}
	var joined []string
	for _, name := range strings.Split(m.Params[1], ",") {
		if !irc.ValidChannel(name, s.cfg.Limits.ChannelLen) {
			s.reply(c, irc.ErrNoSuchChannel, name, "No such channel")
			continue
		}
		if ch := s.net.Channel(name); ch != nil && ch.Member(t.user) != nil {
			s.reply(c, irc.ErrUserOnChannel, t.user.Nick, ch.Name, "is already on channel")
			continue
		}
		host{s}.ForceJoin(t.uid, name)
		if ch := s.net.Channel(name); ch != nil {
			joined = append(joined, ch.Name)
		}
	}
	if len(joined) > 0 {
		list := strings.Join(joined, ",")
		s.notice(t, "*** You were forced to join "+list)
		s.sno('a', "SAJOIN: %s used SAJOIN to make %s join %s", c.user.Nick, t.user.Nick, list)
	}
}

func (s *Server) cmdSapart(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) || s.relayOper(c, m, false) {
		return
	}
	t := s.opTarget(c, m.Params[0])
	if t == nil {
		return
	}
	reason := irc.Truncate(m.Param(2), s.cfg.Limits.KickLen)
	var parted []string
	for _, name := range strings.Split(m.Params[1], ",") {
		ch := s.net.Channel(name)
		switch {
		case ch == nil:
			s.reply(c, irc.ErrNoSuchChannel, name, "No such channel")
			continue
		case ch.Member(t.user) == nil:
			s.reply(c, irc.ErrUserNotInChannel, t.user.Nick, ch.Name, "They aren't on that channel")
			continue
		}
		parted = append(parted, ch.Name)
		s.emit(&state.Part{UID: t.uid, Channel: ch.Name, Reason: reason})
	}
	if len(parted) == 0 {
		return
	}
	list := strings.Join(parted, ",")
	if reason != "" {
		s.notice(t, "*** You were forced to part "+list+" ("+reason+")")
		s.sno('a', "SAPART: %s used SAPART to make %s part %s (%s)", c.user.Nick, t.user.Nick, list, reason)
	} else {
		s.notice(t, "*** You were forced to part "+list)
		s.sno('a', "SAPART: %s used SAPART to make %s part %s", c.user.Nick, t.user.Nick, list)
	}
}

func (s *Server) cmdSanick(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) || s.relayOper(c, m, false) {
		return
	}
	t := s.opTarget(c, m.Params[0])
	if t == nil {
		return
	}
	nick := m.Params[1]
	if !irc.ValidNick(nick, s.cfg.Limits.NickLen) || services.IsReserved(nick) {
		s.stdReply(c, "FAIL", "SANICK", "INVALID_NICK", "Invalid nickname: '"+nick+"'", "", nick)
		return
	}
	if !irc.EqualFold(nick, t.user.Nick) && s.net.NickInUse(nick) {
		s.reply(c, irc.ErrNicknameInUse, nick, "Nickname is already in use")
		return
	}
	old := t.user.Nick
	if err := s.emit(&state.NickChange{UID: t.uid, Nick: nick, TS: time.Now().Unix()}); err != nil {
		s.sno('a', "%s failed SANICK (from %s to %s)", c.user.Nick, old, nick)
		return
	}
	s.sno('a', "%s used SANICK to change %s to %s", c.user.Nick, old, nick)
}

func (s *Server) cmdSamode(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	if len(m.Params) < 2 {
		s.reply(c, irc.ErrNeedMoreParams, "SAMODE", "Not enough parameters")
		return
	}
	text := strings.Join(m.Params[1:], " ")
	if !irc.IsChannel(m.Params[0]) {
		t := s.opTarget(c, m.Params[0])
		if t == nil {
			return
		}
		s.setUserModes(t, c.uid, m.Params[1], m.Params[2:]...)
		s.sno('a', "%s used SAMODE: %s %s", c.user.Nick, t.user.Nick, text)
		return
	}
	ch := s.net.Channel(m.Params[0])
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, m.Params[0], "No such channel")
		return
	}
	s.applyChannelModes(c, c.user, ch, servicesRank, m.Params[1], m.Params[2:])
	s.sno('a', "%s used SAMODE: %s %s", c.user.Nick, ch.Name, text)
}

func (s *Server) cmdSatopic(c *Client, m irc.Message) {
	if !s.needFlag(c, nil, saFlag) {
		return
	}
	ch := s.net.Channel(m.Params[0])
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, m.Params[0], "No such channel")
		return
	}
	topic := irc.Truncate(m.Params[1], s.cfg.Limits.TopicLen)
	if topic == ch.Topic {
		s.stdReply(c, "WARN", "SATOPIC", "TOPIC_UNCHANGED", "The topic on "+ch.Name+" is already what you are trying to change it to.",
			"The topic on "+ch.Name+" is already what you are trying to change it to.", ch.Name)
		return
	}
	s.emit(&state.Topic{Source: c.uid, Channel: ch.Name, Text: topic, By: c.user.Nick, At: time.Now()})
	s.sno('a', "%s used SATOPIC on %s, new topic: %s", c.user.Nick, ch.Name, topic)
}

package server

import (
	"context"
	"net/http"
	"time"

	"github.com/fhazal/beeircd/internal/control"
	"github.com/fhazal/beeircd/internal/release"
	"github.com/fhazal/beeircd/internal/version"
)

// updState is the daily release check as the loop sees it.
type updState struct {
	latest  *control.UpdateInfo // a newer signed release, nil if none
	noticed string              // the version opers were told about
	lastErr string              // logged once until it changes
	first   time.Duration       // delay before the first check (tests: short)
	every   time.Duration
	fetch   func(ctx context.Context, url string) (*release.Manifest, error) // tests replace it
	started bool
}

// updateLoop looks once a day for a newer signed release. It sends nothing
// about the server: one GET for release.json and its signature.
func (s *Server) updateLoop(url string) {
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-s.done
		cancel()
	}()
	fetch := s.upd.fetch
	if fetch == nil {
		client := &http.Client{Timeout: 30 * time.Second}
		fetch = func(ctx context.Context, url string) (*release.Manifest, error) {
			return release.Fetch(ctx, client, url)
		}
	}
	wait, every := s.upd.first, s.upd.every
	for {
		select {
		case <-s.done:
			return
		case <-time.After(wait):
		}
		wait = every
		m, err := fetch(ctx, url)
		if ctx.Err() != nil {
			return
		}
		s.post(func() { s.updateResult(m, err) })
	}
}

func (s *Server) updateResult(m *release.Manifest, err error) {
	if err != nil {
		if err.Error() != s.upd.lastErr {
			s.upd.lastErr = err.Error()
			s.log.Printf("update check: %v", err)
		}
		return
	}
	s.upd.lastErr = ""
	if release.TestVersion(m.Version) || !release.Newer(m.Version, version.Version) {
		s.upd.latest = nil
		return
	}
	s.upd.latest = &control.UpdateInfo{Version: m.Version, Date: m.Date, How: UpdateCommand}
	if s.upd.noticed != m.Version {
		s.upd.noticed = m.Version
		s.sno('a', "BeeIRCd %s is out (you run %s): %s installs it", m.Version, version.Version, UpdateCommand)
	}
}

// UpdateCommand is how this machine installs a new version: `beeircd
// update`, or a new image in Docker (set by main).
var UpdateCommand = "beeircd update"

// startUpdateCheck starts the daily check unless [update] check = false.
func (s *Server) startUpdateCheck() {
	if !s.cfg.Update.CheckOn() || s.upd.started {
		return
	}
	s.upd.started = true
	if s.upd.first == 0 {
		s.upd.first = 2 * time.Minute
	}
	if s.upd.every == 0 {
		s.upd.every = 24 * time.Hour
	}
	url := s.cfg.Update.URL
	if url == "" {
		url = release.DefaultURL
	}
	s.wg.Add(1)
	go s.updateLoop(url)
}

package server

import (
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// Commands for everyone that other servers have: CYCLE (UnrealIRCd),
// REMOVE/FPART and UNINVITE (InspIRCd), and caller ID: user mode +g with
// ACCEPT (InspIRCd callerid, the numerics every client knows).

const (
	acceptMax      = 30
	calleridEvery  = time.Minute // how often a +g person hears about one sender
	rplAcceptList  = "281"
	rplEndOfAccept = "282"
	errAcceptFull  = "456"
	errAcceptExist = "457"
	errAcceptNot   = "458"
	errTargUModeG  = "716"
	rplTargNotify  = "717"
	rplUModeGMsg   = "718"
	rplUninvited   = "494"
	errNotInvited  = "505"
)

func init() {
	commands["CYCLE"] = command{1, false, (*Server).cmdCycle}
	commands["REMOVE"] = command{2, false, (*Server).cmdRemove}
	commands["FPART"] = command{2, false, (*Server).cmdRemove}
	commands["UNINVITE"] = command{2, false, (*Server).cmdUninvite}
	commands["ACCEPT"] = command{1, false, (*Server).cmdAccept}
	helpTopics["CYCLE"] = []string{"CYCLE <#channel[,#channel]>", "Leaves a channel and joins it again at once. Refused when you would not get back in (a ban, +i)."}
	helpTopics["REMOVE"] = []string{"REMOVE <#channel> <nick> [reason]", "Makes someone leave a channel as a PART instead of a KICK, so their client does not rejoin by itself. Same rules as KICK.",
		"The older order REMOVE <nick> <#channel> works too."}
	helpTopics["FPART"] = []string{"FPART <#channel> <nick> [reason]", "The same as REMOVE."}
	helpTopics["UNINVITE"] = []string{"UNINVITE <nick> <#channel>", "Takes back an INVITE (channel ops)."}
	helpTopics["ACCEPT"] = []string{"ACCEPT <nick>[,-nick][,*]", "With user mode +g only people on your accept list can message you: nick adds someone, -nick removes them, * shows the list (at most 30).",
		"Anyone you message yourself is added for you. Someone who changes nick drops off the list. The list lasts until you disconnect."}
}

// cmdCycle is CYCLE #chan[,#chan]: part and join again.
func (s *Server) cmdCycle(c *Client, m irc.Message) {
	u := c.user
	for _, name := range strings.Split(m.Params[0], ",") {
		ch := s.net.Channel(name)
		switch {
		case ch == nil:
			s.reply(c, irc.ErrNoSuchChannel, name, "No such channel")
			continue
		case ch.Member(u) == nil:
			s.reply(c, irc.ErrNotOnChannel, ch.Name, "You're not on that channel")
			continue
		}
		chName, key := ch.Name, ch.Key
		if len(ch.Members) > 1 {
			// Leaving frees their own place, so a full channel is fine.
			if code, text, _ := s.joinRefusal(c, ch, key, false); code != "" && code != irc.ErrChannelIsFull {
				s.reply(c, code, chName, "Not cycled, you could not get back in: "+text)
				continue
			}
		}
		s.partOne(u, ch, s.partReason(c, ch, "Cycling"))
		s.joinOne(c, chName, key)
	}
}

// cmdRemove is REMOVE #chan nick [reason] (also FPART, and the older
// "nick #chan" order): a kick that looks like a PART.
func (s *Server) cmdRemove(c *Client, m irc.Message) {
	name, nick := m.Params[0], m.Params[1]
	if !irc.IsChannel(name) && irc.IsChannel(nick) {
		name, nick = nick, name
	}
	ch, mem := s.kickFrom(c, name, "REMOVE")
	if ch == nil {
		return
	}
	t := s.kickTarget(c, ch, mem, nick, "REMOVE", "remove")
	if t == nil {
		return
	}
	why := irc.Truncate(m.Param(2), s.cfg.Limits.KickLen)
	reason := "Removed by " + c.user.Nick
	if why != "" {
		reason += ": " + why
	}
	if s.ours(t.UID) {
		s.emit(&state.Part{UID: t.UID, Channel: ch.Name, Reason: reason})
		return
	}
	// Only their own server can make them PART.
	if o := s.linkOf(t.UID); o != nil && o.peer.Bee {
		o.send(":" + c.uid + " REMOVE " + ch.Name + " " + t.UID + " :" + why)
		return
	}
	s.emit(&state.Kick{Source: c.uid, UID: t.UID, Channel: ch.Name, Reason: reason})
}

// cmdUninvite is UNINVITE nick #chan.
func (s *Server) cmdUninvite(c *Client, m irc.Message) {
	u := c.user
	t := s.net.UserByNick(m.Params[0])
	if t == nil {
		s.reply(c, irc.ErrNoSuchNick, m.Params[0], "No such nick/channel")
		return
	}
	ch := s.net.Channel(m.Params[1])
	if ch == nil {
		s.reply(c, irc.ErrNoSuchChannel, m.Params[1], "No such channel")
		return
	}
	mem := ch.Member(u)
	switch {
	case mem == nil:
		s.reply(c, irc.ErrNotOnChannel, ch.Name, "You're not on that channel")
	case !mem.AtLeast(state.RankHalfop):
		s.reply(c, irc.ErrChanOPrivsNeeded, ch.Name, "You're not channel operator")
	case s.ours(t.UID) && !ch.Invited[t.UID]:
		// The invite list of someone elsewhere is on their server.
		s.reply(c, errNotInvited, t.Nick, ch.Name, "Is not invited to channel "+ch.Name)
	default:
		s.emit(&state.Invite{Source: u.UID, UID: t.UID, Channel: ch.Name, Remove: true})
		s.reply(c, rplUninvited, ch.Name, t.Nick, "Uninvited")
	}
}

// remoteUninvite is ":<uid> UNINVITE <uid> <#chan>" from a link: for one
// of ours, or sent on towards their server.
func (s *Server) remoteUninvite(l *linkConn, m irc.Message) {
	if len(m.Params) < 2 {
		return
	}
	t := s.userByUIDOrNick(m.Params[0])
	switch {
	case t == nil:
	case s.ours(t.UID):
		s.emitFrom(l, m.Source, &state.Invite{Source: s.userSource(m.Source), UID: t.UID, Channel: m.Params[1], Remove: true})
	default:
		if o := s.linkOf(t.UID); o != nil && o != l {
			o.send(m.String())
		}
	}
}

// ---- caller ID: user mode +g and ACCEPT ----

// acceptPrune forgets people on c's accept list who left.
func (s *Server) acceptPrune(c *Client) {
	for uid := range c.accept {
		if s.net.UserByUID(uid) == nil {
			delete(c.accept, uid)
		}
	}
}

// acceptAdd puts t on c's list; false when it is full.
func (s *Server) acceptAdd(c *Client, t *state.User) bool {
	if c.accept[t.UID] {
		return true
	}
	if len(c.accept) >= acceptMax {
		s.acceptPrune(c)
		if len(c.accept) >= acceptMax {
			return false
		}
	}
	if c.accept == nil {
		c.accept = make(map[string]bool)
	}
	c.accept[t.UID] = true
	return true
}

// acceptForget takes uid off every accept list here after a nick change
// (not one of case only): the ACCEPT was for that nick. Every server sees
// the NICK and does the same, as InspIRCd does by default (callerid
// tracknick="no"), so the lists stay alike across a link.
func (s *Server) acceptForget(uid string) {
	for _, c := range s.clients {
		delete(c.accept, uid)
	}
	for _, list := range s.links.farAccept {
		delete(list, uid)
	}
}

// cmdAccept is ACCEPT nick,-nick,*.
func (s *Server) cmdAccept(c *Client, m irc.Message) {
	for _, w := range strings.Split(m.Params[0], ",") {
		switch {
		case w == "":
		case w == "*":
			s.acceptPrune(c)
			var nicks []string
			for uid := range c.accept {
				nicks = append(nicks, s.net.UserByUID(uid).Nick)
			}
			for len(nicks) > 0 {
				n := min(10, len(nicks))
				s.replyBare(c, rplAcceptList, nicks[:n]...)
				nicks = nicks[n:]
			}
			s.reply(c, rplEndOfAccept, "End of /ACCEPT list.")
		case w[0] == '-':
			t := s.net.UserByNick(w[1:])
			switch {
			case t == nil:
				s.reply(c, irc.ErrNoSuchNick, w[1:], "No such nick/channel")
			case !c.accept[t.UID]:
				s.reply(c, errAcceptNot, t.Nick, "is not on your accept list")
			default:
				delete(c.accept, t.UID)
				s.acceptOut(nil, c.uid, t, true)
			}
		default:
			nick := strings.TrimPrefix(w, "+")
			t := s.net.UserByNick(nick)
			switch {
			case t == nil:
				s.reply(c, irc.ErrNoSuchNick, nick, "No such nick/channel")
			case c.accept[t.UID]:
				s.reply(c, errAcceptExist, t.Nick, "is already on your accept list")
			case !s.acceptAdd(c, t):
				s.reply(c, errAcceptFull, "Accept list is full")
			default:
				s.acceptOut(nil, c.uid, t, false)
			}
		}
	}
}

// acceptOut tells the server of t that acceptor lets t through their +g.
// InspIRCd checks caller ID on the sender's server, so it has to know;
// UnrealIRCd has no caller ID and is not told.
func (s *Server) acceptOut(from *linkConn, acceptor string, t *state.User, remove bool) {
	if s.ours(t.UID) {
		return
	}
	o := s.linkOf(t.UID)
	if o == nil || o == from || !(o.peer.Bee || o.bridge != nil) {
		return
	}
	uid := t.UID
	if remove {
		uid = "-" + uid
	}
	o.send(":" + acceptor + " ACCEPT " + uid)
}

// remoteAccept is ACCEPT from someone on another server: kept, and passed
// on towards the person it is about.
func (s *Server) remoteAccept(l *linkConn, m irc.Message) {
	a := s.net.UserByUID(m.Source)
	if a == nil || len(m.Params) == 0 {
		return
	}
	ls := &s.links
	for _, w := range strings.Split(m.Params[0], ",") {
		remove := strings.HasPrefix(w, "-")
		t := s.net.UserByUID(strings.TrimLeft(w, "+-"))
		if t == nil || t == a {
			continue
		}
		list := ls.farAccept[a.UID]
		switch {
		case remove:
			delete(list, t.UID)
			if len(list) == 0 {
				delete(ls.farAccept, a.UID)
			}
		case list[t.UID]:
		default:
			if len(ls.farAccept) > 5000 || len(list) >= acceptMax {
				s.farAcceptPrune()
				list = ls.farAccept[a.UID]
			}
			if len(list) >= acceptMax {
				continue
			}
			if ls.farAccept == nil {
				ls.farAccept = map[string]map[string]bool{}
			}
			if list == nil {
				list = map[string]bool{}
				ls.farAccept[a.UID] = list
			}
			list[t.UID] = true
		}
		s.acceptOut(l, a.UID, t, remove)
	}
}

// farAcceptPrune forgets the lists of people who left, and the people on
// them who left.
func (s *Server) farAcceptPrune() {
	for a, list := range s.links.farAccept {
		if s.net.UserByUID(a) == nil {
			delete(s.links.farAccept, a)
			continue
		}
		for t := range list {
			if s.net.UserByUID(t) == nil {
				delete(list, t)
			}
		}
	}
}

// farCallerBlocked is callerBlocked for t on an InspIRCd server, which
// leaves caller ID to the sender's side: this server is that side for
// everyone it passes on to that link.
func (s *Server) farCallerBlocked(t, from *state.User, tell bool) bool {
	if from == nil || !t.HasMode('g') || from == t || from.Service || from.Modes['o'] || s.ours(t.UID) {
		return false
	}
	if o := s.linkOf(t.UID); o == nil || o.bridge == nil {
		return false
	}
	if o := s.linkOf(from.UID); o != nil && o.bridge != nil {
		return false // their own server looked already
	}
	ls := &s.links
	if ls.farAccept[t.UID][from.UID] {
		return false
	}
	if !tell {
		return true
	}
	h := host{s}
	h.Numeric(from.UID, errTargUModeG, t.Nick, "is in +g mode (server-side ignore).")
	now, key := time.Now(), t.UID+" "+from.UID
	if last, ok := ls.farTold[key]; ok && now.Sub(last) < calleridEvery {
		return true
	}
	if ls.farTold == nil || len(ls.farTold) > 2000 {
		ls.farTold = map[string]time.Time{}
	}
	ls.farTold[key] = now
	h.Numeric(from.UID, rplTargNotify, t.Nick, "has been informed that you messaged them.")
	h.Numeric(t.UID, rplUModeGMsg, from.Nick, from.Ident+"@"+from.Host, "is messaging you, and you have user mode +g set. Use /ACCEPT "+from.Nick+" to allow.")
	return true
}

// callerBlocked reports whether t (one of ours, with +g) refuses a private
// message from from. With tell, the sender hears why and t hears who tried
// (at most once a minute for each sender). Opers and services get through.
func (s *Server) callerBlocked(t, from *state.User, tell bool) bool {
	if from == nil || !t.HasMode('g') || from == t || from.Service || from.Modes['o'] {
		return false
	}
	tc := s.clientOf(t)
	if tc == nil || tc.accept[from.UID] {
		return false
	}
	if !tell {
		return true
	}
	h := host{s}
	h.Numeric(from.UID, errTargUModeG, t.Nick, "is in +g mode (server-side ignore).")
	now := time.Now()
	if last, ok := tc.calleridAt[from.UID]; ok && now.Sub(last) < calleridEvery {
		return true
	}
	if tc.calleridAt == nil || len(tc.calleridAt) > 200 {
		tc.calleridAt = make(map[string]time.Time)
	}
	tc.calleridAt[from.UID] = now
	h.Numeric(from.UID, rplTargNotify, t.Nick, "has been informed that you messaged them.")
	s.reply(tc, rplUModeGMsg, from.Nick, from.Ident+"@"+from.Host, "is messaging you, and you have user mode +g set. Use /ACCEPT "+from.Nick+" to allow.")
	return true
}

package server

import (
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/irc"
)

// WATCH: the older way to hear when a nick comes online or leaves (many
// clients still use it for their notify list). It shares the index of
// MONITOR; only the list and the numerics are its own (UnrealIRCd's).

const watchMax = 128

const (
	rplLogon          = "600"
	rplLogoff         = "601"
	rplWatchOff       = "602"
	rplWatchStat      = "603"
	rplNowOn          = "604"
	rplNowOff         = "605"
	rplWatchList      = "606"
	rplEndOfWatchList = "607"
	errTooManyWatch   = "512"
)

func init() {
	commands["WATCH"] = command{0, false, (*Server).cmdWatch}
	helpTopics["WATCH"] = []string{"WATCH [+nick] [-nick] [L] [S] [C]",
		"Your notify list, kept on the server: +nick adds, -nick removes, L lists who is online (uppercase: also who is offline), S shows a summary, C clears it.",
		"At most " + strconv.Itoa(watchMax) + " nicks. Newer clients use MONITOR for the same thing."}
}

// watchStatus sends 604 (online) or 605 (offline) for nick; off is the
// numeric used when the nick isn't there.
func (s *Server) watchStatus(c *Client, nick, on, off, onText, offText string) {
	if u := s.net.UserByNick(nick); u != nil && !u.Service {
		s.reply(c, on, u.Nick, u.Ident, u.Host, strconv.FormatInt(u.NickTS, 10), onText)
	} else if off != "" {
		s.reply(c, off, nick, "*", "*", "0", offText)
	}
}

func (s *Server) cmdWatch(c *Client, m irc.Message) {
	var words []string
	for _, p := range m.Params {
		words = append(words, strings.FieldsFunc(p, func(r rune) bool { return r == ' ' || r == ',' })...)
	}
	if len(words) == 0 {
		words = []string{"l"}
	}
	listed := false
	for _, w := range words {
		switch {
		case w[0] == '+':
			nick := w[1:]
			if !irc.ValidNick(nick, s.cfg.Limits.NickLen) {
				continue
			}
			key := irc.Fold(nick)
			if _, have := c.watch[key]; !have {
				if len(c.watch) >= watchMax {
					s.reply(c, errTooManyWatch, nick, "Maximum size for WATCH-list is "+strconv.Itoa(watchMax)+" entries")
					continue
				}
				if c.watch == nil {
					c.watch = make(map[string]string)
				}
				c.watch[key] = nick
				s.indexWatch(c, key)
			}
			s.watchStatus(c, nick, rplNowOn, rplNowOff, "is online", "is offline")
		case w[0] == '-':
			nick := w[1:]
			key := irc.Fold(nick)
			if _, have := c.watch[key]; !have {
				continue
			}
			delete(c.watch, key)
			s.unindexWatch(c, key)
			s.watchStatus(c, nick, rplWatchOff, rplWatchOff, "stopped watching", "stopped watching")
		case w == "C" || w == "c":
			s.watchDrop(c)
		case (w == "S" || w == "s") && !listed:
			listed = true
			on := 0
			for cl := range s.watchers[irc.Fold(c.user.Nick)] {
				if _, ok := cl.watch[irc.Fold(c.user.Nick)]; ok {
					on++
				}
			}
			s.reply(c, rplWatchStat, "You have "+strconv.Itoa(len(c.watch))+" and are on "+strconv.Itoa(on)+" WATCH entries")
			var nicks []string
			for _, n := range c.watch {
				nicks = append(nicks, n)
			}
			for len(nicks) > 0 {
				line, n := "", 0
				for n < len(nicks) && len(line)+len(nicks[n])+1 < 400 {
					line += nicks[n] + " "
					n++
				}
				s.reply(c, rplWatchList, strings.TrimSpace(line))
				nicks = nicks[n:]
			}
			s.reply(c, rplEndOfWatchList, "End of WATCH "+w)
		case (w == "L" || w == "l") && !listed:
			listed = true
			off := ""
			if w == "L" {
				off = rplNowOff
			}
			for _, nick := range c.watch {
				s.watchStatus(c, nick, rplNowOn, off, "is online", "is offline")
			}
			s.reply(c, rplEndOfWatchList, "End of WATCH "+w)
		}
	}
}

// watchDrop empties c's WATCH list.
func (s *Server) watchDrop(c *Client) {
	for key := range c.watch {
		delete(c.watch, key)
		s.unindexWatch(c, key)
	}
}

package server

// WEBIRC (IRCv3 WebIRC): a trusted web gateway ([[webirc]] in beeircd.conf,
// like BeeRoom / The Lounge) sends, before registration,
//
//	WEBIRC <password> <gateway> <hostname> <ip> [:flags]
//
// and from then on the connection is the person behind the gateway: their
// IP and host count for Z-lines, bans, session limits, the connect
// throttle, DNSBL, cloaks and WHOIS, and travel over server links. The
// gateway's own IP skips the per-IP limits (it carries many people), but
// only listed gateway IPs may send WEBIRC at all.

import (
	"crypto/subtle"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/passwd"
)

// webircGateway reports whether ip is a [[webirc]] gateway host.
func (s *Server) webircGateway(ip string) bool {
	return len(s.cfg.WebIRCFor(ip)) > 0
}

func (s *Server) cmdWebirc(c *Client, m irc.Message) {
	if c.registered || c.webirc != "" || c.webircBusy {
		return // after registration (or a second time): ignored, as the spec says
	}
	gw := c.ip
	blocks := s.cfg.WebIRCFor(gw)
	if len(blocks) == 0 {
		s.snoticeEvery("webirc-host:"+gw, time.Minute, 'a', "WEBIRC from %s refused: not a [[webirc]] gateway host", gw)
		s.quit(c, "WEBIRC: this address is not a trusted gateway")
		return
	}
	pw, name, flags := m.Param(0), m.Param(1), m.Param(4)
	ip, ok := webircIP(m.Param(3))
	if !ok {
		s.snoticeEvery("webirc-ip:"+gw, time.Minute, 'a', "WEBIRC from %s (%s) refused: %q is not an IP", gw, name, m.Param(3))
		s.quit(c, "WEBIRC: the IP is not valid")
		return
	}
	host := webircHost(m.Param(2), ip)
	refuse := func() {
		s.snoticeEvery("webirc-pw:"+gw, time.Minute, 'a', "WEBIRC from %s (%s) refused: wrong password", gw, name)
		s.quit(c, "WEBIRC: wrong password")
	}
	var hashed []config.WebIRC
	for _, b := range blocks {
		if b.Hashed() {
			hashed = append(hashed, b)
			continue
		}
		if subtle.ConstantTimeCompare([]byte(pw), []byte(b.Password)) == 1 {
			s.webircApply(c, b.Name, ip, host, flags)
			return
		}
	}
	if len(hashed) == 0 {
		refuse()
		return
	}
	// A mkpasswd hash: argon2 off the loop; registration waits for it.
	c.webircBusy = true
	go func() {
		match := ""
		for _, b := range hashed {
			if passwd.Check(pw, b.Password) {
				match = b.Name
				break
			}
		}
		s.post(func() {
			c.webircBusy = false
			if c.closed {
				return
			}
			if match == "" {
				refuse()
				return
			}
			s.webircApply(c, match, ip, host, flags)
		})
	}()
}

// webircApply turns c into the person behind gateway name.
func (s *Server) webircApply(c *Client, name, ip, host, flags string) {
	old := c.ip
	gatewayTLS := c.tls
	if a, err := netip.ParseAddr(old); err == nil && a.Unmap().IsLoopback() {
		gatewayTLS = true // same machine: nothing travels in the clear
	}
	if s.perIP[old]--; s.perIP[old] <= 0 {
		delete(s.perIP, old)
	}
	s.doneUnregistered(c)
	c.ip, c.host = ip, host
	s.perIP[ip]++
	c.webirc = name
	c.certfp = "" // the gateway's certificate is not the person's
	c.tls = gatewayTLS && slices.Contains(strings.Fields(flags), "secure")
	// Forget lookups still running for the gateway's IP.
	c.lookupGen++
	c.identBusy, c.identAnswer = false, "" // an ident answer was the gateway's
	c.hostDone = true
	c.dnsblBusy, c.dnsblListed = false, nil
	s.log.Printf("webirc %s: %s is %s (%s)", name, old, ip, host)

	if z := s.svc.ZlineFor(ip); z != nil {
		s.svc.LogBanHit(z.Kind, z.Mask, ip, z.SetBy, z.Reason)
		s.sno('x', "Z-line %s stopped a connection from %s (WEBIRC %s)", z.Mask, ip, name)
		s.quit(c, "Z-lined: "+z.Reason)
		return
	}
	if why := s.admitConn(c, time.Now()); why != "" {
		s.quit(c, why)
		return
	}
	if n, max := s.sessions(ip), s.svc.SessionLimit(ip); n > max {
		s.svc.LogSessionLimit(ip, max, c.logMask(c.nick))
		s.sno('a', "Client %s with IP %s rejected: maxperip limit exceeded (%d local, max %d) (WEBIRC %s)", orStr(c.nick, "[Unknown user]"), ip, n, max, name)
		s.quit(c, s.cfg.Messages.TooManyText())
		return
	}
	s.dnsblStart(c)
	if c.closed {
		return
	}
	s.tryRegister(c)
}

// webircIP checks the IP a gateway sent.
func webircIP(v string) (string, bool) {
	a, err := netip.ParseAddr(v)
	if err != nil || a.IsUnspecified() {
		return "", false
	}
	return a.Unmap().String(), true
}

// webircHost uses the gateway's hostname when it looks like one, else the IP.
func webircHost(name, ip string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" || name == ip || len(name) > 63 || !strings.Contains(name, ".") {
		return irc.DisplayIP(ip)
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return irc.DisplayIP(ip) // an IP that isn't theirs
	}
	letter := false
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			letter = true
		case r >= '0' && r <= '9', r == '-', r == '.':
		default:
			return irc.DisplayIP(ip)
		}
	}
	if !letter || strings.HasPrefix(name, ".") || strings.Contains(name, "..") || strings.HasPrefix(name, "-") {
		return irc.DisplayIP(ip)
	}
	return name
}

package server

// WebSocket ports ([[listen]] websocket = true): IRC from a web page, as
// in the IRCv3 WebSocket spec. Each WebSocket message is one IRC line
// without CR LF; the subprotocols binary.ircv3.net and text.ircv3.net are
// offered (text when the page asks for none). After the handshake the
// connection is wrapped as a net.Conn that reads and writes lines, so the
// rest of the server sees an ordinary client.

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/irc"
)

const (
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsWait       = 10 * time.Second // for the TLS and HTTP handshake
	wsMaxMessage = maxInput + 2
	wsBinary     = "binary.ircv3.net"
	wsText       = "text.ircv3.net"
	wsReplace    = "�"
)

var (
	errWSProtocol = errors.New("websocket: protocol error")
	errWSTooBig   = errors.New("websocket: message too big")
	errWSBadText  = errors.New("websocket: text message is not UTF-8")
)

// acceptWebSocket does the TLS and HTTP handshake off the loop, then hands
// the connection on like any other.
func (a *acceptor) acceptWebSocket(conn net.Conn, l listener) {
	defer a.wg.Done()
	if l.proxy && !l.proxyAllowed(conn.RemoteAddr()) {
		conn.Close() // not our proxy: nobody else may claim an address
		return
	}
	raw := conn
	if l.tls {
		conn = tls.Server(conn, l.tlsConf)
	}
	conn.SetDeadline(time.Now().Add(wsWait))
	r := bufio.NewReaderSize(conn, 4096)
	var deny func(net.IP) bool
	if a.refuseIP != nil {
		deny = func(ip net.IP) bool { return a.refuseIP(ip, conn, l) }
	}
	ws, err := wsHandshake(conn, r, l, deny)
	if err != nil {
		raw.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	if !a.hand(ws, ws.secure) {
		raw.Close()
	}
}

// wsHandshake reads the HTTP upgrade request and answers it. deny (the
// gate only; nil otherwise) is asked about the visitor address a proxy in
// front gives, before the upgrade is answered: true means it was refused,
// and gets a 403.
func wsHandshake(conn net.Conn, r *bufio.Reader, l listener, deny func(net.IP) bool) (*wsConn, error) {
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, err
	}
	refuse := func(code int, text string) (*wsConn, error) {
		fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			code, http.StatusText(code), len(text), text)
		return nil, errors.New(text)
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	switch {
	case req.Method != http.MethodGet:
		return refuse(http.StatusMethodNotAllowed, "This is an IRC WebSocket port.\n")
	case !headerHas(req.Header, "Upgrade", "websocket") || !headerHas(req.Header, "Connection", "upgrade"):
		return refuse(http.StatusUpgradeRequired, "This is an IRC WebSocket port: connect with an IRC web client.\n")
	case req.Header.Get("Sec-WebSocket-Version") != "13":
		return refuse(http.StatusBadRequest, "WebSocket version 13 is needed.\n")
	}
	if k, err := base64.StdEncoding.DecodeString(key); err != nil || len(k) != 16 {
		return refuse(http.StatusBadRequest, "Bad Sec-WebSocket-Key.\n")
	}
	if !l.originAllowed(req.Header.Get("Origin")) {
		return refuse(http.StatusForbidden, "This web page may not connect here.\n")
	}
	proto := ""
	for _, p := range headerTokens(req.Header, "Sec-WebSocket-Protocol") {
		if p == wsBinary || p == wsText && proto == "" {
			proto = p
		}
	}
	ws := &wsConn{Conn: conn, r: r, text: proto != wsBinary, secure: l.tls}
	if l.proxy {
		// The proxy in front (nginx, Apache) gives the visitor's address.
		if ip := forwardedIP(req.Header); ip != nil {
			if deny != nil && deny(ip) {
				return refuse(http.StatusForbidden, "Connection refused.\n")
			}
			ws.remote = &net.TCPAddr{IP: ip}
		}
		if strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "https") {
			ws.secure = true
		}
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	var b strings.Builder
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n")
	b.WriteString("Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n")
	if proto != "" {
		b.WriteString("Sec-WebSocket-Protocol: " + proto + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}
	return ws, nil
}

// headerTokens returns the comma-separated tokens of header name, lower case.
func headerTokens(h http.Header, name string) []string {
	var out []string
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

func headerHas(h http.Header, name, token string) bool {
	for _, t := range headerTokens(h, name) {
		if t == token {
			return true
		}
	}
	return false
}

// forwardedIP is the visitor's address from the proxy's headers: the last
// X-Forwarded-For entry (the one our proxy added), else X-Real-IP.
func forwardedIP(h http.Header) net.IP {
	if v := h.Values("X-Forwarded-For"); len(v) > 0 {
		parts := strings.Split(v[len(v)-1], ",")
		if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
			return ip
		}
	}
	return net.ParseIP(strings.TrimSpace(h.Get("X-Real-IP")))
}

// originAllowed reports whether a page from origin may connect: any page
// when the port has no origins list. Entries match the whole origin
// (https://chat.example.org) or its host (chat.example.org, *.example.org).
func (l listener) originAllowed(origin string) bool {
	if len(l.origins) == 0 {
		return true
	}
	origin = strings.ToLower(origin)
	host := origin
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, o := range l.origins {
		o = strings.ToLower(o)
		if irc.Match(o, origin) || irc.Match(o, host) {
			return true
		}
	}
	return false
}

// wsConn is a WebSocket connection seen as a stream of IRC lines.
type wsConn struct {
	net.Conn
	r      *bufio.Reader
	remote net.Addr // from the proxy's headers; nil: the TCP peer
	text   bool     // text frames: what we send must be UTF-8
	secure bool     // TLS here or at the proxy in front

	// read side (one reader)
	pending []byte // lines ready for Read, CR LF ended
	msg     []byte // a fragmented message being put together
	inMsg   bool
	msgText bool
	err     error

	wmu   sync.Mutex // writes come from the write loop and from pings
	wpart []byte     // the start of a line a Write didn't finish
	once  sync.Once
}

func (w *wsConn) RemoteAddr() net.Addr {
	if w.remote != nil {
		return w.remote
	}
	return w.Conn.RemoteAddr()
}

// Read returns the received lines, each ended with CR LF.
func (w *wsConn) Read(p []byte) (int, error) {
	for len(w.pending) == 0 {
		if w.err != nil {
			return 0, w.err
		}
		if err := w.readMessage(); err != nil {
			switch {
			case errors.Is(err, errWSTooBig):
				w.sendClose(1009)
			case errors.Is(err, errWSBadText):
				w.sendClose(1007)
			case errors.Is(err, errWSProtocol):
				w.sendClose(1002)
			case err == io.EOF: // the page closed: answer its close frame
				w.sendClose(1000)
			}
			w.err = err
			return 0, err
		}
	}
	n := copy(p, w.pending)
	w.pending = w.pending[n:]
	return n, nil
}

// readMessage reads frames until a whole message is in, and queues it as a
// line. Pings are answered on the way; a close frame ends the stream.
func (w *wsConn) readMessage() error {
	for {
		op, fin, data, err := w.frame()
		if err != nil {
			return err
		}
		switch op {
		case 0x1, 0x2:
			if w.inMsg {
				return errWSProtocol
			}
			w.msg, w.inMsg, w.msgText = append(w.msg[:0], data...), !fin, op == 0x1
		case 0x0:
			if !w.inMsg {
				return errWSProtocol
			}
			if len(w.msg)+len(data) > wsMaxMessage {
				return errWSTooBig
			}
			w.msg, w.inMsg = append(w.msg, data...), !fin
		case 0x8:
			return io.EOF
		case 0x9:
			w.wmu.Lock()
			_, err := w.Conn.Write(wsFrame(nil, 0xA, data))
			w.wmu.Unlock()
			if err != nil {
				return err
			}
			continue
		case 0xA:
			continue
		default:
			return errWSProtocol
		}
		if w.inMsg {
			continue
		}
		line := bytes.TrimRight(w.msg, "\r\n")
		if w.msgText && !utf8.Valid(line) {
			return errWSBadText
		}
		if len(line) == 0 {
			continue
		}
		w.pending = append(append(make([]byte, 0, len(line)+2), line...), '\r', '\n')
		return nil
	}
}

// frame reads one frame from the client, unmasked.
func (w *wsConn) frame() (op byte, fin bool, data []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(w.r, h[:]); err != nil {
		return
	}
	fin, op = h[0]&0x80 != 0, h[0]&0x0f
	if h[0]&0x70 != 0 || h[1]&0x80 == 0 { // no extensions; clients must mask
		return 0, false, nil, errWSProtocol
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(w.r, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(w.r, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if op >= 0x8 && (n > 125 || !fin) {
		return 0, false, nil, errWSProtocol
	}
	if n > wsMaxMessage {
		return 0, false, nil, errWSTooBig
	}
	var key [4]byte
	if _, err = io.ReadFull(w.r, key[:]); err != nil {
		return
	}
	data = make([]byte, n)
	if _, err = io.ReadFull(w.r, data); err != nil {
		return
	}
	for i := range data {
		data[i] ^= key[i&3]
	}
	return op, fin, data, nil
}

// Write sends each CR LF ended line in p as one message.
func (w *wsConn) Write(p []byte) (int, error) {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	data := append(w.wpart, p...)
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		w.wpart = data
		return len(p), nil
	}
	w.wpart = append([]byte(nil), data[end+1:]...)
	var out []byte
	for _, line := range bytes.Split(data[:end], []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue
		}
		op := byte(0x2)
		if w.text {
			op = 0x1
			if !utf8.Valid(line) {
				line = bytes.ToValidUTF8(line, []byte(wsReplace))
			}
		}
		out = wsFrame(out, op, line)
	}
	if _, err := w.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close sends a close frame when no write is stuck, then closes.
func (w *wsConn) Close() error {
	w.sendClose(1000)
	return w.Conn.Close()
}

func (w *wsConn) sendClose(code uint16) {
	w.once.Do(func() {
		if !w.wmu.TryLock() {
			return // a write is stuck on a slow client: just close
		}
		defer w.wmu.Unlock()
		w.Conn.SetWriteDeadline(time.Now().Add(time.Second))
		w.Conn.Write(wsFrame(nil, 0x8, binary.BigEndian.AppendUint16(nil, code)))
	})
}

// wsFrame appends an unmasked, final frame (servers don't mask).
func wsFrame(out []byte, op byte, data []byte) []byte {
	out = append(out, 0x80|op)
	switch n := len(data); {
	case n < 126:
		out = append(out, byte(n))
	case n <= 0xffff:
		out = append(out, 126)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
	default:
		out = append(out, 127)
		out = binary.BigEndian.AppendUint64(out, uint64(n))
	}
	return append(out, data...)
}

package server

import (
	"time"

	"github.com/fhazal/beeircd/internal/store"
)

// WHOWAS survives a restart: the entries are saved to the database every
// few minutes and when the server stops, and read back at start
// (UnrealIRCd's whowasdb). Entries older than a week are not kept.

const (
	whowasSaveEvery = 15 * time.Minute
	whowasKeep      = 7 * 24 * time.Hour
)

// loadWhowas reads the saved entries.
func (s *Server) loadWhowas(now time.Time) {
	s.whowasSaved = now
	all, err := s.store.Whowas()
	if err != nil {
		s.log.Printf("services database: whowas: %v", err)
		return
	}
	for _, e := range all {
		if now.Sub(e.At) <= whowasKeep {
			s.whowas = append(s.whowas, whowasEntry{e.Nick, e.Ident, e.Host, e.Realname, e.Server, e.At})
		}
	}
	if len(s.whowas) > whowasSize {
		s.whowas = s.whowas[len(s.whowas)-whowasSize:]
	}
}

func (s *Server) whowasTick(now time.Time) {
	if s.whowasDirty && now.Sub(s.whowasSaved) >= whowasSaveEvery {
		s.saveWhowas(now)
	}
}

// saveWhowas writes the entries when something changed.
func (s *Server) saveWhowas(now time.Time) {
	s.whowasSaved = now
	if !s.whowasDirty {
		return
	}
	all := make([]store.Whowas, 0, len(s.whowas))
	for _, e := range s.whowas {
		if now.Sub(e.at) <= whowasKeep {
			all = append(all, store.Whowas{Nick: e.nick, Ident: e.ident, Host: e.host, Realname: e.realname, Server: e.server, At: e.at})
		}
	}
	if err := s.store.SaveWhowas(all); err != nil {
		s.log.Printf("services database: whowas: %v", err)
		return
	}
	s.whowasDirty = false
}

package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// IRCd-style ban commands (UnrealIRCd habit). They are short forms of the
// OperServ commands, so there is one list behind both:
//
//	/GLINE [-]<mask> [<duration> <reason>]   = /os akill
//	/ZLINE, /SHUN, /QLINE (/os sqline), /RLINE (/os snline), /ELINE
//	(/os exception ban). No arguments lists them.
var xlineTargets = map[string]struct {
	os   string // the OperServ command
	flag byte
}{
	"GLINE": {"AKILL", 'k'},
	"ZLINE": {"ZLINE", 'k'},
	"SHUN":  {"SHUN", 'k'},
	"QLINE": {"SQLINE", 's'},
	"RLINE": {"SNLINE", 'k'},
	"ELINE": {"EXCEPTION BAN", 'k'},
}

func init() {
	for name := range xlineTargets {
		commands[name] = command{0, false, (*Server).cmdXline}
	}
}

func (s *Server) cmdXline(c *Client, m irc.Message) {
	t := xlineTargets[m.Command]
	if !s.needFlag(c, nil, t.flag) {
		return
	}
	var text string
	switch p := m.Params; {
	case len(p) == 0:
		text = t.os + " LIST"
	case strings.HasPrefix(p[0], "-"):
		text = t.os + " DEL " + p[0][1:]
	default:
		mask := strings.TrimPrefix(p[0], "+")
		rest := p[1:]
		expiry := ""
		if len(rest) > 1 {
			if d, ok := xlineDuration(rest[0]); ok {
				expiry, rest = d, rest[1:]
			}
		}
		reason := strings.Join(rest, " ")
		if reason == "" {
			reason = "No reason given"
		}
		text = strings.TrimSpace(t.os + " ADD " + expiry + " " + mask + " " + reason)
	}
	s.svc.MessageAlias(c.uid, "os", strings.Join(strings.Fields(text), " "))
}

// xlineDuration reads UnrealIRCd's durations (1d, 2h30m, 5s, 3600 =
// seconds, 0 = until removed) as an OperServ +expiry in seconds. Without
// one, OperServ's ban_expiry applies (30 days).
func xlineDuration(arg string) (string, bool) {
	d, err := config.ParseBanDuration(arg)
	if err != nil {
		return "", false
	}
	if d == 0 {
		return "+0", true
	}
	return "+" + strconv.FormatInt(max(1, int64(d/time.Second)), 10) + "s", true
}

// shunAllowed are the commands a shunned person may still use
// (UnrealIRCd's list).
var shunAllowed = map[string]bool{"PING": true, "PONG": true, "QUIT": true, "PART": true, "ADMIN": true}

// timedBan is a ~t: list entry and when it lifts.
type timedBan struct {
	channel string
	mode    byte
	mask    string
	until   time.Time
}

// noteTimedBans remembers ~t: entries a mode change added.
func (s *Server) noteTimedBans(e *state.ChannelMode) {
	for _, m := range e.Changes {
		if !m.Add || (m.Mode != 'b' && m.Mode != 'e' && m.Mode != 'I') {
			continue
		}
		if mins, ok := irc.TimedBan(m.Arg); ok {
			s.timedBans = append(s.timedBans, timedBan{e.Channel, m.Mode, m.Arg, time.Now().Add(time.Duration(mins) * time.Minute)})
		}
	}
}

// expireTimedBans lifts ~t: entries whose time is up.
func (s *Server) expireTimedBans(now time.Time) {
	keep := s.timedBans[:0]
	var due []timedBan
	for _, t := range s.timedBans {
		if now.Before(t.until) {
			keep = append(keep, t)
		} else {
			due = append(due, t)
		}
	}
	s.timedBans = keep
	for _, t := range due {
		ch := s.net.Channel(t.channel)
		if ch == nil {
			continue
		}
		for _, e := range ch.Lists[t.mode] {
			if e.Mask == t.mask {
				s.emit(&state.ChannelMode{Channel: ch.Name, By: s.cfg.Server.Name, At: now,
					Changes: []state.ModeChange{{Add: false, Mode: t.mode, Arg: t.mask}}})
				break
			}
		}
	}
}
