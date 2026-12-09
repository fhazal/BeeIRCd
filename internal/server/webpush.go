package server

// Phone notifications (IRCv3 draft/webpush). A registered nick's phone or
// browser gets a push when their nick is said in a channel or a private
// message comes while the account is connected nowhere on the network,
// or every session of it is away (a bouncer or an app that stays
// connected sets AWAY when the person leaves).
//
// The server that runs services (the hub here) has the VAPID key, the
// subscriptions (services database) and does the sending, off the loop
// (internal/webpush). It works out a small watch list: for each account
// with a subscription, its nicks, the channels to look for its nick in
// (where it was when it last disconnected, 14 days; where it has ChanServ
// access) and whether private messages and mentions are on. The other
// BeeIRCd servers get the key and a copy of the list over the link
// (webpush_link.go), offer the cap with the key, pass WEBPUSH commands to
// the hub, and ask it for a push when one of their own people writes to
// a watched account; channel traffic itself never goes to the hub.
//
// Contract with BeeRoom (PLAN-webpush.md):
//   WEBPUSH REGISTER <endpoint> <p256dh=..;auth=..>  -> WEBPUSH REGISTER <endpoint>
//   WEBPUSH UNREGISTER <endpoint>                    -> WEBPUSH UNREGISTER <endpoint>
//   WEBPUSH LIST -> WEBPUSH DEVICE <endpoint> <label> <created> <lastused|0> ..., WEBPUSH END
//   WEBPUSH SET [<mentions|private|text> <on|off>]   -> WEBPUSH SETTINGS mentions=on private=on text=off
//   FAIL WEBPUSH <INVALID_PARAMS|INTERNAL_ERROR|MAX_REGISTRATIONS|ACCOUNT_REQUIRED|DISABLED> [<endpoint>] :<text>

import (
	"crypto/x509"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/services"
	"github.com/fhazal/beeircd/internal/state"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/webpush"
)

const (
	webpushCap = "draft/webpush"
	// wpHiddenTag marks a push whose text was left out (SET TEXT OFF).
	wpHiddenTag = "beeircd.org/hidden"
	// wpRemember is how long the channels of the last disconnect count.
	wpRemember = 14 * 24 * time.Hour
	// wpGap: one push per account per channel (or sender) per minute.
	wpGap = time.Minute
	// wpHourMax pushes per account per hour.
	wpHourMax = 30
	// wpRefreshEvery the hub works the watch list out again (ChanServ
	// access, grouped nicks and the 14 days change without telling us).
	wpRefreshEvery = 2 * time.Minute
	// wpAnswerWait is how long a WEBPUSH command passed to the hub waits.
	wpAnswerWait = 15 * time.Second
	// wpMaxText bytes of a message go to the hub (it cuts to fit a push).
	wpMaxText = 3000
)

// wpState is everything phone notifications keep in memory.
type wpState struct {
	key    *webpush.VAPID // services server: our key, once loaded or made
	pub    string         // the key offered to clients here ("" = no cap)
	hubKey string         // other servers: the key the services server sent ("" none)
	hubSID string         // other servers: the services server it came from
	// watch is the watch list by folded account: worked out here on the
	// services server, a copy elsewhere (next while one comes in, known
	// once a whole one came).
	watch   map[string]*wpWatch
	next    map[string]*wpWatch
	known   bool
	nickIdx map[string]string   // folded nick -> folded account
	chanIdx map[string][]string // folded channel -> folded accounts
	dirty   bool                // the indexes need building again
	// asked: when each account was last asked for, per channel or sender
	// (here, as the server the message came to); sent and hour are the
	// services server's own count of pushes.
	asked map[string]time.Time
	sent  map[string]time.Time
	hour  map[string][]time.Time
	// pending are WEBPUSH commands waiting for the services server.
	pending   map[string]*wpPending
	seq       uint64
	sender    *webpush.Sender
	refreshed time.Time
	swept     time.Time
	// Tests: let pushes reach a push endpoint on this machine and trust
	// its certificate.
	allowPrivate bool
	rootCAs      *x509.CertPool
}

// wpWatch is one account on the watch list.
type wpWatch struct {
	account  string   // as registered
	private  bool     // private messages push
	mentions bool     // mentions push
	nicks    []string // folded, sorted
	chans    []string // folded, sorted
}

func (w *wpWatch) flags() string {
	f := ""
	if w.private {
		f += "p"
	}
	if w.mentions {
		f += "m"
	}
	if f == "" {
		return "-"
	}
	return f
}

func (w *wpWatch) same(o *wpWatch) bool {
	return w != nil && o != nil && w.account == o.account && w.private == o.private && w.mentions == o.mentions &&
		slices.Equal(w.nicks, o.nicks) && slices.Equal(w.chans, o.chans)
}

// wpPending is a WEBPUSH command passed to the services server.
type wpPending struct {
	c     *Client
	label string
	lines []string // held back for the label before the command was passed on
	raw   []string // the answer so far (REPLY), without a source
	at    time.Time
}

// wpSetup runs once services are up: the key on the services server, the
// watch list, what is offered.
func (s *Server) wpSetup() {
	s.wp.watch = map[string]*wpWatch{}
	s.wp.asked = map[string]time.Time{}
	s.wp.sent = map[string]time.Time{}
	s.wp.hour = map[string][]time.Time{}
	s.wp.pending = map[string]*wpPending{}
	s.svc.OnWebPush(s.wpRefreshName)
	if !s.svc.Off() {
		s.wpHubKey()
		s.wpRefreshAll(time.Now())
	}
	s.wp.pub = s.wpOfferKey()
}

// accountRenamed and accountDropped are what services tell the server
// about accounts (privhistory.go and here).
func (s *Server) accountRenamed(old, now string) {
	s.privateAccountRenamed(old, now)
	s.wpRefreshName(old)
	s.wpRefreshName(now)
}

func (s *Server) accountDropped(name string) {
	s.privateAccountDropped(name)
	s.wpRefreshName(name)
}

// wpHubKey is the services server's VAPID key, loaded from the database
// or made and saved the first time; nil when it can't be (read-only).
func (s *Server) wpHubKey() *webpush.VAPID {
	if s.wp.key != nil || s.svc.Off() || !s.cfg.WebPush.On() {
		return s.wp.key
	}
	kept, err := s.store.WebPushVAPID()
	if err != nil {
		s.log.Printf("services database: webpush key: %v", err)
		return nil
	}
	if kept != "" {
		k, err := webpush.ParseVAPID(kept)
		if err != nil {
			s.log.Printf("services database: webpush key does not read: %v", err)
			return nil
		}
		s.wp.key = k
		return k
	}
	if s.svc.ReadOnly() {
		return nil // made once it can be saved: a new key at every start would lose every phone
	}
	k, err := webpush.NewVAPID()
	if err == nil {
		err = s.store.SetWebPushVAPID(k.Private())
	}
	if err != nil {
		s.log.Printf("services database: webpush key: %v", err)
		return nil
	}
	s.log.Printf("webpush: made the VAPID key for phone notifications")
	s.wp.key = k
	return k
}

// wpOfferKey is the key this server offers clients now, "" for none:
// [webpush] and the IRCv3 drafts on, and the key known (ours, or the
// services server's while it is linked).
func (s *Server) wpOfferKey() string {
	if !s.cfg.WebPush.On() || !s.cfg.IRCv3Drafts() {
		return ""
	}
	if !s.svc.Off() {
		if k := s.wpHubKey(); k != nil {
			return k.Public()
		}
		return ""
	}
	if s.wp.hubSID == "" || s.links.servers[s.wp.hubSID] == nil {
		return ""
	}
	return s.wp.hubKey
}

// wpSync offers or withdraws the cap when the key came, went or changed:
// cap-notify clients hear CAP NEW / DEL and get the new VAPID token.
func (s *Server) wpSync() {
	now := s.wpOfferKey()
	was := s.wp.pub
	if now == was {
		return
	}
	s.wp.pub = now
	token := "VAPID=" + now
	if now == "" {
		token = "-VAPID"
	}
	for _, c := range s.clients {
		if c.closed {
			continue
		}
		if now == "" {
			delete(c.caps, webpushCap)
		}
		if c.caps["cap-notify"] && (now == "" || was == "") {
			if now == "" {
				s.capReply(c, "DEL", webpushCap)
			} else {
				s.capReply(c, "NEW", webpushCap)
			}
		}
		if c.registered {
			s.isupportLine(c, token) // a new key, or none any more
		}
	}
}

// isupportLine sends one 005 token on its own (a change after sign-in).
func (s *Server) isupportLine(c *Client, token string) {
	c.send(irc.Message{Source: s.cfg.Server.Name, Command: irc.RplISupport, Params: []string{c.target(), token, "are supported by this server"}, Trailing: true}.String())
}

// wpStop ends the sender (server stop).
func (s *Server) wpStop() {
	if s.wp.sender != nil {
		s.wp.sender.Stop()
		s.wp.sender = nil
	}
}

// wpRehash follows a changed [webpush] or ircv3_drafts.
func (s *Server) wpRehash() {
	s.wpSync()
	if !s.svc.Off() {
		s.wpAnnounce()
		s.wpRefreshAll(time.Now())
	}
}

// ---- the WEBPUSH command ----

// cmdWebpush is WEBPUSH: run here on the services server, else passed to
// it and answered when it replies.
func (s *Server) cmdWebpush(c *Client, m irc.Message) {
	if s.wp.pub == "" {
		s.wpSendLines(c, []irc.Message{wpFail("DISABLED", "Phone notifications are not available on this server")})
		return
	}
	if !s.svc.Off() {
		s.wpSendLines(c, s.wpRun(c.user, m.Params))
		return
	}
	if c.user.Account == "" {
		s.wpSendLines(c, []irc.Message{wpFail("ACCOUNT_REQUIRED", "Log in to your nick first")})
		return
	}
	s.wp.seq++
	id := strconv.FormatUint(s.wp.seq, 36)
	if !s.wpToHub("CMD", append([]string{c.uid, id}, m.Params...)...) {
		s.wpSendLines(c, []irc.Message{wpFail("INTERNAL_ERROR", "Services are not reachable right now, try again later")})
		return
	}
	p := &wpPending{c: c, at: time.Now()}
	if label := m.Tags["label"]; c.capture != nil && label != "" {
		// The answer comes later: it carries the label then.
		p.label, p.lines = label, *c.capture
		c.capture = nil
	}
	s.wp.pending[id] = p
}

// wpSendLines sends lines (no source) to c, from this server.
func (s *Server) wpSendLines(c *Client, lines []irc.Message) {
	for _, m := range lines {
		m.Source = s.cfg.Server.Name
		c.send(m.String())
	}
}

func wpFail(code string, args ...string) irc.Message {
	return irc.Message{Command: "FAIL", Params: append([]string{"WEBPUSH", code}, args...), Trailing: true}
}

func wpReply(args ...string) irc.Message {
	return irc.Message{Command: "WEBPUSH", Params: args}
}

func wpOnOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// wpSettingsLine is WEBPUSH SETTINGS with an account's choices.
func wpSettingsLine(set store.WebPushSettings) irc.Message {
	return wpReply("SETTINGS", "mentions="+wpOnOff(set.Mentions), "private="+wpOnOff(set.Private), "text="+wpOnOff(set.Text))
}

// wpKeys reads "p256dh=<b64url>;auth=<b64url>" (in any order).
func wpKeys(v string) (p256dh, auth string, ok bool) {
	for _, part := range strings.Split(v, ";") {
		k, val, _ := strings.Cut(part, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "p256dh":
			p256dh = strings.TrimSpace(val)
		case "auth":
			auth = strings.TrimSpace(val)
		}
	}
	if p256dh == "" || auth == "" {
		return "", "", false
	}
	pb, err1 := webpush.DecodeKey(p256dh)
	ab, err2 := webpush.DecodeKey(auth)
	if err1 != nil || err2 != nil || webpush.CheckKeys(pb, ab) != nil {
		return "", "", false
	}
	return webpush.EncodeKey(pb), webpush.EncodeKey(ab), true
}

// wpRun runs WEBPUSH for u on the services server and returns the answer.
func (s *Server) wpRun(u *state.User, params []string) []irc.Message {
	if !s.cfg.WebPush.On() || s.wpHubKey() == nil {
		return []irc.Message{wpFail("DISABLED", "Phone notifications are off on this network")}
	}
	if u == nil || u.Account == "" {
		return []irc.Message{wpFail("ACCOUNT_REQUIRED", "Log in to your nick first")}
	}
	a, _ := s.store.AccountByNick(u.Account)
	if a == nil {
		return []irc.Message{wpFail("ACCOUNT_REQUIRED", "Your account no longer exists")}
	}
	sub := strings.ToUpper(irc.Message{Params: params}.Param(0))
	arg := func(i int) string { return irc.Message{Params: params}.Param(i) }
	switch sub {
	case "REGISTER":
		ep := arg(1)
		if ep == "" || arg(2) == "" {
			return []irc.Message{wpFail("INVALID_PARAMS", "Usage: WEBPUSH REGISTER <endpoint> <p256dh=...;auth=...>")}
		}
		if _, err := webpush.CheckEndpoint(ep); err != nil && !(s.wp.allowPrivate && errors.Is(err, webpush.ErrRefused)) {
			return []irc.Message{wpFail("INVALID_PARAMS", ep, "Invalid endpoint: "+err.Error())}
		}
		p256dh, auth, ok := wpKeys(arg(2))
		if !ok {
			return []irc.Message{wpFail("INVALID_PARAMS", ep, "Invalid keys: give p256dh=<key>;auth=<secret> from the push subscription")}
		}
		if s.svc.ReadOnly() {
			return []irc.Message{wpFail("INTERNAL_ERROR", ep, services.ReadonlyRefusal)}
		}
		have := s.store.WebPushSubByEndpoint(ep)
		if (have == nil || have.AccountID != a.ID) && len(s.store.WebPushSubs(a.ID)) >= s.cfg.WebPush.Devices() {
			return []irc.Message{wpFail("MAX_REGISTRATIONS", ep, "You have "+strconv.Itoa(s.cfg.WebPush.Devices())+" devices signed up already; remove one first")}
		}
		if _, err := s.store.AddWebPushSub(a.ID, ep, p256dh, auth, time.Now()); err != nil {
			s.log.Printf("services database: webpush: %v", err)
			return []irc.Message{wpFail("INTERNAL_ERROR", ep, "Something went wrong on the server")}
		}
		if have != nil && have.AccountID != a.ID {
			s.wpRefreshID(have.AccountID) // the browser moved from another account
		}
		s.wpRefresh(a, time.Now())
		return []irc.Message{wpReply("REGISTER", ep)}
	case "UNREGISTER":
		ep := arg(1)
		if ep == "" {
			return []irc.Message{wpFail("INVALID_PARAMS", "Usage: WEBPUSH UNREGISTER <endpoint>")}
		}
		if have := s.store.WebPushSubByEndpoint(ep); have != nil && have.AccountID == a.ID {
			if s.svc.ReadOnly() {
				return []irc.Message{wpFail("INTERNAL_ERROR", ep, services.ReadonlyRefusal)}
			}
			if _, err := s.store.DelWebPushSub(have.ID); err != nil {
				s.log.Printf("services database: webpush: %v", err)
				return []irc.Message{wpFail("INTERNAL_ERROR", ep, "Something went wrong on the server")}
			}
			s.wpRefresh(a, time.Now())
		}
		return []irc.Message{wpReply("UNREGISTER", ep)}
	case "LIST":
		var out []irc.Message
		for _, p := range s.store.WebPushSubs(a.ID) {
			used := "0"
			if p.LastUsed.Unix() > 0 {
				used = strconv.FormatInt(p.LastUsed.Unix(), 10)
			}
			out = append(out, wpReply("DEVICE", p.Endpoint, webpush.Label(p.Endpoint), strconv.FormatInt(p.Created.Unix(), 10), used))
		}
		return append(out, wpReply("END"))
	case "SET":
		set := s.store.WebPushSettings(a.ID)
		if arg(1) == "" {
			return []irc.Message{wpSettingsLine(set)}
		}
		var on, valid bool
		switch strings.ToLower(arg(2)) {
		case "on":
			on, valid = true, true
		case "off":
			valid = true
		}
		switch strings.ToLower(arg(1)) {
		case "mentions":
			set.Mentions = on
		case "private":
			set.Private = on
		case "text":
			set.Text = on
		default:
			valid = false
		}
		if !valid {
			return []irc.Message{wpFail("INVALID_PARAMS", "Usage: WEBPUSH SET [<mentions|private|text> <on|off>]")}
		}
		if s.svc.ReadOnly() {
			return []irc.Message{wpFail("INTERNAL_ERROR", services.ReadonlyRefusal)}
		}
		if err := s.store.SetWebPushSettings(a.ID, set); err != nil {
			s.log.Printf("services database: webpush: %v", err)
			return []irc.Message{wpFail("INTERNAL_ERROR", "Something went wrong on the server")}
		}
		s.wpRefresh(a, time.Now())
		return []irc.Message{wpSettingsLine(set)}
	}
	return []irc.Message{wpFail("INVALID_PARAMS", "Unknown WEBPUSH subcommand; use REGISTER, UNREGISTER, LIST or SET")}
}

// ---- the watch list (worked out on the services server) ----

// wpCompute is account a's watch entry, nil when nothing pushes for it.
func (s *Server) wpCompute(a *store.Account, now time.Time) *wpWatch {
	if len(s.store.WebPushSubs(a.ID)) == 0 || !s.cfg.WebPush.On() {
		return nil
	}
	set := s.store.WebPushSettings(a.ID)
	if !set.Mentions && !set.Private {
		return nil
	}
	w := &wpWatch{account: a.Name, private: set.Private, mentions: set.Mentions}
	nicks, _ := s.store.Nicks(a)
	for _, n := range nicks {
		w.nicks = append(w.nicks, irc.Fold(n))
	}
	if set.Mentions {
		chans := map[string]bool{}
		for name, at := range s.store.WebPushChans(a.ID) {
			if now.Sub(at) < wpRemember {
				chans[irc.Fold(name)] = true
			}
		}
		for _, name := range s.store.ChannelsWithAccess(a.ID) {
			chans[irc.Fold(name)] = true
		}
		for k := range chans {
			w.chans = append(w.chans, k)
		}
	}
	sort.Strings(w.nicks)
	sort.Strings(w.chans)
	return w
}

// wpSet puts w (nil = none) on the list for account key and tells the
// other servers when it changed. Services server only.
func (s *Server) wpSet(key string, w *wpWatch) {
	old := s.wp.watch[key]
	if w == nil {
		if old == nil {
			return
		}
		delete(s.wp.watch, key)
		s.wp.dirty = true
		s.wpBroadcast(wpBee(s.cfg.Server.SID, "UNWATCH", key))
		return
	}
	if w.same(old) {
		return
	}
	s.wp.watch[key] = w
	s.wp.dirty = true
	for _, b := range wpEntryBees(s.cfg.Server.SID, key, w) {
		s.wpBroadcast(b)
	}
}

// wpRefresh works out account a's entry again.
func (s *Server) wpRefresh(a *store.Account, now time.Time) {
	if s.svc.Off() {
		return
	}
	s.wpSet(irc.Fold(a.Name), s.wpCompute(a, now))
}

// wpRefreshID is wpRefresh by account ID.
func (s *Server) wpRefreshID(id int64) {
	if a, _ := s.store.AccountByID(id); a != nil {
		s.wpRefresh(a, time.Now())
	}
}

// wpRefreshName is wpRefresh by name; a name that is no account (any
// more) leaves the list.
func (s *Server) wpRefreshName(name string) {
	if s.svc.Off() || name == "" {
		return
	}
	a, _ := s.store.AccountByNick(name)
	if a == nil || !irc.EqualFold(a.Name, name) {
		s.wpSet(irc.Fold(name), nil)
		if a == nil {
			return
		}
	}
	s.wpRefresh(a, time.Now())
}

// wpRefreshAll works the whole list out again.
func (s *Server) wpRefreshAll(now time.Time) {
	if s.svc.Off() {
		return
	}
	s.wp.refreshed = now
	keep := map[string]bool{}
	for _, id := range s.store.WebPushAccounts() {
		a, _ := s.store.AccountByID(id)
		if a == nil {
			continue
		}
		key := irc.Fold(a.Name)
		keep[key] = true
		s.wpSet(key, s.wpCompute(a, now))
	}
	for key := range s.wp.watch {
		if !keep[key] {
			s.wpSet(key, nil)
		}
	}
}

// wpIndex builds the nick and channel indexes when the list changed.
func (s *Server) wpIndex() {
	if !s.wp.dirty && s.wp.nickIdx != nil {
		return
	}
	s.wp.dirty = false
	s.wp.nickIdx = map[string]string{}
	s.wp.chanIdx = map[string][]string{}
	keys := make([]string, 0, len(s.wp.watch))
	for k := range s.wp.watch {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w := s.wp.watch[k]
		for _, n := range w.nicks {
			s.wp.nickIdx[n] = k
		}
		for _, ch := range w.chans {
			s.wp.chanIdx[ch] = append(s.wp.chanIdx[ch], k)
		}
	}
}

// wpBeforeEvent adds, on the services server, the channels a watched
// account was in when it disconnects or logs out (before ev applies).
func (s *Server) wpBeforeEvent(ev state.Event) {
	if s.svc.Off() || s.svc.ReadOnly() {
		return
	}
	var u *state.User
	switch e := ev.(type) {
	case *state.UserQuit:
		u = s.net.UserByUID(e.UID)
	case *state.Login:
		if u = s.net.UserByUID(e.UID); u != nil && irc.EqualFold(u.Account, e.Account) {
			return // the same account: not leaving it
		}
	default:
		return
	}
	if u == nil || u.Account == "" || u.Service {
		return
	}
	a, _ := s.store.AccountByNick(u.Account)
	if a == nil || len(s.store.WebPushSubs(a.ID)) == 0 {
		return
	}
	now := time.Now()
	// Added to what is remembered, not replacing it: another session of
	// the account (a phone app, a script) quitting with no channels must
	// not forget where the person chats. Old ones fall off after wpRemember.
	chans := map[string]time.Time{}
	for name, at := range s.store.WebPushChans(a.ID) {
		if now.Sub(at) < wpRemember {
			chans[name] = at
		}
	}
	for _, ch := range u.Channels {
		chans[ch.Name] = now
	}
	if err := s.store.SetWebPushChans(a.ID, chans); err != nil {
		s.log.Printf("services database: webpush: %v", err)
		return
	}
	s.wpRefresh(a, now)
}

// ---- deciding to push (the server the message came to) ----

// wpOffline: c's PRIVMSG to nick found nobody. A watched account's nick
// with private messages on gets a push (when its account is connected
// nowhere, or only away under another nick); c is told so.
func (s *Server) wpOffline(c *Client, nick, text string) {
	if s.wp.pub == "" || c.user == nil || isCTCPNotAction(text) || len(s.wp.watch) == 0 {
		return
	}
	s.wpIndex()
	key, ok := s.wp.nickIdx[irc.Fold(nick)]
	w := s.wp.watch[key]
	if !ok || w == nil || !w.private || s.net.AccountHere(key) {
		return
	}
	if !s.wpAsk(key, "~"+irc.Fold(c.user.Nick)) {
		return
	}
	m := irc.Message{
		Tags:     map[string]string{"time": time.Now().UTC().Format(timeFormat), "msgid": s.newMsgID()},
		Source:   c.user.Prefix(),
		Command:  "PRIVMSG",
		Params:   []string{nick, wpCut(text)},
		Trailing: true,
	}
	if s.wpRequest(key, m.String()) {
		s.notice(c, nick+" is offline and gets a notification")
	}
}

// wpAway: c's PRIVMSG o was delivered to t, who is away. When t's account
// is watched for private messages and every session of it is away (a
// bouncer or an app that stays connected), a push goes out too; c gets
// the usual away reply only.
func (s *Server) wpAway(c *Client, t *state.User, o *outMsg, text string) {
	if s.wp.pub == "" || c.user == nil || t.Account == "" || t.Service || isCTCPNotAction(text) || len(s.wp.watch) == 0 {
		return
	}
	key := irc.Fold(t.Account)
	w := s.wp.watch[key]
	if w == nil || !w.private || c.user.Account != "" && irc.Fold(c.user.Account) == key || s.net.AccountHere(key) {
		return
	}
	if !s.wpAsk(key, "~"+irc.Fold(c.user.Nick)) {
		return
	}
	m := irc.Message{
		Tags:     map[string]string{"time": o.at.UTC().Format(timeFormat), "msgid": o.msgid},
		Source:   o.msg.Source,
		Command:  "PRIVMSG",
		Params:   []string{t.Nick, wpCut(text)},
		Trailing: true,
	}
	s.wpRequest(key, m.String())
}

// wpMention: c's PRIVMSG o went to channel ch. Every watched account for
// ch whose nick it says gets a push, when connected nowhere or only away.
func (s *Server) wpMention(c *Client, ch *state.Channel, o *outMsg, text string) {
	if s.wp.pub == "" || c.user == nil || isCTCPNotAction(text) || len(s.wp.watch) == 0 {
		return
	}
	s.wpIndex()
	keys := s.wp.chanIdx[irc.Fold(ch.Name)]
	if len(keys) == 0 {
		return
	}
	var words map[string]bool
	for _, key := range keys {
		w := s.wp.watch[key]
		if w == nil || !w.mentions || c.user.Account != "" && irc.Fold(c.user.Account) == key {
			continue
		}
		if words == nil {
			words = nickWords(text)
		}
		said := false
		for _, n := range w.nicks {
			if words[n] {
				said = true
				break
			}
		}
		if !said || s.net.AccountHere(key) || !s.wpAsk(key, irc.Fold(ch.Name)) {
			continue
		}
		m := irc.Message{
			Tags:     map[string]string{"time": o.at.UTC().Format(timeFormat), "msgid": o.msgid},
			Source:   o.msg.Source,
			Command:  "PRIVMSG",
			Params:   []string{ch.Name, wpCut(text)},
			Trailing: true,
		}
		s.wpRequest(key, m.String())
	}
}

// nickWords are the nick-like words of text, folded.
func nickWords(text string) map[string]bool {
	out := map[string]bool{}
	start := -1
	for i := 0; i <= len(text); i++ {
		in := i < len(text) && nickChar(text[i])
		if in && start < 0 {
			start = i
		}
		if !in && start >= 0 {
			out[irc.Fold(text[start:i])] = true
			start = -1
		}
	}
	return out
}

func nickChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("[]\\`_^{|}-", b) >= 0
}

var wpOneLine = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "")

// wpCut keeps a message's text one line and short enough for a link line.
func wpCut(text string) string {
	return irc.Truncate(wpOneLine.Replace(text), wpMaxText)
}

// wpAsk counts a request for account key about where (a channel, or
// "~sender"): false when one went less than a minute ago.
func (s *Server) wpAsk(key, where string) bool {
	k := key + " " + where
	now := time.Now()
	if t, ok := s.wp.asked[k]; ok && now.Sub(t) < wpGap {
		return false
	}
	s.wp.asked[k] = now
	return true
}

// wpRequest asks for a push to account key with line: done here on the
// services server, else sent to it. False when it can't be asked.
func (s *Server) wpRequest(key, line string) bool {
	if !s.svc.Off() {
		s.wpPush(key, line)
		return true
	}
	return s.wpToHub("PUSH", key, line)
}

// ---- pushing (services server) ----

// wpPush sends line to every phone of account key, if its choices, the
// limits and its ignore list allow, and it is connected nowhere or every
// session of it is away.
func (s *Server) wpPush(key, line string) {
	if !s.cfg.WebPush.On() || s.wpHubKey() == nil {
		return
	}
	a, _ := s.store.AccountByNick(key)
	if a == nil || !irc.EqualFold(a.Name, key) || s.net.AccountHere(a.Name) {
		return
	}
	subs := s.store.WebPushSubs(a.ID)
	if len(subs) == 0 {
		return
	}
	m, err := irc.Parse(line)
	if err != nil || m.Command != "PRIVMSG" || len(m.Params) < 2 || m.Source == "" {
		return
	}
	sender, _, _ := strings.Cut(m.Source, "!")
	set := s.store.WebPushSettings(a.ID)
	channel := irc.IsChannel(m.Params[0])
	if channel && !set.Mentions || !channel && !set.Private {
		return
	}
	if services.IsReserved(sender) {
		return
	}
	su := s.net.UserByNick(sender)
	if su != nil && (su.Service || s.svc.IsBot(su)) {
		return
	}
	// MemoServ IGNORE: they don't want to hear from that nick or account.
	if ignored, _ := s.store.Ignores(a, sender); ignored {
		return
	}
	if su != nil && su.Account != "" {
		if ignored, _ := s.store.Ignores(a, su.Account); ignored {
			return
		}
	}
	where := "~" + irc.Fold(sender)
	if channel {
		where = irc.Fold(m.Params[0])
	}
	if !s.wpRate(irc.Fold(a.Name), where, time.Now()) {
		return
	}
	if m.Tags == nil {
		m.Tags = map[string]string{}
	}
	if !set.Text {
		m.Params[1] = ""
		m.Tags[wpHiddenTag] = ""
	}
	m.Trailing = true
	payload := wpFit(m)
	sender2 := s.wpSender()
	subject := s.cfg.WebPushSubject()
	for _, p := range subs {
		pb, err1 := webpush.DecodeKey(p.P256dh)
		ab, err2 := webpush.DecodeKey(p.Auth)
		if err1 != nil || err2 != nil {
			continue
		}
		job := webpush.Job{Sub: webpush.Subscription{Endpoint: p.Endpoint, P256dh: pb, Auth: ab}, Payload: payload,
			Subject: subject, ID: p.ID, Account: a.Name}
		if !sender2.Send(job) {
			s.log.Printf("webpush: queue full, a push for %s dropped", a.Name)
		}
	}
}

// wpFit is m as the push payload: within what one encrypted push holds,
// the text cut when it must be.
func wpFit(m irc.Message) []byte {
	line := m.String()
	if over := len(line) - webpush.MaxPlain; over > 0 {
		t := m.Params[len(m.Params)-1]
		m.Params[len(m.Params)-1] = irc.Truncate(t, max(0, len(t)-over))
		line = m.String()
	}
	return []byte(line)
}

// wpRate counts a push for account key about where: false over one a
// minute per channel or sender, or wpHourMax an hour.
func (s *Server) wpRate(key, where string, now time.Time) bool {
	k := key + " " + where
	if t, ok := s.wp.sent[k]; ok && now.Sub(t) < wpGap {
		return false
	}
	recent := s.wp.hour[key][:0]
	for _, t := range s.wp.hour[key] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= wpHourMax {
		s.wp.hour[key] = recent
		return false
	}
	s.wp.sent[k] = now
	s.wp.hour[key] = append(recent, now)
	return true
}

// wpSender is the background sender, started at the first push.
func (s *Server) wpSender() *webpush.Sender {
	if s.wp.sender == nil {
		s.wp.sender = webpush.NewSender(s.wp.key, webpush.Options{
			AllowPrivate: s.wp.allowPrivate,
			RootCAs:      s.wp.rootCAs,
			Done:         func(r webpush.Result) { s.post(func() { s.wpResult(r) }) },
		})
	}
	return s.wp.sender
}

// wpResult notes how a push went: a subscription the push service says
// is gone is deleted.
func (s *Server) wpResult(r webpush.Result) {
	switch {
	case r.OK():
		if err := s.store.TouchWebPushSub(r.Job.ID, time.Now()); err != nil {
			s.log.Printf("services database: webpush: %v", err)
		}
	case r.Gone():
		if !s.svc.ReadOnly() {
			if _, err := s.store.DelWebPushSub(r.Job.ID); err != nil {
				s.log.Printf("services database: webpush: %v", err)
			}
			s.wpRefreshName(r.Job.Account)
		}
		s.log.Printf("webpush: a device of %s is gone (%s answered %d), removed", r.Job.Account, webpush.Label(r.Job.Sub.Endpoint), r.Status)
	default:
		s.log.Printf("webpush: push to %s for %s failed: %v", webpush.Label(r.Job.Sub.Endpoint), r.Job.Account, r.Err)
	}
}

// wpTick: answers that never came, old counts, the list worked out again.
func (s *Server) wpTick(now time.Time) {
	for id, p := range s.wp.pending {
		if now.Sub(p.at) > wpAnswerWait {
			delete(s.wp.pending, id)
			s.wpAnswer(p, []string{wpFail("INTERNAL_ERROR", "Services did not answer, try again later").String()})
		}
	}
	if now.Sub(s.wp.swept) >= time.Minute {
		s.wp.swept = now
		for k, t := range s.wp.asked {
			if now.Sub(t) >= wpGap {
				delete(s.wp.asked, k)
			}
		}
		for k, t := range s.wp.sent {
			if now.Sub(t) >= wpGap {
				delete(s.wp.sent, k)
			}
		}
		for k, ts := range s.wp.hour {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Hour {
				delete(s.wp.hour, k)
			}
		}
	}
	if !s.svc.Off() && now.Sub(s.wp.refreshed) >= wpRefreshEvery {
		s.wpRefreshAll(now)
	}
}

// wpAnswer delivers the services server's answer to a WEBPUSH command
// (lines without a source), with the label it waited with.
func (s *Server) wpAnswer(p *wpPending, lines []string) {
	c := p.c
	if c == nil || c.closed || !c.registered {
		return
	}
	out := p.lines
	for _, l := range lines {
		m, err := irc.Parse(l)
		if err != nil {
			continue
		}
		m.Source = s.cfg.Server.Name
		out = append(out, m.String())
	}
	if p.label != "" {
		s.flushLabeled(c, p.label, out)
		return
	}
	for _, l := range out {
		c.send(l)
	}
}
