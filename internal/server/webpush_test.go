package server

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/store"
	"github.com/fhazal/beeircd/internal/webpush"
)

// wpPhone is a push service on this machine (https, its own certificate)
// standing in for FCM or Apple: it checks the VAPID header and decrypts
// each push with the subscription's private key, as a phone would.
type wpPhone struct {
	ts     *httptest.Server
	key    *ecdh.PrivateKey
	auth   []byte
	mu     sync.Mutex
	vapid  string         // the server's public key
	status map[string]int // answer by path (201 when not set)
	got    chan wpGot
}

type wpGot struct {
	path string
	line string // the decrypted IRC line
	err  error
}

func newPhone(t *testing.T) *wpPhone {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &wpPhone{key: key, auth: make([]byte, 16), status: map[string]int{}, got: make(chan wpGot, 32)}
	rand.Read(p.auth)
	p.ts = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.ts.Close)
	return p
}

func (p *wpPhone) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	vapid, status := p.vapid, p.status[r.URL.Path]
	p.mu.Unlock()
	g := wpGot{path: r.URL.Path}
	token, k, ok := webpush.ParseAuthorization(r.Header.Get("Authorization"))
	switch {
	case r.Method != http.MethodPost:
		g.err = fmt.Errorf("method %s", r.Method)
	case !ok:
		g.err = fmt.Errorf("authorization %q", r.Header.Get("Authorization"))
	case k != vapid:
		g.err = fmt.Errorf("VAPID key %q, want %q", k, vapid)
	case r.Header.Get("TTL") != "3600" || r.Header.Get("Urgency") != "high" || r.Header.Get("Content-Encoding") != "aes128gcm":
		g.err = fmt.Errorf("headers %v", r.Header)
	case len(body) > 4096:
		g.err = fmt.Errorf("%d bytes", len(body))
	}
	if g.err == nil {
		if c, err := webpush.VerifyToken(token, k); err != nil {
			g.err = err
		} else if c.Aud != p.ts.URL || c.Sub != "https://irc.test.local" && c.Sub != "https://hub.test.local" {
			g.err = fmt.Errorf("claims %+v", c)
		} else if left := time.Until(time.Unix(c.Exp, 0)); left < 11*time.Hour || left > 13*time.Hour {
			g.err = fmt.Errorf("token expires in %s", left)
		}
	}
	if g.err == nil {
		plain, err := webpush.Decrypt(body, p.key, p.auth)
		g.line, g.err = string(plain), err
	}
	if status == 0 {
		status = http.StatusCreated
	}
	w.WriteHeader(status)
	p.got <- g
}

func (p *wpPhone) endpoint(name string) string { return p.ts.URL + "/push/" + name }

func (p *wpPhone) keys() string {
	return "p256dh=" + webpush.EncodeKey(p.key.PublicKey().Bytes()) + ";auth=" + webpush.EncodeKey(p.auth)
}

// push waits for the next push and returns it parsed.
func (p *wpPhone) push(t *testing.T) irc.Message {
	t.Helper()
	select {
	case g := <-p.got:
		if g.err != nil {
			t.Fatalf("push to %s: %v", g.path, g.err)
		}
		m, err := irc.Parse(g.line)
		if err != nil {
			t.Fatalf("push %q: %v", g.line, err)
		}
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("no push came")
	}
	return irc.Message{}
}

// none checks that no push comes for a short while.
func (p *wpPhone) none(t *testing.T, why string) {
	t.Helper()
	select {
	case g := <-p.got:
		t.Fatalf("%s: a push came: %q %v", why, g.line, g.err)
	case <-time.After(300 * time.Millisecond):
	}
}

// wpTrust lets s push to the phone (on this machine, its certificate).
func wpTrust(s *Server, p *wpPhone) {
	pool := x509.NewCertPool()
	pool.AddCert(p.ts.Certificate())
	s.onLoop(func() {
		s.wp.allowPrivate, s.wp.rootCAs = true, pool
		p.mu.Lock()
		p.vapid = s.wp.pub
		p.mu.Unlock()
	})
}

// wpForget clears the minute and hour counts, so the next push may go.
func wpForget(s *Server) {
	s.onLoop(func() { clear(s.wp.asked); clear(s.wp.sent); clear(s.wp.hour) })
}

// wpUser connects nick with caps and registers it with NickServ.
func wpUser(t *testing.T, s *Server, nick string, caps ...string) *tc {
	t.Helper()
	c := capLogin(t, s, nick, caps...)
	c.send("NS REGISTER " + pw)
	c.expect("is now registered to you.")
	return c
}

// wpGone waits until s no longer has nick.
func wpGone(t *testing.T, s *Server, nick string) {
	t.Helper()
	waitLink(t, nick+" gone", func() bool {
		gone := false
		s.onLoop(func() { gone = s.net.UserByNick(nick) == nil })
		return gone
	})
}

// wpEntry is account's entry on s's watch list (a copy).
func wpEntry(s *Server, account string) *wpWatch {
	var out *wpWatch
	s.onLoop(func() {
		if w := s.wp.watch[irc.Fold(account)]; w != nil {
			c := *w
			c.nicks, c.chans = slices.Clone(w.nicks), slices.Clone(w.chans)
			out = &c
		}
	})
	return out
}

func testKeys(t *testing.T) string {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return "p256dh=" + webpush.EncodeKey(k.PublicKey().Bytes()) + ";auth=" + webpush.EncodeKey(make([]byte, 16))
}

// The commands of the contract with BeeRoom: the cap and VAPID token,
// REGISTER (keys and endpoint checked, no address inside the network),
// LIST, UNREGISTER, SET, the device limit, an account needed, and the cap
// leaving when [webpush] is switched off.
func TestWebPushCommands(t *testing.T) {
	s := testServer(t, nil)
	var key string
	s.onLoop(func() { key = s.wp.pub })
	if key == "" {
		t.Fatal("the services server offers no VAPID key")
	}
	if _, err := webpush.DecodeKey(key); err != nil {
		t.Fatalf("VAPID token %q: %v", key, err)
	}
	c := raw(t, s)
	c.nick = "bee"
	c.send("CAP LS 302")
	c.send("CAP REQ :draft/webpush cap-notify labeled-response batch")
	c.expect("CAP * ACK :draft/webpush cap-notify labeled-response batch")
	c.send("NICK bee")
	c.send("USER bee 0 * :Bee")
	c.send("CAP END")
	if l := c.expect("VAPID="); !strings.Contains(l, " VAPID="+key+" ") {
		t.Errorf("005: %s", l)
	}
	c.expect(" MODE bee +i")

	c.send("WEBPUSH LIST")
	c.expect(":irc.test.local FAIL WEBPUSH ACCOUNT_REQUIRED :")
	c.send("NS REGISTER " + pw)
	c.expect("is now registered to you.")

	ep := "https://fcm.googleapis.com/fcm/send/abc123"
	for _, bad := range []struct{ line, want string }{
		{"WEBPUSH REGISTER " + ep, "FAIL WEBPUSH INVALID_PARAMS :"},
		{"WEBPUSH REGISTER " + ep + " p256dh=AAAA;auth=BBBB", "FAIL WEBPUSH INVALID_PARAMS " + ep + " :Invalid keys"},
		{"WEBPUSH REGISTER http://push.example/x " + testKeys(t), "FAIL WEBPUSH INVALID_PARAMS http://push.example/x :"},
		{"WEBPUSH REGISTER https://127.0.0.1/x " + testKeys(t), "FAIL WEBPUSH INVALID_PARAMS https://127.0.0.1/x :"},
		{"WEBPUSH REGISTER https://10.1.2.3/x " + testKeys(t), "FAIL WEBPUSH INVALID_PARAMS https://10.1.2.3/x :"},
		{"WEBPUSH REGISTER https://[fe80::1]/x " + testKeys(t), "FAIL WEBPUSH INVALID_PARAMS https://[fe80::1]/x :"},
		{"WEBPUSH REGISTER https://[::ffff:192.168.1.1]/x " + testKeys(t), "FAIL WEBPUSH INVALID_PARAMS https://[::ffff:192.168.1.1]/x :"},
		{"WEBPUSH REGISTER https://localhost/x " + testKeys(t), "FAIL WEBPUSH INVALID_PARAMS https://localhost/x :"},
		{"WEBPUSH FLY", "FAIL WEBPUSH INVALID_PARAMS :"},
		{"WEBPUSH SET loud on", "FAIL WEBPUSH INVALID_PARAMS :"},
		{"WEBPUSH SET text maybe", "FAIL WEBPUSH INVALID_PARAMS :"},
	} {
		c.send(bad.line)
		if l := c.expect(" FAIL WEBPUSH "); !strings.Contains(l, bad.want) {
			t.Errorf("%s: %s, want %s", bad.line, l, bad.want)
		}
	}

	c.send("WEBPUSH REGISTER " + ep + " " + testKeys(t))
	c.expect(":irc.test.local WEBPUSH REGISTER " + ep)
	apple := "https://web.push.apple.com/QGx2y3"
	c.send("WEBPUSH REGISTER " + apple + " " + testKeys(t))
	c.expect(":irc.test.local WEBPUSH REGISTER " + apple)
	c.send("@label=l1 WEBPUSH LIST")
	open := c.expect("BATCH +")
	if !strings.Contains(open, "label=l1") || !strings.Contains(open, "labeled-response") {
		t.Errorf("LIST batch: %s", open)
	}
	now := time.Now().Unix()
	for _, want := range []string{" WEBPUSH DEVICE " + ep + " Chrome ", " WEBPUSH DEVICE " + apple + " Safari "} {
		l := c.expect(want)
		f := strings.Fields(l)
		var created int64
		fmt.Sscan(f[len(f)-2], &created)
		if f[len(f)-1] != "0" || created < now-60 || created > now+5 {
			t.Errorf("DEVICE line: %s", l)
		}
	}
	c.expect(" WEBPUSH END")
	c.expect("BATCH -")

	// The device limit; the same endpoint again only takes new keys.
	s.onLoop(func() { s.cfg.WebPush.MaxDevices = 2 })
	c.send("WEBPUSH REGISTER https://updates.push.services.mozilla.com/wpush/v2/q " + testKeys(t))
	c.expect("FAIL WEBPUSH MAX_REGISTRATIONS https://updates.push.services.mozilla.com/wpush/v2/q :")
	c.send("WEBPUSH REGISTER " + ep + " " + testKeys(t))
	c.expect(":irc.test.local WEBPUSH REGISTER " + ep)

	c.send("WEBPUSH UNREGISTER " + apple)
	c.expect(":irc.test.local WEBPUSH UNREGISTER " + apple)
	c.send("WEBPUSH UNREGISTER https://web.push.apple.com/never")
	c.expect(":irc.test.local WEBPUSH UNREGISTER https://web.push.apple.com/never")
	c.send("WEBPUSH LIST")
	c.expect(" WEBPUSH DEVICE " + ep + " Chrome ")
	c.expect(" WEBPUSH END")

	c.send("WEBPUSH SET")
	c.expect(":irc.test.local WEBPUSH SETTINGS mentions=on private=on text=off")
	c.send("WEBPUSH SET text ON")
	c.expect(":irc.test.local WEBPUSH SETTINGS mentions=on private=on text=on")
	c.send("WEBPUSH SET mentions off")
	c.expect(":irc.test.local WEBPUSH SETTINGS mentions=off private=on text=on")
	var set store.WebPushSettings
	s.onLoop(func() { a, _ := s.store.AccountByNick("bee"); set = s.store.WebPushSettings(a.ID) })
	if set != (store.WebPushSettings{Private: true, Text: true}) {
		t.Errorf("saved settings: %+v", set)
	}

	// Someone else can't take the device away; a browser that moves to
	// another account goes with it.
	ann := wpUser(t, s, "ann")
	ann.send("WEBPUSH UNREGISTER " + ep)
	ann.expect("WEBPUSH UNREGISTER " + ep)
	c.send("WEBPUSH LIST")
	c.expect(" WEBPUSH DEVICE " + ep + " Chrome ")
	c.expect(" WEBPUSH END")

	// [webpush] off: the cap and the token leave; on again: back, same key.
	s.onLoop(func() { off := false; s.cfg.WebPush.Enabled = &off; s.wpRehash() })
	c.expect(":irc.test.local CAP bee DEL :draft/webpush")
	c.expect(" 005 bee -VAPID ")
	c.send("WEBPUSH LIST")
	c.expect("FAIL WEBPUSH DISABLED :")
	s.onLoop(func() { s.cfg.WebPush.Enabled = nil; s.wpRehash() })
	c.expect(":irc.test.local CAP bee NEW :draft/webpush")
	c.expect(" 005 bee VAPID=" + key + " ")
	// The drafts off: gone too.
	s.onLoop(func() { off := false; s.cfg.Server.IRCv3Drafts = &off; s.draftsChanged(false) })
	c.expect(":irc.test.local CAP bee DEL :draft/webpush")
	c.send("CAP REQ :draft/webpush")
	c.expect("CAP bee NAK :draft/webpush")
}

// Private messages: to a nick of an account that is connected nowhere
// (the sender is told), or whose every session is away (only the usual
// away reply). Not for NOTICE, CTCP, ignored senders or services; one per
// sender a minute; the text only with SET TEXT ON; a device the push
// service says is gone is removed.
func TestWebPushPrivate(t *testing.T) {
	s := testServer(t, nil)
	phone := newPhone(t)
	wpTrust(s, phone)
	bee := wpUser(t, s, "bee")
	bee.send("WEBPUSH REGISTER " + phone.endpoint("bee") + " " + phone.keys())
	bee.expect("WEBPUSH REGISTER " + phone.endpoint("bee"))
	bee.send("MS IGNORE ADD hal")
	bee.expect("hal")
	bee.send("QUIT :bye")
	wpGone(t, s, "bee")

	ann := login(t, s, "ann")
	ann.send("PRIVMSG bee :hello bee")
	ann.expect(" 401 ann bee ")
	ann.expect(":irc.test.local NOTICE ann :bee is offline and gets a notification")
	m := phone.push(t)
	if _, hidden := m.Tags[wpHiddenTag]; !hidden || m.Command != "PRIVMSG" || m.Source != "ann!~ann@127.0.0.1" ||
		len(m.Params) != 2 || m.Params[0] != "bee" || m.Params[1] != "" || m.Tags["time"] == "" || m.Tags["msgid"] == "" {
		t.Errorf("push: %+v", m)
	}
	ann.send("PRIVMSG bee :again") // the same sender within a minute
	ann.expect(" 401 ann bee ")
	ann.quiet("offline")
	phone.none(t, "a second message within a minute")

	cat := login(t, s, "cat")
	cat.send("NOTICE bee :a notice")
	cat.send("PRIVMSG bee :\x01VERSION\x01")
	cat.expect(" 401 cat bee ")
	cat.quiet("offline")
	phone.none(t, "NOTICE and CTCP")
	cat.send("PRIVMSG bee :\x01ACTION waves\x01")
	cat.expect("bee is offline and gets a notification")
	if m := phone.push(t); m.Source != "cat!~cat@127.0.0.1" {
		t.Errorf("ACTION push: %+v", m)
	}

	hal := login(t, s, "hal") // on bee's MemoServ ignore list
	hal.send("PRIVMSG bee :let me in")
	hal.expect(" 401 hal bee ")
	phone.none(t, "an ignored sender")
	s.onLoop(func() {
		s.wpPush("bee", "@time=2026-01-01T00:00:00.000Z :NickServ!NickServ@services.irc.test.local PRIVMSG bee :hi")
	})
	phone.none(t, "a service as the sender")

	// The text, once asked for.
	s.onLoop(func() {
		a, _ := s.store.AccountByNick("bee")
		s.store.SetWebPushSettings(a.ID, store.WebPushSettings{Mentions: true, Private: true, Text: true})
		s.wpRefreshName("bee")
	})
	dan := login(t, s, "dan")
	dan.send("PRIVMSG bee :hello there")
	dan.expect("bee is offline and gets a notification")
	if m := phone.push(t); m.Params[1] != "hello there" || m.Tags[wpHiddenTag] != "" || strings.Contains(m.String(), wpHiddenTag) {
		t.Errorf("push with text: %q", m.String())
	}

	// Connected under another nick: no push until that session is away.
	b2 := login(t, s, "bee_")
	b2.send("NS IDENTIFY bee " + pw)
	b2.expect("Password accepted")
	eve := login(t, s, "eve")
	eve.send("PRIVMSG bee :are you there")
	eve.expect(" 401 eve bee ")
	eve.quiet("offline")
	phone.none(t, "the account is connected")
	b2.send("AWAY :out")
	b2.expect(" 306 ")
	eve.send("PRIVMSG bee :are you there now")
	eve.expect("bee is offline and gets a notification")
	if m := phone.push(t); m.Params[1] != "are you there now" {
		t.Errorf("push while away: %+v", m)
	}

	// Online but away: delivered, the away reply, a push, no notice.
	fay := login(t, s, "fay")
	fay.send("PRIVMSG bee_ :hi bee_")
	b2.expect("PRIVMSG bee_ :hi bee_")
	fay.expect(" 301 fay bee_ :out")
	fay.quiet("offline")
	if m := phone.push(t); m.Params[0] != "bee_" || m.Params[1] != "hi bee_" || m.Source != "fay!~fay@127.0.0.1" {
		t.Errorf("push to the away nick: %+v", m)
	}
	// Another session of the account that isn't away: no push.
	b3 := login(t, s, "beeb")
	b3.send("NS IDENTIFY bee " + pw)
	b3.expect("Password accepted")
	gus := login(t, s, "gus")
	gus.send("PRIVMSG bee_ :hi again")
	gus.expect(" 301 gus bee_ :out")
	phone.none(t, "one session not away")
	b3.send("QUIT")
	b2.send("QUIT")
	wpGone(t, s, "beeb")
	wpGone(t, s, "bee_")

	// Private messages off: nothing, and the sender hears nothing more.
	s.onLoop(func() {
		a, _ := s.store.AccountByNick("bee")
		s.store.SetWebPushSettings(a.ID, store.WebPushSettings{Mentions: true})
		s.wpRefreshName("bee")
	})
	wpForget(s)
	ann.send("PRIVMSG bee :private off")
	ann.expect(" 401 ann bee ")
	ann.quiet("offline")
	phone.none(t, "private messages off")

	// The push service says the device is gone: it is removed.
	s.onLoop(func() {
		a, _ := s.store.AccountByNick("bee")
		s.store.SetWebPushSettings(a.ID, store.DefaultWebPushSettings)
		s.wpRefreshName("bee")
	})
	phone.mu.Lock()
	phone.status["/push/bee"] = http.StatusGone
	phone.mu.Unlock()
	ann.send("PRIVMSG bee :last one")
	ann.expect("bee is offline and gets a notification")
	phone.push(t)
	waitLink(t, "the gone device removed", func() bool {
		n := -1
		s.onLoop(func() { a, _ := s.store.AccountByNick("bee"); n = len(s.store.WebPushSubs(a.ID)) })
		return n == 0
	})
	if w := wpEntry(s, "bee"); w != nil {
		t.Errorf("still watched without a device: %+v", w)
	}
	wpForget(s)
	ann.send("PRIVMSG bee :nobody")
	ann.expect(" 401 ann bee ")
	ann.quiet("offline")
}

// Mentions: the account's nick as a word, in a channel it was in when it
// left (14 days) or has ChanServ access to.
func TestWebPushMention(t *testing.T) {
	s := testServer(t, nil)
	phone := newPhone(t)
	wpTrust(s, phone)
	bee := wpUser(t, s, "bee")
	joinAll("#hive", bee)
	joinAll("#honey", bee)
	bee.send("CS REGISTER #honey")
	bee.expect("registered")
	bee.send("PART #honey")
	bee.expect("PART #honey")
	bee.send("WEBPUSH REGISTER " + phone.endpoint("bee") + " " + phone.keys())
	bee.expect("WEBPUSH REGISTER ")
	bee.send("WEBPUSH SET text on")
	bee.expect("text=on")
	bee.send("QUIT")
	wpGone(t, s, "bee")
	w := wpEntry(s, "bee")
	if w == nil || !slices.Equal(w.chans, []string{"#hive", "#honey"}) || !slices.Equal(w.nicks, []string{"bee"}) || !w.mentions || !w.private {
		t.Fatalf("watch entry: %+v", w)
	}
	// A second visit with no channels (a script, a phone app) quits:
	// the channels are added to, not forgotten.
	again := login(t, s, "bee")
	again.send("NS IDENTIFY " + pw)
	again.expect(" 900 bee ")
	again.send("QUIT")
	wpGone(t, s, "bee")
	if w := wpEntry(s, "bee"); w == nil || !slices.Equal(w.chans, []string{"#hive", "#honey"}) {
		t.Fatalf("watch entry after an empty visit: %+v", w)
	}

	ann := login(t, s, "ann")
	joinAll("#hive", ann)
	ann.send("PRIVMSG #hive :beekeeping is fun, bees too")
	phone.none(t, "not the nick as a word")
	ann.send("PRIVMSG #hive :hey Bee: you there?")
	m := phone.push(t)
	if m.Source != "ann!~ann@127.0.0.1" || m.Params[0] != "#hive" || m.Params[1] != "hey Bee: you there?" || m.Tags["msgid"] == "" {
		t.Errorf("mention push: %q", m.String())
	}
	ann.send("PRIVMSG #hive :bee again")
	phone.none(t, "the same channel within a minute")
	ann.send("NOTICE #hive :bee")
	phone.none(t, "a notice")

	joinAll("#honey", ann)
	ann.send("PRIVMSG #honey :(bee)")
	if m := phone.push(t); m.Params[0] != "#honey" {
		t.Errorf("access channel push: %q", m.String())
	}
	joinAll("#other", ann)
	ann.send("PRIVMSG #other :bee")
	phone.none(t, "a channel bee was not in")

	// Mentions off.
	wpForget(s)
	s.onLoop(func() {
		a, _ := s.store.AccountByNick("bee")
		s.store.SetWebPushSettings(a.ID, store.WebPushSettings{Private: true})
		s.wpRefreshName("bee")
	})
	ann.send("PRIVMSG #hive :bee?")
	phone.none(t, "mentions off")
	if w := wpEntry(s, "bee"); w == nil || w.mentions || len(w.chans) != 0 {
		t.Errorf("entry with mentions off: %+v", w)
	}

	// After 14 days the channel of the last visit no longer counts.
	s.onLoop(func() {
		a, _ := s.store.AccountByNick("bee")
		s.store.SetWebPushSettings(a.ID, store.DefaultWebPushSettings)
		s.store.SetWebPushChans(a.ID, map[string]time.Time{"#hive": time.Now().Add(-15 * 24 * time.Hour)})
		s.wpRefreshAll(time.Now())
	})
	if w := wpEntry(s, "bee"); w == nil || !slices.Equal(w.chans, []string{"#honey"}) {
		t.Errorf("entry after 14 days: %+v", w)
	}
}

// The limits that don't need a network: 30 an hour per account, one a
// minute per channel or sender; a long message cut to fit one push.
func TestWebPushLimits(t *testing.T) {
	s := testServer(t, nil)
	s.onLoop(func() {
		now := time.Now()
		for i := range wpHourMax {
			if !s.wpRate("bee", fmt.Sprintf("#c%d", i), now) {
				t.Errorf("push %d refused", i+1)
			}
		}
		if s.wpRate("bee", "#another", now) {
			t.Error("push past the hour's limit")
		}
		if !s.wpRate("ann", "#c0", now) {
			t.Error("another account limited")
		}
		if s.wpRate("ann", "#c0", now.Add(30*time.Second)) || !s.wpRate("ann", "#c0", now.Add(61*time.Second)) {
			t.Error("the minute between pushes")
		}
		if !s.wpRate("bee", "#c99", now.Add(61*time.Minute)) {
			t.Error("the hour did not pass")
		}
	})
	m := irc.Message{Tags: map[string]string{"time": "2026-01-01T00:00:00.000Z", "msgid": "x"}, Source: "ann!~ann@example.test",
		Command: "PRIVMSG", Params: []string{"#hive", strings.Repeat("é", 3000)}, Trailing: true}
	p := wpFit(m)
	if len(p) > webpush.MaxPlain || len(p) < webpush.MaxPlain-4 || !strings.HasPrefix(string(p), "@") {
		t.Errorf("fitted payload: %d bytes", len(p))
	}
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	body, err := webpush.Encrypt(p, key.PublicKey().Bytes(), make([]byte, 16))
	if err != nil || len(body) > 4096 {
		t.Errorf("encrypted: %d bytes, %v", len(body), err)
	}
	if words := nickWords("hey Bee: [bee] bee's bee-keeper"); !words["bee"] || !words["[bee]"] || words["bees"] {
		t.Errorf("nick words: %v", words)
	}
	if got := wpCut("one\r\ntwo\x00"); got != "one  two" {
		t.Errorf("one line: %q", got)
	}
}

// No services on the network: no cap, no token, WEBPUSH says so.
func TestWebPushNoServices(t *testing.T) {
	s := testServerWith(t, func(c *config.Config) { off := false; c.Services.Enabled = &off }, nil)
	c := raw(t, s)
	c.send("CAP REQ :draft/webpush")
	c.expect("NAK :draft/webpush")
	c.send("CAP END")
	c.send("NICK bee")
	c.send("USER bee 0 * :Bee")
	c.expect(" MODE bee +i")
	c.send("WEBPUSH LIST")
	c.expect("FAIL WEBPUSH DISABLED :")
	var tokens []string
	s.onLoop(func() { tokens = s.isupport(s.clients[s.net.UserByNick("bee").UID]) })
	for _, tok := range tokens {
		if strings.HasPrefix(tok, "VAPID") {
			t.Errorf("005 has %s", tok)
		}
	}
}

// A leaf: the cap and the hub's key once the hub sent them, WEBPUSH run on
// the hub (with labels), the watch list copy, pushes asked of the hub for
// the leaf's own people, and the cap gone while the hub is away.
func TestWebPushLeaf(t *testing.T) {
	hub, leaf := linkedPair(t)
	phone := newPhone(t)
	wpTrust(hub.s, phone)
	var key string
	hub.s.onLoop(func() { key = hub.s.wp.pub })
	waitLink(t, "the leaf has the key and list", func() bool {
		ok := false
		leaf.s.onLoop(func() { ok = leaf.s.wp.pub == key && leaf.s.wp.known })
		return ok
	})
	both := []*linkNode{hub, leaf}
	bee := pmUser(t, leaf, both, "bee", "draft/webpush", "labeled-response")
	zed := capLogin(t, leaf.s, "zed", "draft/webpush", "cap-notify")

	ep := phone.endpoint("bee")
	bee.send("WEBPUSH REGISTER " + ep + " " + phone.keys())
	bee.expect(":leaf.test.local WEBPUSH REGISTER " + ep)
	bee.send("@label=l1 WEBPUSH LIST")
	open := bee.expect("BATCH +")
	if !strings.Contains(open, "label=l1") {
		t.Errorf("LIST batch: %s", open)
	}
	bee.expect(":leaf.test.local WEBPUSH DEVICE " + ep + " 127.0.0.1 ")
	bee.expect(":leaf.test.local WEBPUSH END")
	bee.expect("BATCH -")
	bee.send("@label=l2 WEBPUSH SET text on")
	if l := bee.expect("WEBPUSH SETTINGS"); !strings.HasPrefix(l, "@label=l2 :leaf.test.local WEBPUSH SETTINGS mentions=on private=on text=on") {
		t.Errorf("SET answer: %s", l)
	}
	bee.send("WEBPUSH REGISTER http://push.example/x " + testKeys(t))
	bee.expect(":leaf.test.local FAIL WEBPUSH INVALID_PARAMS http://push.example/x :")
	zed.send("WEBPUSH LIST")
	zed.expect(":leaf.test.local FAIL WEBPUSH ACCOUNT_REQUIRED :")

	joinAll("#hive", bee)
	bee.send("QUIT")
	for _, n := range both {
		wpGone(t, n.s, "bee")
	}
	waitLink(t, "the leaf's copy of bee", func() bool {
		w := wpEntry(leaf.s, "bee")
		return w != nil && slices.Equal(w.chans, []string{"#hive"}) && slices.Equal(w.nicks, []string{"bee"}) && w.private && w.mentions
	})

	ann := login(t, leaf.s, "ann")
	ann.send("PRIVMSG bee :hi from the leaf")
	ann.expect(" 401 ann bee ")
	ann.expect(":leaf.test.local NOTICE ann :bee is offline and gets a notification")
	if m := phone.push(t); m.Params[0] != "bee" || m.Params[1] != "hi from the leaf" || m.Source != "ann!~ann@127.0.0.1" {
		t.Errorf("PM push from the leaf: %q", m.String())
	}
	joinAll("#hive", ann)
	ann.send("PRIVMSG #hive :bee, look")
	if m := phone.push(t); m.Params[0] != "#hive" || m.Params[1] != "bee, look" {
		t.Errorf("mention push from the leaf: %q", m.String())
	}
	cat := login(t, hub.s, "cat")
	cat.send("PRIVMSG bee :hi from the hub")
	cat.expect("bee is offline and gets a notification")
	phone.push(t)

	// The hub splits off: the cap goes; back again: it comes back.
	op := login(t, hub.s, "op")
	netadminOn(t, hub, op, "op")
	op.send("SQUIT leaf.test.local testing")
	zed.expect(":leaf.test.local CAP zed DEL :draft/webpush")
	zed.expect(" 005 zed -VAPID ")
	if w := wpEntry(leaf.s, "bee"); w != nil {
		t.Errorf("the copy stayed after the split: %+v", w)
	}
	ann.send("PRIVMSG bee :while apart")
	ann.expect(" 401 ann bee ")
	ann.quiet("offline")
	waitBack(t, leaf, "leaf back", func() bool { return hub.user("ann") != nil })
	zed.expect(":leaf.test.local CAP zed NEW :draft/webpush")
	zed.expect(" 005 zed VAPID=" + key + " ")
	waitLink(t, "the copy again", func() bool { return wpEntry(leaf.s, "bee") != nil })
}

// A push address as long as Microsoft's (Edge on Windows, about 400 bytes)
// makes a REGISTER over 510 bytes: taken on a leaf, passed to the hub and
// answered whole, and a push still reaches it. Other long lines still 417.
func TestWebPushLongEndpoint(t *testing.T) {
	hub, leaf := linkedPair(t)
	phone := newPhone(t)
	wpTrust(hub.s, phone)
	waitLink(t, "the leaf has the key", func() bool {
		ok := false
		leaf.s.onLoop(func() { ok = leaf.s.wp.known })
		return ok
	})
	both := []*linkNode{hub, leaf}
	bee := pmUser(t, leaf, both, "bee", "draft/webpush", "labeled-response")

	ep := phone.endpoint("w/?token=" + strings.Repeat("BQYAAAAJA2EGpIvG%2fqqSOTm", 17))
	reg := "WEBPUSH REGISTER " + ep + " " + phone.keys()
	if len(reg) <= irc.MaxLine || len(reg) > maxWebPushBody {
		t.Fatalf("REGISTER is %d bytes, want over %d", len(reg), irc.MaxLine)
	}
	bee.send(reg)
	bee.expect(":leaf.test.local WEBPUSH REGISTER " + ep)
	bee.send("@label=l1 WEBPUSH LIST")
	if l := bee.expect(" WEBPUSH DEVICE "); !strings.Contains(l, " WEBPUSH DEVICE "+ep+" 127.0.0.1 ") {
		t.Errorf("DEVICE line cut: %s", l)
	}
	bee.expect(":leaf.test.local WEBPUSH END")
	bee.send("WEBPUSH REGISTER " + ep + " p256dh=AAAA;auth=BBBB")
	bee.expect(":leaf.test.local FAIL WEBPUSH INVALID_PARAMS " + ep + " :")
	bee.send("WEBPUSH REGISTER " + ep + strings.Repeat("x", maxWebPushBody) + " " + phone.keys())
	bee.expectNumeric("417")
	bee.send("PRIVMSG bee :" + strings.Repeat("b", 600))
	bee.expectNumeric("417")

	bee.send("QUIT")
	for _, n := range both {
		wpGone(t, n.s, "bee")
	}
	ann := login(t, leaf.s, "ann")
	ann.send("PRIVMSG bee :long address")
	ann.expect("bee is offline and gets a notification")
	if m := phone.push(t); m.Params[1] != "" || m.Source != "ann!~ann@127.0.0.1" {
		t.Errorf("push to the long address: %q", m.String())
	}
	bee2 := capLogin(t, leaf.s, "bee2", "draft/webpush")
	bee2.send("NS IDENTIFY bee " + pw)
	bee2.expect(" 900 ")
	bee2.send("WEBPUSH UNREGISTER " + ep)
	bee2.expect(":leaf.test.local WEBPUSH UNREGISTER " + ep)
}

// The link lines carry what they should: a services server's list
// arrives whole (BEGIN ... END) and changes one entry at a time.
func TestWebPushListLines(t *testing.T) {
	w := &wpWatch{account: "Bee", private: true, mentions: true, nicks: []string{"bee", "bee_"}, chans: []string{"#hive"}}
	var lines []string
	for _, b := range wpEntryBees("0HB", "bee", w) {
		lines = append(lines, strings.Join(b.Args, " "))
	}
	if want := []string{"WATCH bee pm", "NICKS bee bee bee_", "CHANS bee #hive"}; !slices.Equal(lines, want) {
		t.Errorf("entry lines %q, want %q", lines, want)
	}
	if f := (&wpWatch{}).flags(); f != "-" {
		t.Errorf("no flags: %q", f)
	}
}
