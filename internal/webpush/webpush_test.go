package webpush

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustKey(t *testing.T, s string) []byte {
	t.Helper()
	b, err := DecodeKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8291 section 5: the worked example, byte for byte, with the sender
// key and salt the RFC fixes; then the browser's side decrypts it.
func TestRFC8291Vector(t *testing.T) {
	plain := mustKey(t, "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24")
	asPriv := mustKey(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
	asPub := mustKey(t, "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
	uaPriv := mustKey(t, "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94")
	uaPub := mustKey(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
	salt := mustKey(t, "DGv6ra1nlYgDCS1FRnbzlw")
	auth := mustKey(t, "BTBZMqHH6r4Tts7J_aSIgg")
	want := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"

	if string(plain) != "When I grow up, I want to be a watermelon" {
		t.Fatalf("plaintext %q", plain)
	}
	as, err := ecdh.P256().NewPrivateKey(asPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(as.PublicKey().Bytes(), asPub) {
		t.Fatal("as_public does not match as_private")
	}
	got, err := encrypt(plain, uaPub, auth, as, salt)
	if err != nil {
		t.Fatal(err)
	}
	if EncodeKey(got) != want {
		t.Errorf("encrypted:\n got %s\nwant %s", EncodeKey(got), want)
	}

	ua, err := ecdh.P256().NewPrivateKey(uaPriv)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decrypt(mustKey(t, want), ua, auth)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, plain) {
		t.Errorf("decrypted %q", back)
	}
	// A wrong auth secret must not decrypt.
	if _, err := Decrypt(mustKey(t, want), ua, make([]byte, 16)); err == nil {
		t.Error("decrypted with the wrong auth secret")
	}
}

// Encrypt with a fresh key and salt each time, up to the size limit.
func TestEncryptRoundTrip(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	rand.Read(auth)
	for _, n := range []int{0, 1, 500, MaxPlain} {
		plain := bytes.Repeat([]byte{'x'}, n)
		body, err := Encrypt(plain, ua.PublicKey().Bytes(), auth)
		if err != nil {
			t.Fatal(n, err)
		}
		if len(body) > 4096 {
			t.Errorf("%d bytes of text: %d bytes encrypted, over 4096", n, len(body))
		}
		back, err := Decrypt(body, ua, auth)
		if err != nil || !bytes.Equal(back, plain) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	if _, err := Encrypt(make([]byte, MaxPlain+1), ua.PublicKey().Bytes(), auth); err == nil {
		t.Error("over MaxPlain was encrypted")
	}
	if _, err := Encrypt([]byte("x"), ua.PublicKey().Bytes(), auth[:15]); err == nil {
		t.Error("a 15-byte auth secret was taken")
	}
	bad := ua.PublicKey().Bytes()
	bad[10] ^= 0xff
	if err := CheckKeys(bad, auth); err == nil {
		t.Error("a point off the curve was taken")
	}
}

func TestVAPID(t *testing.T) {
	v, err := NewVAPID()
	if err != nil {
		t.Fatal(err)
	}
	if pub := mustKey(t, v.Public()); len(pub) != 65 || pub[0] != 4 {
		t.Fatalf("public key %q", v.Public())
	}
	again, err := ParseVAPID(v.Private())
	if err != nil || again.Public() != v.Public() {
		t.Fatalf("kept key reads back as %v, %v", again, err)
	}
	exp := time.Unix(1_900_000_000, 0)
	h, err := v.Authorization("https://fcm.googleapis.com", "mailto:admin@example.org", exp)
	if err != nil {
		t.Fatal(err)
	}
	tok, key, ok := ParseAuthorization(h)
	if !ok || key != v.Public() {
		t.Fatalf("header %q", h)
	}
	c, err := VerifyToken(tok, v.Public())
	if err != nil {
		t.Fatal(err)
	}
	if c.Aud != "https://fcm.googleapis.com" || c.Exp != exp.Unix() || c.Sub != "mailto:admin@example.org" {
		t.Errorf("claims %+v", c)
	}
	// Another key, or a changed claim, fails.
	other, _ := NewVAPID()
	if _, err := VerifyToken(tok, other.Public()); err == nil {
		t.Error("verified with another key")
	}
	parts := strings.Split(tok, ".")
	forged := parts[0] + "." + EncodeKey([]byte(`{"aud":"https://evil.example","exp":1900000000}`)) + "." + parts[2]
	if _, err := VerifyToken(forged, v.Public()); err == nil {
		t.Error("verified a changed claim")
	}
}

func TestRefused(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
		"100.64.0.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd00::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1"} {
		if !Refused(netip.MustParseAddr(a)) {
			t.Errorf("%s not refused", a)
		}
	}
	for _, a := range []string{"192.0.2.10", "198.51.100.7", "2001:db8::10", "64:ff9b::c000:20a"} {
		if Refused(netip.MustParseAddr(a)) {
			t.Errorf("%s refused", a)
		}
	}
	for ep, ok := range map[string]bool{
		"https://fcm.googleapis.com/fcm/send/abc":  true,
		"https://[2001:db8::10]:8443/push/1":       true,
		"https://192.0.2.10/push":                  true,
		"http://fcm.googleapis.com/fcm/send/abc":   false,
		"https://127.0.0.1/push":                   false,
		"https://[::1]/push":                       false,
		"https://10.0.0.5/push":                    false,
		"https://localhost/push":                   false,
		"https://a.localhost/push":                 false,
		"https://user:pw@fcm.googleapis.com/x":     false,
		"https:///nohost":                          false,
		"fcm.googleapis.com/fcm/send/abc":          false,
		"https://fcm.googleapis.com/a b":           false,
		"https://169.254.169.254/latest/meta-data": false,
	} {
		if _, err := CheckEndpoint(ep); (err == nil) != ok {
			t.Errorf("%s: %v", ep, err)
		}
	}
}

func TestLabel(t *testing.T) {
	for ep, want := range map[string]string{
		"https://fcm.googleapis.com/fcm/send/x":                   "Chrome",
		"https://web.push.apple.com/QGx":                          "Safari",
		"https://updates.push.services.mozilla.com/wpush/v2/gAA":  "Firefox",
		"https://wns2-par02p.notify.windows.com/w/?token=BQYAAAB": "Edge",
		"https://push.example.org/p/1":                            "push.example.org",
	} {
		if got := Label(ep); got != want {
			t.Errorf("%s: %q, want %q", ep, got, want)
		}
	}
}

// fakeService is a push service on this machine: it checks the VAPID
// header and decrypts with the subscription's private key.
type fakeService struct {
	ts     *httptest.Server
	ua     *ecdh.PrivateKey
	auth   []byte
	public string // the server's VAPID key it accepts
	status int
	mu     sync.Mutex
	got    []string
	errs   []string
}

func newFakeService(t *testing.T, public string, status int) *fakeService {
	f := &fakeService{public: public, status: status}
	f.ua, _ = ecdh.P256().GenerateKey(rand.Reader)
	f.auth = make([]byte, 16)
	rand.Read(f.auth)
	f.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		fail := func(why string) {
			f.errs = append(f.errs, why)
			w.WriteHeader(http.StatusBadRequest)
		}
		tok, key, ok := ParseAuthorization(r.Header.Get("Authorization"))
		if !ok || key != f.public {
			fail("authorization " + r.Header.Get("Authorization"))
			return
		}
		c, err := VerifyToken(tok, key)
		if err != nil || c.Aud != "https://"+r.Host || c.Exp < time.Now().Unix() {
			fail("token")
			return
		}
		if r.Header.Get("Content-Encoding") != "aes128gcm" || r.Header.Get("TTL") != "3600" || r.Header.Get("Urgency") != "high" {
			fail("headers")
			return
		}
		body, _ := io.ReadAll(r.Body)
		plain, err := Decrypt(body, f.ua, f.auth)
		if err != nil {
			fail("decrypt: " + err.Error())
			return
		}
		f.got = append(f.got, string(plain))
		w.WriteHeader(f.status)
	}))
	t.Cleanup(f.ts.Close)
	return f
}

func (f *fakeService) sub(path string) Subscription {
	return Subscription{Endpoint: f.ts.URL + path, P256dh: f.ua.PublicKey().Bytes(), Auth: f.auth}
}

func (f *fakeService) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(f.ts.Certificate())
	return p
}

func TestSender(t *testing.T) {
	v, _ := NewVAPID()
	ok := newFakeService(t, v.Public(), http.StatusCreated)
	gone := newFakeService(t, v.Public(), http.StatusGone)
	pool := ok.pool()
	pool.AddCert(gone.ts.Certificate())
	results := make(chan Result, 10)
	s := NewSender(v, Options{AllowPrivate: true, RootCAs: pool, Done: func(r Result) { results <- r }})
	defer s.Stop()

	if !s.Send(Job{Sub: ok.sub("/push/1"), Payload: []byte("PRIVMSG bee :hi"), Subject: "mailto:a@example.org", ID: 1}) ||
		!s.Send(Job{Sub: gone.sub("/push/2"), Payload: []byte("x"), ID: 2}) {
		t.Fatal("queue refused")
	}
	byID := map[int64]Result{}
	for range 2 {
		select {
		case r := <-results:
			byID[r.Job.ID] = r
		case <-time.After(10 * time.Second):
			t.Fatal("no result")
		}
	}
	if r := byID[1]; !r.OK() || r.Status != http.StatusCreated {
		t.Errorf("push 1: %d %v %v", r.Status, r.Err, ok.errs)
	}
	if r := byID[2]; !r.Gone() || r.OK() {
		t.Errorf("push 2 (410): %d %v", r.Status, r.Err)
	}
	ok.mu.Lock()
	if len(ok.got) != 1 || ok.got[0] != "PRIVMSG bee :hi" {
		t.Errorf("service got %q", ok.got)
	}
	ok.mu.Unlock()
}

// Without AllowPrivate a push never reaches this machine: not by address,
// and not by a name that resolves to it (checked after the lookup).
func TestSenderRefusesPrivate(t *testing.T) {
	v, _ := NewVAPID()
	f := newFakeService(t, v.Public(), http.StatusCreated)
	results := make(chan Result, 4)
	s := NewSender(v, Options{RootCAs: f.pool(), Done: func(r Result) { results <- r }})
	defer s.Stop()
	port := f.ts.URL[strings.LastIndex(f.ts.URL, ":"):]
	sub := f.sub("/x")
	// A literal address is refused before any connection.
	sub.Endpoint = "https://127.0.0.1" + port + "/x"
	s.Send(Job{Sub: sub, Payload: []byte("x"), ID: 1})
	r := <-results
	if !errors.Is(r.Err, ErrRefused) || r.Status != 0 {
		t.Errorf("127.0.0.1: %d %v", r.Status, r.Err)
	}
	// The dial-time check: the URL passes CheckEndpoint (a name), but the
	// name "resolves" to loopback (dialVia stands in for DNS).
	sub.Endpoint = "https://localtest.invalid" + port + "/x"
	s.tr.DialContext = dialVia(s.tr.DialContext, "127.0.0.1"+port)
	s.Send(Job{Sub: sub, Payload: []byte("x"), ID: 2})
	select {
	case r = <-results:
	case <-time.After(10 * time.Second):
		t.Fatal("no result")
	}
	if !errors.Is(r.Err, ErrRefused) {
		t.Errorf("a name resolving to loopback: %d %v", r.Status, r.Err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) != 0 {
		t.Errorf("the local service got %q", f.got)
	}
}

// dialVia dials to instead of the address asked for, through dial (and so
// through its address check), as a DNS answer pointing there would.
func dialVia(dial func(ctx context.Context, network, addr string) (net.Conn, error), to string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, to)
	}
}
