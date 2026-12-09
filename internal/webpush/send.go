package webpush

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Sending is done by a few workers with a queue in front of them, never by
// the caller: the server's loop only queues. A full queue drops the push
// (a notification late by minutes is worth less than a loop that waits).

// Defaults for a Sender.
const (
	DefaultWorkers = 4
	DefaultQueue   = 256
	Timeout        = 10 * time.Second
	TTL            = 3600 // seconds a push service keeps a push for an offline phone
	tokenLife      = 12 * time.Hour
)

// Job is one push to one subscription.
type Job struct {
	Sub     Subscription
	Payload []byte // plaintext; encrypted by the worker
	Subject string // VAPID sub: mailto: or https: address of the network
	// For the caller: which subscription it was.
	ID      int64
	Account string
}

// Result is how a Job went: Status is the push service's HTTP status (0
// when no answer came, then Err says why).
type Result struct {
	Job    Job
	Status int
	Err    error
}

// Gone reports that the push service says the subscription no longer
// exists: it should be deleted.
func (r Result) Gone() bool { return r.Status == http.StatusNotFound || r.Status == http.StatusGone }

// OK reports that the push service took the push.
func (r Result) OK() bool { return r.Err == nil && r.Status >= 200 && r.Status < 300 }

// Options set up a Sender.
type Options struct {
	Workers int
	Queue   int
	Timeout time.Duration
	// Done gets every Result, on a worker goroutine.
	Done func(Result)
	// AllowPrivate lets pushes go to loopback and private addresses. Only
	// for tests with a push endpoint on this machine.
	AllowPrivate bool
	// RootCAs replaces the system's trusted certificates (tests).
	RootCAs *x509.CertPool
}

// Sender pushes Jobs in the background.
type Sender struct {
	key     *VAPID
	q       chan Job
	stop    chan struct{}
	wg      sync.WaitGroup
	client  *http.Client
	tr      *http.Transport
	done    func(Result)
	timeout time.Duration
	once    sync.Once
	allow   bool // Options.AllowPrivate
}

// ErrRefused is the error for a push to an address that isn't on the
// public internet (loopback, private, link-local ...).
var ErrRefused = errors.New("refused: the push endpoint is not a public internet address")

// NewSender starts a Sender's workers; Stop ends them.
func NewSender(key *VAPID, o Options) *Sender {
	if o.Workers <= 0 {
		o.Workers = DefaultWorkers
	}
	if o.Queue <= 0 {
		o.Queue = DefaultQueue
	}
	if o.Timeout <= 0 {
		o.Timeout = Timeout
	}
	allow := o.AllowPrivate
	dialer := &net.Dialer{
		Timeout: o.Timeout,
		// Checked after the name is resolved, on the address really
		// dialled: a name that points at 127.0.0.1 (or changes to it
		// between two lookups) can't reach inside.
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return ErrRefused
			}
			if !allow && Refused(ip) {
				return ErrRefused
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy:                 nil, // straight there: a proxy would hide the address checked above
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs},
		TLSHandshakeTimeout:   o.Timeout,
		ResponseHeaderTimeout: o.Timeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       90 * time.Second,
	}
	s := &Sender{
		key:  key,
		q:    make(chan Job, o.Queue),
		stop: make(chan struct{}),
		tr:   tr,
		client: &http.Client{
			Transport: tr,
			Timeout:   o.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // a push service never redirects; an attacker might
			},
		},
		done:    o.Done,
		timeout: o.Timeout,
		allow:   allow,
	}
	for range o.Workers {
		s.wg.Add(1)
		go s.work()
	}
	return s
}

// Send queues j; false when the queue is full or the Sender stopped.
func (s *Sender) Send(j Job) bool {
	select {
	case <-s.stop:
		return false
	default:
	}
	select {
	case s.q <- j:
		return true
	default:
		return false
	}
}

// Stop ends the workers (a push in flight finishes or times out) and
// closes idle connections. Jobs still queued are dropped.
func (s *Sender) Stop() {
	s.once.Do(func() {
		close(s.stop)
		s.wg.Wait()
		s.tr.CloseIdleConnections()
	})
}

func (s *Sender) work() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stop:
			return
		case j := <-s.q:
			r := s.push(j)
			if s.done != nil {
				s.done(r)
			}
		}
	}
}

// push sends one job and waits for the answer.
func (s *Sender) push(j Job) Result {
	res := Result{Job: j}
	u, err := CheckEndpoint(j.Sub.Endpoint)
	if errors.Is(err, ErrRefused) && s.allow {
		u, err = url.Parse(j.Sub.Endpoint)
	}
	if err != nil {
		res.Err = err
		return res
	}
	body, err := Encrypt(j.Payload, j.Sub.P256dh, j.Sub.Auth)
	if err != nil {
		res.Err = err
		return res
	}
	auth, err := s.key.Authorization(u.Scheme+"://"+u.Host, j.Subject, time.Now().Add(tokenLife))
	if err != nil {
		res.Err = err
		return res
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	go func() { // a Stop doesn't wait out the whole timeout
		select {
		case <-s.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		res.Err = err
		return res
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", fmt.Sprint(TTL))
	req.Header.Set("Urgency", "high")
	resp, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			err = ErrRefused
		}
		res.Err = err
		return res
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	res.Status = resp.StatusCode
	if !res.OK() {
		res.Err = fmt.Errorf("push service answered %s", resp.Status)
	}
	return res
}

// CheckEndpoint reports what is wrong with a push endpoint before any
// lookup: it must be an https:// address with a host, and not a literal
// address or name that is never on the public internet. The address a name
// resolves to is checked again when the push goes out.
func CheckEndpoint(endpoint string) (*url.URL, error) {
	if len(endpoint) > 1024 || strings.ContainsAny(endpoint, " \t\r\n\x00") {
		return nil, errors.New("not a valid endpoint")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("not a valid endpoint")
	}
	if u.Scheme != "https" {
		return nil, errors.New("the endpoint must be an https:// address")
	}
	if u.User != nil {
		return nil, errors.New("not a valid endpoint")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil && Refused(ip) {
		return nil, ErrRefused
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "" {
		return nil, ErrRefused
	}
	return u, nil
}

// refusedNets are the IPv4 ranges besides loopback, private, link-local
// and multicast that are never a push service.
var refusedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), // and 255.255.255.255
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Refused reports whether ip is an address a push must never go to:
// anything not on the public internet.
func Refused(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.Is6() && nat64.Contains(ip) { // NAT64: the IPv4 address inside counts
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, n := range refusedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Label names the browser behind an endpoint, from its push service:
// "Chrome", "Safari", "Firefox", "Edge", or else the host.
func Label(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return "unknown"
	}
	h := strings.ToLower(u.Hostname())
	switch {
	case h == "fcm.googleapis.com" || h == "android.googleapis.com":
		return "Chrome"
	case h == "web.push.apple.com" || strings.HasSuffix(h, ".push.apple.com"):
		return "Safari"
	case h == "mozilla.com" || strings.HasSuffix(h, ".mozilla.com"):
		return "Firefox"
	case strings.HasSuffix(h, ".notify.windows.com"):
		return "Edge"
	}
	return h
}
