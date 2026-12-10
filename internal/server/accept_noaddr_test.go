package server

import (
	"io"
	"log"
	"net"
	"sync"
	"testing"
)

// noAddrConn is a connection whose peer was gone before accept named it:
// RemoteAddr is nil, as Go gives when getpeername fails.
type noAddrConn struct {
	net.Conn
	closed bool
}

func (c *noAddrConn) RemoteAddr() net.Addr { return nil }
func (c *noAddrConn) Close() error         { c.closed = true; return nil }

// oneConnListener hands out its conns, then reports it is closed.
type oneConnListener struct {
	net.Listener
	conns []net.Conn
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, net.ErrClosed
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}

// A connection without a peer address is closed at accept and never
// reaches the loop (it panicked in newClient on 1.8.0-rc1).
func TestAcceptDropsConnWithoutAddr(t *testing.T) {
	for _, l := range []listener{{}, {tls: true}} {
		c := &noAddrConn{}
		var wg sync.WaitGroup
		handed := false
		a := &acceptor{log: log.New(io.Discard, "", 0), wg: &wg, done: make(chan struct{}),
			hand: func(net.Conn, bool) bool { handed = true; return true }}
		l.Listener = &oneConnListener{conns: []net.Conn{c}}
		wg.Add(1)
		a.acceptLoop(l)
		if handed || !c.closed {
			t.Fatalf("tls %v: handed %v, closed %v; want dropped and closed", l.tls, handed, c.closed)
		}
	}
}

// newClient closes such a connection instead of panicking.
func TestNewClientWithoutAddr(t *testing.T) {
	c := &noAddrConn{}
	if ip := remoteIP(c); ip != "" {
		t.Fatalf("remoteIP = %q, want empty", ip)
	}
	(&Server{}).newClient(c, false)
	if !c.closed {
		t.Fatal("newClient kept a connection without an address")
	}
}
