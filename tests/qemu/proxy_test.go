package qemu_test

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// proxy sits between the device and a server, to break a connection in ways
// stopping the server cannot. It does two things:
//
//   - cut(n): close each new connection once the server has sent n bytes
//     after its INFO line, so a TLS handshake can be cut partway.
//   - stall(): stop forwarding on every open connection, leaving it open, as
//     a dead link does. New connections are forwarded normally.
type proxy struct {
	t      *testing.T
	ln     net.Listener
	target string
	port   int

	mu      sync.Mutex
	cutAt   int // -1: never
	stalled []*atomic.Bool
	conns   []net.Conn
}

func startProxy(t *testing.T, s *testServer) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{
		t:      t,
		ln:     ln,
		target: "127.0.0.1:" + strconv.Itoa(s.port),
		port:   ln.Addr().(*net.TCPAddr).Port,
		cutAt:  -1,
	}
	go p.accept()
	t.Cleanup(p.close)
	return p
}

// connectArgs is the device's connect command, through the proxy.
func (p *proxy) connectArgs(opts ...string) string {
	return strings.Join(append([]string{"connect", hostFromDevice, strconv.Itoa(p.port)}, opts...), " ")
}

func (p *proxy) cut(n int) {
	p.mu.Lock()
	p.cutAt = n
	p.mu.Unlock()
}

func (p *proxy) stall() {
	p.mu.Lock()
	for _, s := range p.stalled {
		s.Store(true)
	}
	p.mu.Unlock()
}

func (p *proxy) close() {
	p.ln.Close()
	p.mu.Lock()
	for _, c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
}

func (p *proxy) accept() {
	for {
		dev, err := p.ln.Accept()
		if err != nil {
			return
		}
		srv, err := net.Dial("tcp", p.target)
		if err != nil {
			dev.Close()
			continue
		}
		stalled := &atomic.Bool{}
		p.mu.Lock()
		cutAt := p.cutAt
		p.stalled = append(p.stalled, stalled)
		p.conns = append(p.conns, dev, srv)
		p.mu.Unlock()

		closeBoth := func() { dev.Close(); srv.Close() }
		go func() { pipe(dev, srv, stalled, -1); closeBoth() }()
		go func() { pipe(srv, dev, stalled, cutAt); closeBoth() }()
	}
}

// pipe copies from src to dst until either fails. While stalled it reads and
// drops, so the sender is not blocked and nothing arrives. With cutAt >= 0 it
// returns once cutAt bytes after the first line (INFO) have been forwarded.
func pipe(src, dst net.Conn, stalled *atomic.Bool, cutAt int) {
	buf := make([]byte, 4096)
	seenInfo := false
	after := 0
	for {
		n, err := src.Read(buf)
		if n > 0 && !stalled.Load() {
			out := buf[:n]
			if cutAt >= 0 {
				if !seenInfo {
					if i := bytes.IndexByte(out, '\n'); i >= 0 {
						seenInfo = true
						after = -(i + 1) // bytes up to and including the newline do not count
					} else {
						after = -n
					}
				}
				if seenInfo && after+n >= cutAt {
					dst.Write(out[:cutAt-after])
					return
				}
				after += n
			}
			if _, werr := dst.Write(out); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
