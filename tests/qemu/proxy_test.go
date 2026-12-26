package qemu_test

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// proxy sits between the device and a server, to break a connection in ways
// stopping the server cannot. It can:
//
//   - cut(n): close each new connection once the server has sent n bytes
//     after its INFO line, so a TLS handshake can be cut partway.
//   - stall(): stop forwarding on every open connection, leaving it open, as
//     a dead link does. New connections are forwarded normally.
//   - stallMidNext(): forward half of what the server sends next on each open
//     connection, then stall it: a link that dies partway through a message.
//   - hold() and release(): keep what the server sends on each open
//     connection, then deliver it all, late.
//   - chop(n): deliver what the server sends in pieces of n bytes, each in
//     its own packet. 0 stops it.
//   - reset(): close every open connection with a TCP reset, so the
//     device's next write on it fails. New connections are forwarded.
type proxy struct {
	t      *testing.T
	ln     net.Listener
	target string
	port   int

	mu      sync.Mutex
	cutAt   int // -1: never
	stalled []*atomic.Bool
	downs   []*downlink
	conns   []net.Conn
}

// downlink is the server-to-device side of one connection.
type downlink struct {
	mu      sync.Mutex
	dst     net.Conn
	stalled *atomic.Bool
	half    bool // forward half of the next read, then stall
	held    bool // keep reads in pending
	piece   int  // forward in pieces of this many bytes; 0: whole
	pending []byte
}

func startProxy(t *testing.T, s *testServer) *proxy {
	t.Helper()
	return startProxyTo(t, s.port)
}

// startProxyTo proxies to a local port, such as a server's WebSocket port.
func startProxyTo(t *testing.T, port int) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{
		t:      t,
		ln:     ln,
		target: "127.0.0.1:" + strconv.Itoa(port),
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

func (p *proxy) eachDown(f func(d *downlink)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.downs {
		d.mu.Lock()
		f(d)
		d.mu.Unlock()
	}
}

func (p *proxy) stallMidNext() { p.eachDown(func(d *downlink) { d.half = true }) }
func (p *proxy) hold()         { p.eachDown(func(d *downlink) { d.held = true }) }
func (p *proxy) chop(n int)    { p.eachDown(func(d *downlink) { d.piece = n }) }

func (p *proxy) release() {
	p.eachDown(func(d *downlink) {
		d.held = false
		d.dst.Write(d.pending)
		d.pending = nil
	})
}

// reset closes every open connection with a TCP reset (SO_LINGER 0).
func (p *proxy) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		c.Close()
	}
	p.conns = nil
	p.stalled = nil
	p.downs = nil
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
		down := &downlink{dst: dev, stalled: stalled}
		p.mu.Lock()
		cutAt := p.cutAt
		p.stalled = append(p.stalled, stalled)
		p.downs = append(p.downs, down)
		p.conns = append(p.conns, dev, srv)
		p.mu.Unlock()

		closeBoth := func() { dev.Close(); srv.Close() }
		go func() { pipe(dev, srv, stalled, -1, nil); closeBoth() }()
		go func() { pipe(srv, dev, stalled, cutAt, down); closeBoth() }()
	}
}

// pipe copies from src to dst until either fails. While stalled it reads and
// drops, so the sender is not blocked and nothing arrives. With cutAt >= 0 it
// returns once cutAt bytes after the first line (INFO) have been forwarded.
// down, on the server-to-device side, can hold what is read or stall halfway.
func pipe(src, dst net.Conn, stalled *atomic.Bool, cutAt int, down *downlink) {
	buf := make([]byte, 4096)
	seenInfo := false
	after := 0
	for {
		n, err := src.Read(buf)
		if n > 0 && down != nil && !stalled.Load() {
			down.mu.Lock()
			switch {
			case down.half:
				down.half = false
				stalled.Store(true)
				dst.Write(buf[:n/2])
			case down.held:
				down.pending = append(down.pending, buf[:n]...)
			}
			skip := stalled.Load() || len(down.pending) > 0
			piece := down.piece
			down.mu.Unlock()
			for !skip && piece > 0 && n > piece {
				if _, werr := dst.Write(buf[:piece]); werr != nil {
					return
				}
				time.Sleep(time.Millisecond)
				n = copy(buf, buf[piece:n])
			}
			if skip {
				if err != nil {
					return
				}
				continue
			}
		}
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
