package qemu_test

// One test per scenario in the integration test plan. Each names the issue
// its "done when" belongs to.

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"
	"github.com/nats-io/nkeys"
)

// Issue 0.3: TCP, publish, subscribe, request/reply.
func TestPubSubRequest(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	pubSubRequest(t, d, peer)
}

// Issue 0.3: the same over TLS, with the run's CA.
func TestTLS(t *testing.T) {
	p := newPKI(t)
	s := startTLSServer(t, p, false)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s, tlsOpts(p)...))

	pubSubRequest(t, d, peer)
}

// Issue 1.1: mTLS to a server that requires a client certificate, and the
// same server refusing the device without one.
func TestMTLS(t *testing.T) {
	p := newPKI(t)
	s := startTLSServer(t, p, true)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()

	if r := d.do(connectArgs(s, tlsOpts(p)...)); !strings.HasPrefix(r, "@err") {
		t.Fatalf("connected without a client certificate: %s", r)
	}
	d.must(connectArgs(s, mtlsOpts(p)...))
	pubSubRequest(t, d, peer)
}

// Issue 1.9: a server certificate the device does not trust is refused, both
// with a CA and with the certificate bundle.
func TestUntrustedServerRefused(t *testing.T) {
	trusted, untrusted := newPKI(t), newPKI(t)
	s := startTLSServer(t, untrusted, false)
	d := bootDevice(t)
	d.checkSockets()

	if r := d.do(connectArgs(s, tlsOpts(trusted)...)); !strings.HasPrefix(r, "@err") {
		t.Errorf("CA: connected to a server signed by another CA: %s", r)
	}
	if r := d.do(connectArgs(s, "bundle=1", "name="+serverName)); !strings.HasPrefix(r, "@err") {
		t.Errorf("bundle: connected to a server the bundle does not cover: %s", r)
	}
}

// A client set to use TLS never talks in plain text. The server's INFO is not
// protected, so one that does not ask for TLS may have been tampered with.
func TestTLSNotDowngraded(t *testing.T) {
	p := newPKI(t)
	s := startServer(t, nil)
	d := bootDevice(t)
	d.checkSockets()
	if r := d.do(connectArgs(s, tlsOpts(p)...)); !strings.HasPrefix(r, "@err") {
		t.Fatalf("connected without TLS: %s", r)
	}
}

// Issue 1.10: two messages that arrive in one TLS record are both delivered
// without waiting for more traffic.
func TestTLSMessagesSentTogether(t *testing.T) {
	p := newPKI(t)
	s := startTLSServer(t, p, false)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s, tlsOpts(p)...))
	d.must("sub batch")
	d.must("flush")

	// One flush after both, so they leave the server together.
	_ = peer.Publish("batch", []byte("one"))
	_ = peer.Publish("batch", []byte("two"))
	_ = peer.Flush()
	for _, want := range []string{"one", "two"} {
		if got := msgData(t, d.event("msg ", 5*time.Second)); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// The client reads the socket in blocks. Messages split at any byte, and many
// messages in one read, all arrive whole, in order, and without waiting for
// more traffic. The payloads hold CRLFs and look like protocol lines.
func TestMessagesSplitAndJoined(t *testing.T) {
	p := newPKI(t)
	d := bootDevice(t)
	d.checkSockets()
	for _, c := range []struct {
		name string
		s    *testServer
		opts []string
	}{
		{"tcp", startServer(t, nil), nil},
		{"tls", startTLSServer(t, p, false), tlsOpts(p)},
	} {
		peer := c.s.peer(t)
		px := startProxy(t, c.s)
		d.must(px.connectArgs(c.opts...))
		d.must("sub blocks")
		d.must("flush")

		send := func(how string) {
			var want []string
			for i := range 8 {
				want = append(want, fmt.Sprintf("%s %d\r\nMSG blocks 1 4\r\n%s", how, i, strings.Repeat("x", i*200)))
				_ = peer.Publish("blocks", []byte(want[i]))
			}
			_ = peer.Flush()
			if how == "joined" {
				time.Sleep(200 * time.Millisecond) // let the proxy hold all of them
				px.release()
			}
			for i := range want {
				if got := msgData(t, d.event("msg ", 10*time.Second)); got != want[i] {
					t.Fatalf("%s, %s, message %d: got %q, want %q", c.name, how, i, got, want[i])
				}
			}
		}
		px.chop(7)
		send("split")
		px.chop(0)
		px.hold()
		send("joined")
		d.must("disconnect")
		d.event("disconnected", 10*time.Second)
	}
}

// Issue 1.3: a subscription the server refuses leaves the connection up, the
// error is reported, and other subscriptions keep delivering.
func TestDeniedSubscription(t *testing.T) {
	s := startServer(t, func(o *server.Options) {
		allow := &server.SubjectPermission{Allow: []string{"ok.>", "_INBOX.>"}}
		o.Users = []*server.User{
			{Username: "device", Password: "pw", Permissions: &server.Permissions{Publish: allow, Subscribe: allow}},
			{Username: "peer", Password: "pw"},
		}
	})
	peer := s.peer(t, nats.UserInfo("peer", "pw"))
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s, "user="+b64("device"), "pass="+b64("pw")))
	d.must("sub ok.a")
	d.must("sub denied.a")

	e := strings.Fields(d.event("error", 5*time.Second))
	if len(e) < 4 || e[1] != "Permission" || !strings.Contains(unb64(t, e[3]), "denied.a") {
		t.Errorf("error event does not name the denied subject: %v", e)
	}
	d.noEvent("disconnected", 5*time.Second)

	_ = peer.Publish("ok.a", []byte("still here"))
	if got := msgData(t, d.event("msg ", 5*time.Second)); got != "still here" {
		t.Fatalf("got %q", got)
	}
}

// Issue 1.4: a request nobody is listening for fails at once as
// no-responders, and does not look like an empty reply.
func TestNoResponders(t *testing.T) {
	s := startServer(t, nil)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	d.must("request nobody.home " + b64("anyone?") + " 5000")
	// The first outcome must be no-responders: not a reply, and not a timeout
	// five seconds later.
	if e := d.event("", 2*time.Second); e != "noresponders" {
		t.Fatalf("want a noresponders event, got: %s", e)
	}
}

// ---------- shared steps ----------

func pubSubRequest(t *testing.T, d *device, peer *nats.Conn) {
	t.Helper()

	// Server to device.
	d.must("sub greet.>")
	d.must("flush")
	_ = peer.Publish("greet.a", []byte("hello device"))
	e := d.event("msg ", 10*time.Second)
	if f := strings.Fields(e); len(f) < 5 || f[2] != "greet.a" || unb64(t, f[4]) != "hello device" {
		t.Fatalf("unexpected message event: %s", e)
	}

	// Device to server.
	sub, err := peer.SubscribeSync("from.device")
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d.must("pub from.device " + b64("hello server"))
	m, err := sub.NextMsg(10 * time.Second)
	if err != nil || string(m.Data) != "hello server" {
		t.Fatalf("server got %v, %v", m, err)
	}

	// Request from the device, answered by the peer.
	_, err = peer.Subscribe("svc.echo", func(m *nats.Msg) { _ = m.Respond(append([]byte("echo: "), m.Data...)) })
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d.must("request svc.echo " + b64("ping") + " 5000")
	e = d.event("reply ", 10*time.Second)
	if got := unb64(t, strings.Fields(e)[1]); got != "echo: ping" {
		t.Fatalf("reply %q", got)
	}
}

// A request's subscription goes once its reply has come: the server's count
// of subscriptions is back where it was. It used to stay, on the server and
// in the client, until the client ran out of them.
func TestRequestsFreeTheirSubscriptions(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	if _, err := peer.Subscribe("svc.echo", func(m *nats.Msg) { _ = m.Respond(m.Data) }); err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	d.must("flush")

	before := serverSubs(t, s)
	for i := 0; i < 5; i++ {
		d.must("request svc.echo " + b64("ping") + " 5000")
		d.event("reply ", 10*time.Second)
	}
	d.must("flush")
	if after := serverSubs(t, s); after != before {
		t.Fatalf("%d subscriptions before five requests, %d after", before, after)
	}
}

// serverSubs is the number of subscriptions the server has, on all clients.
func serverSubs(t *testing.T, s *testServer) (n uint32) {
	t.Helper()
	cz, err := s.srv.Connz(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cz.Conns {
		n += c.NumSubs
	}
	return n
}

// A reply that comes after its request timed out is not taken as the reply
// to the next request, which is given the same sid. The proxy holds the
// reply until the second request is out.
func TestLateReply(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	if _, err := peer.Subscribe("svc.fast", func(m *nats.Msg) { _ = m.Respond([]byte("late")) }); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Subscribe("svc.quiet", func(*nats.Msg) {}); err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d := bootDevice(t)
	d.checkSockets()
	px := startProxy(t, s)
	d.must(px.connectArgs())
	d.must("flush")

	px.hold()
	d.must("request svc.fast " + b64("x") + " 1000")
	d.event("timeout", 10*time.Second)
	d.must("request svc.quiet " + b64("y") + " 3000")
	px.release()
	if e := d.event("", 10*time.Second); e != "timeout" {
		t.Fatalf("the second request got: %s", e)
	}
}

// subscribe() before connect(): the subscription is sent once connected.
// (Subscribing while disconnected is in serverRestart.)
func TestSubscribeBeforeConnect(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s, "presub=early.>"))
	d.must("flush")
	_ = peer.Publish("early.a", []byte("early"))
	_ = peer.Flush()
	if got := msgData(t, d.event("msg ", 10*time.Second)); got != "early" {
		t.Fatalf("got %q", got)
	}
}

// A message over the client's limits, here a header over NATS_MAX_HEADER_LEN
// (8 KB), is read past and dropped: the connection stays up and the next
// message arrives. Its payload holds a MSG line, which the client delivered
// when it read the dropped payload as protocol.
func TestOversizedMessageSkipped(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	sid := d.must("sub big.>")
	d.must("flush")

	m := nats.NewMsg("big.one")
	m.Header.Set("Pad", strings.Repeat("x", 9000))
	m.Data = []byte("\r\nMSG big.injected " + sid + " 4\r\nevil\r\n")
	if err := peer.PublishMsg(m); err != nil {
		t.Fatal(err)
	}
	_ = peer.Publish("big.two", []byte("after"))
	_ = peer.Flush()
	if got := msgData(t, d.event("msg ", 10*time.Second)); got != "after" {
		t.Fatalf("after an oversized message, got %q", got)
	}
	if r := d.must("metrics"); !strings.Contains(r, " reconnections=0") {
		t.Fatalf("the connection should have stayed up: %s", r)
	}
}

func msgData(t *testing.T, event string) string {
	t.Helper()
	f := strings.Fields(event)
	if len(f) < 5 {
		t.Fatalf("bad msg event: %s", event)
	}
	return unb64(t, f[4])
}

// Issue 1.12: connect succeeds only once the server has accepted CONNECT. A
// wrong password is refused; the right one is accepted.
func TestBadPasswordRefused(t *testing.T) {
	s := startServer(t, func(o *server.Options) {
		o.Users = []*server.User{{Username: "device", Password: "right"}}
	})
	d := bootDevice(t)
	d.checkSockets()

	if r := d.do(connectArgs(s, "user="+b64("device"), "pass="+b64("wrong"))); !strings.HasPrefix(r, "@err") {
		t.Fatalf("connected with a wrong password: %s", r)
	}
	d.must(connectArgs(s, "user="+b64("device"), "pass="+b64("right")))
}

// A password or token with a quote, a backslash or a control character in it
// is escaped into CONNECT's JSON, and the server accepts it.
func TestCredentialEscaping(t *testing.T) {
	const pass = "p\"w\\d\x01"
	s := startServer(t, func(o *server.Options) {
		o.Users = []*server.User{{Username: "device", Password: pass}}
	})
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s, "user="+b64("device"), "pass="+b64(pass)))
	d.must("flush")

	const token = "t\"k\\n"
	ts := startServer(t, func(o *server.Options) { o.Authorization = token })
	d.must(connectArgs(ts, "token="+b64(token)))
	d.must("flush")
}

// Servers the constructor refuses (port 0) are left out of the list: the
// client connects to one it kept, and with none kept connect() says so
// instead of reading past the end of the list.
func TestServerList(t *testing.T) {
	s := startServer(t, nil)
	d := bootDevice(t)
	d.checkSockets()
	// The starting server is picked at random: try enough times that one
	// past the end of the list would have come up.
	for i := 0; i < 6; i++ {
		d.must(connectArgs(s, "more=0,0,0"))
		d.must("flush")
	}
	if r := d.do("connect " + hostFromDevice + " 0 more=0"); !strings.HasPrefix(r, "@err connect") {
		t.Fatalf("no valid server, got: %s", r)
	}
}

// Two tasks publish at once while the server PINGs the client task: each
// PUB goes out in one write, so every payload arrives whole and the server
// never drops the connection over a garbled one.
func TestConcurrentPublish(t *testing.T) {
	s := startServer(t, func(o *server.Options) { o.PingInterval = 100 * time.Millisecond })
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	sub, err := peer.SubscribeSync("burst")
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	const n = 300
	d.must("pubburst burst " + strconv.Itoa(n))
	seen := map[string]bool{}
	for len(seen) < 2*n {
		m, err := sub.NextMsg(10 * time.Second)
		if err != nil {
			t.Fatalf("after %d of %d messages: %v", len(seen), 2*n, err)
		}
		head, pad, ok := strings.Cut(string(m.Data), ":")
		if !ok || len(head) < 2 || (head[0] != 'a' && head[0] != 'b') {
			t.Fatalf("garbled payload %q", m.Data)
		}
		if i, err := strconv.Atoi(head[1:]); err != nil || pad != strings.Repeat("x", i%64) {
			t.Fatalf("garbled payload %q", m.Data)
		}
		seen[head] = true
	}
	if m := d.must("metrics"); !strings.Contains(m, "reconnections=0") {
		t.Fatalf("publishing from two tasks cost a reconnect: %s", m)
	}

	// publishf with empty output publishes an empty message.
	empty, err := peer.SubscribeSync("empty")
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d.must("pubempty empty")
	if m, err := empty.NextMsg(10 * time.Second); err != nil || len(m.Data) != 0 {
		t.Fatalf("empty publishf: %v %v", m, err)
	}
}

// Issue 1.2: a TLS handshake cut partway, 20 times at different points, leaves
// no socket open, and the device can still connect afterwards.
func TestTLSHandshakeCut(t *testing.T) {
	p := newPKI(t)
	s := startTLSServer(t, p, false)
	d := bootDevice(t)
	d.checkSockets()
	px := startProxy(t, s)
	before := d.sockets()

	for i := 1; i <= 20; i++ {
		px.cut(i * 40) // the server's handshake is a little under 1 KB
		if r := d.do(px.connectArgs(tlsOpts(p)...)); !strings.HasPrefix(r, "@err") {
			t.Fatalf("cut %d bytes into the handshake, connect said: %s", i*40, r)
		}
		d.must("disconnect")
	}
	if n := d.sockets(); n != before {
		t.Fatalf("sockets open: %d before, %d after 20 cut handshakes", before, n)
	}
	px.cut(-1)
	d.must(px.connectArgs(tlsOpts(p)...))
}

// Issue 1.8: a link that stops carrying traffic, without closing, is noticed
// by unanswered PINGs. The client reconnects, its subscription comes back, and
// a message is delivered once.
func TestStaleConnection(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	px := startProxy(t, s)

	d.must(px.connectArgs("ping=1000"))
	d.must("sub stale.>")
	d.must("flush")

	px.stall()
	if e := d.event("disconnected", 30*time.Second); !strings.HasPrefix(e, "disconnected stale ") {
		t.Fatalf("want a stale disconnect, got: %s", e)
	}
	d.event("connected", 30*time.Second)
	d.must("flush") // the server has the restored SUB

	_ = peer.Publish("stale.a", []byte("after"))
	_ = peer.Flush()
	if got := msgData(t, d.event("msg ", 10*time.Second)); got != "after" {
		t.Fatalf("got %q after reconnecting", got)
	}
	d.noEvent("msg ", 2*time.Second)
}

// A link that dies partway through a message, without closing, ends the
// connection within the I/O timeout (10 s), on TCP and on TLS. The client
// task used to block in the read for good, so PINGs never noticed.
func TestLinkDiesMidMessage(t *testing.T) {
	p := newPKI(t)
	d := bootDevice(t)
	d.checkSockets()
	for _, c := range []struct {
		name string
		s    *testServer
		opts []string
	}{
		{"tcp", startServer(t, nil), nil},
		{"tls", startTLSServer(t, p, false), tlsOpts(p)},
	} {
		peer := c.s.peer(t)
		px := startProxy(t, c.s)
		d.must(px.connectArgs(c.opts...))
		d.must("sub half")
		d.must("flush")

		px.stallMidNext()
		_ = peer.Publish("half", []byte(strings.Repeat("x", 4000)))
		_ = peer.Flush()
		if e := d.event("disconnected", 25*time.Second); !strings.HasPrefix(e, "disconnected network ") {
			t.Fatalf("%s: want a network disconnect, got: %s", c.name, e)
		}
		d.event("connected", 30*time.Second)
		d.must("disconnect")
		d.event("disconnected", 10*time.Second)
	}
}

// Two tasks publishing while the link is reset under them, over TCP and
// WebSocket. Whichever notices first, an app task's write or the client
// task's read, the client task closes the connection: an app task closing it
// freed the socket, TLS context or WebSocket buffer the client task could be
// reading. Each time, one disconnect, a reconnect, and the burst finishes.
func TestPublishWhileLinkResets(t *testing.T) {
	s := startWSServer(t, nil) // TCP and WebSocket both
	d := bootDevice(t)
	d.checkSockets()
	for _, c := range []struct {
		name string
		port int
		opts []string
	}{
		{"tcp", s.port, nil},
		{"ws", s.wsPort, []string{"ws=1"}},
	} {
		px := startProxyTo(t, c.port)
		d.must(px.connectArgs(c.opts...))
		d.must("flush")
		for round := 0; round < 3; round++ {
			res := make(chan string, 1)
			go func() { res <- d.do("pubburst load 2000") }()
			time.Sleep(300 * time.Millisecond)
			px.reset()
			if e := d.event("disconnected", 20*time.Second); !strings.HasPrefix(e, "disconnected network ") {
				t.Fatalf("%s, round %d: want a network disconnect, got: %s", c.name, round, e)
			}
			d.event("connected", 30*time.Second)
			if r := <-res; !strings.HasPrefix(r, "@ok") {
				t.Fatalf("%s, round %d: pubburst: %s", c.name, round, r)
			}
		}
		d.must("flush")
		d.must("disconnect")
		d.event("disconnected", 10*time.Second)
	}
}

// Issue 2.2: a disconnect says why. The application closing it stays closed;
// a revoked user is told apart from a dropped link.
func TestDisconnectReasons(t *testing.T) {
	s := startServer(t, func(o *server.Options) {
		o.Users = []*server.User{{Username: "device", Password: "pw"}}
	})
	d := bootDevice(t)
	d.checkSockets()
	user := []string{"user=" + b64("device"), "pass=" + b64("pw")}

	// Closed by the application: no reconnect follows.
	d.must(connectArgs(s, user...))
	d.must("disconnect")
	if e := d.event("disconnected", 10*time.Second); !strings.HasPrefix(e, "disconnected closed ") {
		t.Fatalf("want closed, got: %s", e)
	}
	d.noEvent("connected", 3*time.Second)

	// The user is removed while connected. On a config reload the server
	// just closes the connection, with no -ERR, so the drop itself reads as
	// network; the reconnect is then refused, and that error says auth, with
	// the server's text. (A JWT that expires or is revoked gets an -ERR on the
	// open connection, so its disconnect says auth: issue 4.2 tests that.)
	d.must(connectArgs(s, user...))
	s.reload(t, func(o *server.Options) {
		o.Users = []*server.User{{Username: "someone-else", Password: "pw"}}
	})
	if e := d.event("disconnected", 10*time.Second); !strings.HasPrefix(e, "disconnected network ") {
		t.Fatalf("want network for the drop, got: %s", e)
	}
	e := d.event("error ", 15*time.Second)
	f := strings.Fields(e)
	if !strings.HasPrefix(e, "error Authentication failed ") || !strings.Contains(unb64(t, f[len(f)-1]), "Authorization Violation") {
		t.Fatalf("want the reconnect refused as auth, with the server's text, got: %s", e)
	}

	// The server goes away: network.
	s2 := startServer(t, nil)
	d.must(connectArgs(s2))
	s2.srv.Shutdown()
	if e := d.event("disconnected", 10*time.Second); !strings.HasPrefix(e, "disconnected network ") {
		t.Fatalf("want network, got: %s", e)
	}
}

// Issue 2.3: each client has its own inbox prefix and may subscribe only to
// it. Both can make requests; neither can subscribe to the other's replies.
func TestInboxPrefix(t *testing.T) {
	own := func(prefix string) *server.Permissions {
		return &server.Permissions{
			Publish:   &server.SubjectPermission{Allow: []string{"svc.>"}},
			Subscribe: &server.SubjectPermission{Allow: []string{prefix + ".>"}},
		}
	}
	s := startServer(t, func(o *server.Options) {
		o.Users = []*server.User{
			{Username: "dev1", Password: "pw", Permissions: own("_INBOX_dev1")},
			{Username: "dev2", Password: "pw", Permissions: own("_INBOX_dev2")},
			{Username: "svc", Password: "pw"},
		}
	})
	svc := s.peer(t, nats.UserInfo("svc", "pw"))
	if _, err := svc.Subscribe("svc.echo", func(m *nats.Msg) { _ = m.Respond(m.Data) }); err != nil {
		t.Fatal(err)
	}
	_ = svc.Flush()

	// The other client, in Go.
	denied := make(chan error, 4)
	dev2 := s.peer(t, nats.UserInfo("dev2", "pw"), nats.CustomInboxPrefix("_INBOX_dev2"),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { denied <- err }))
	if _, err := dev2.Request("svc.echo", []byte("from dev2"), 5*time.Second); err != nil {
		t.Fatalf("dev2 request: %v", err)
	}

	// The device.
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s, "user="+b64("dev1"), "pass="+b64("pw"), "inbox=_INBOX_dev1"))
	d.must("request svc.echo " + b64("from dev1") + " 5000")
	if got := unb64(t, strings.Fields(d.event("reply ", 10*time.Second))[1]); got != "from dev1" {
		t.Fatalf("device reply %q", got)
	}

	// Neither may read the other's replies.
	d.must("sub _INBOX_dev2.>")
	if e := d.event("error ", 10*time.Second); !strings.HasPrefix(e, "error Permission violation ") {
		t.Fatalf("device subscribed to dev2's inbox: %s", e)
	}
	if _, err := dev2.SubscribeSync("_INBOX_dev1.>"); err != nil {
		t.Fatal(err)
	}
	_ = dev2.Flush()
	select {
	case err := <-denied:
		if !strings.Contains(strings.ToLower(err.Error()), "permissions violation") {
			t.Fatalf("dev2: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dev2 subscribed to the device's inbox")
	}
}

// Issue 2.4: headers built with NATSHeaders arrive as headers; one that would
// inject a line is refused on the device.
func TestPublishHeaders(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	sub, err := peer.SubscribeSync("with.headers")
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d.must("hpub with.headers Nats-Msg-Id " + b64("order 123") + " " + b64("payload"))
	m, err := sub.NextMsg(10 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Header.Get("Nats-Msg-Id"); got != "order 123" || string(m.Data) != "payload" {
		t.Fatalf("header %q, data %q", got, m.Data)
	}

	if r := d.do("hpub with.headers X " + b64("a\r\nInjected: yes") + " " + b64("x")); !strings.HasPrefix(r, "@err") {
		t.Fatalf("a header value with CRLF was accepted: %s", r)
	}
}

// A message with headers and a reply subject is HMSG with six fields. The
// client split at most five and dropped it: a KV delete on a watch, or a
// command sent with headers, never arrived. One with no body (a KV delete
// marker), and a plain message after both, to show the stream stays in step.
func TestReceiveHeadersWithReply(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	d.must("sub to.device")
	d.must("flush")

	send := func(m *nats.Msg) {
		t.Helper()
		if err := peer.PublishMsg(m); err != nil {
			t.Fatal(err)
		}
	}
	send(&nats.Msg{Subject: "to.device", Reply: "r.1", Header: nats.Header{"A": {"b"}}, Data: []byte("hi")})
	send(&nats.Msg{Subject: "to.device", Reply: "r.2", Header: nats.Header{"KV-Operation": {"DEL"}}})
	send(&nats.Msg{Subject: "to.device", Data: []byte("after")})
	_ = peer.Flush()

	if f := strings.Fields(d.event("msg ", 10*time.Second)); len(f) < 5 || f[3] != "r.1" || unb64(t, f[4]) != "hi" {
		t.Fatalf("with headers and a reply: %v", f)
	}
	if f := strings.Fields(d.event("msg ", 10*time.Second)); len(f) < 4 || f[3] != "r.2" {
		t.Fatalf("headers only, with a reply: %v", f)
	}
	if e := d.event("msg ", 10*time.Second); msgData(t, e) != "after" {
		t.Fatalf("after them: %s", e)
	}
}

// Issue 3.2: a blocking request from a task other than the client's gets
// each outcome: a reply, a timeout, no responders. From a callback it
// returns an error at once instead of deadlocking.
func TestBlockingRequest(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	if _, err := peer.Subscribe("svc.echo", func(m *nats.Msg) { _ = m.Respond(m.Data) }); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.SubscribeSync("svc.silent"); err != nil { // there, but never answers
		t.Fatal(err)
	}
	_ = peer.Flush()

	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	if got := unb64(t, d.must("brequest svc.echo "+b64("hi")+" 5000")); got != "hi" {
		t.Fatalf("reply %q", got)
	}
	if r := d.do("brequest svc.silent " + b64("hi") + " 1000"); r != "@err Timeout" {
		t.Fatalf("want a timeout, got: %s", r)
	}
	if r := d.do("brequest nobody.home " + b64("hi") + " 5000"); r != "@err No responders" {
		t.Fatalf("want no responders, got: %s", r)
	}

	d.must("subreq poke svc.echo")
	d.must("flush")
	_ = peer.Publish("poke", nil)
	if e := d.event("subreq ", 5*time.Second); e != "subreq Called from a callback" {
		t.Fatalf("a blocking request from a callback: %s", e)
	}
	d.must("flush") // the client task is still alive
}

// Issue 3.4: with a JetStream domain, a KV get reaches the bucket on the
// server whose domain it is, and with another domain it reaches nothing.
func TestJetStreamDomain(t *testing.T) {
	s := startServer(t, func(o *server.Options) {
		o.JetStream = true
		o.JetStreamDomain = "hub"
		o.StoreDir = t.TempDir()
	})
	peer := s.peer(t)
	js, err := peer.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.CreateKeyValue(&nats.KeyValueConfig{Bucket: "cfg"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Put("mode", []byte("eco")); err != nil {
		t.Fatal(err)
	}

	d := bootDevice(t)
	d.checkSockets()

	d.must(connectArgs(s, "domain=hub"))
	d.must("kvget cfg mode 5000")
	f := strings.Fields(d.event("reply ", 10*time.Second))
	if got := unb64(t, f[1]); got != "eco" {
		t.Fatalf("kv get through domain hub: %q", got)
	}

	d.must(connectArgs(s, "domain=elsewhere"))
	d.must("kvget cfg mode 5000")
	d.event("noresponders", 10*time.Second)
}

// The client's timeouts count time since boot, not the wall clock: SNTP's
// first sync jumps the clock decades, and that must neither end a waiting
// request early nor drop the connection.
func TestClockJump(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	// Someone listens, nobody answers: only the client's timeout ends it.
	if _, err := peer.SubscribeSync("slow"); err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d.must("request slow " + b64("anyone?") + " 5000")
	d.must("settime " + strconv.FormatInt(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).Unix(), 10))
	d.noEvent("timeout", 3*time.Second)
	d.event("timeout", 10*time.Second)

	d.must("flush")
	if m := d.must("metrics"); !strings.Contains(m, "reconnections=0") {
		t.Fatalf("the clock jump cost a reconnect: %s", m)
	}
}

// Issue 3.3: the device's service answers $SRV PING, INFO and STATS as
// nats.go's micro types read them, and its endpoints reply, errors included.
func TestService(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	serviceCmd := time.Now()
	id := d.must("service thermo 1.2.3")
	d.must("flush")

	ask := func(subject string, v any) {
		t.Helper()
		m, err := peer.Request(subject, nil, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", subject, err)
		}
		if err := json.Unmarshal(m.Data, v); err != nil {
			t.Fatalf("%s: %v in %s", subject, err, m.Data)
		}
	}

	var ping micro.Ping
	ask("$SRV.PING.thermo", &ping)
	if ping.Type != micro.PingResponseType || ping.Name != "thermo" || ping.ID != id || ping.Version != "1.2.3" ||
		ping.Metadata["board"] != "qemu" {
		t.Fatalf("ping: %+v", ping)
	}

	var info micro.Info
	ask("$SRV.INFO.thermo."+id, &info)
	if info.Type != micro.InfoResponseType || info.Description != "puppet test service" || len(info.Endpoints) != 3 {
		t.Fatalf("info: %+v", info)
	}
	want := map[string]string{"echo": "echo", "fail": "fail", "ping": "grp.ping"}
	for _, e := range info.Endpoints {
		if want[e.Name] != e.Subject || e.QueueGroup != micro.DefaultQueueGroup {
			t.Fatalf("endpoint %+v", e)
		}
		if e.Name == "ping" && e.Metadata["unit"] != "none" {
			t.Fatalf("endpoint metadata %+v", e.Metadata)
		}
	}

	if m, err := peer.Request("echo", []byte("hi"), 5*time.Second); err != nil || string(m.Data) != "hi" {
		t.Fatalf("echo: %v %v", m, err)
	}
	if m, err := peer.Request("grp.ping", nil, 5*time.Second); err != nil || string(m.Data) != "pong" {
		t.Fatalf("grp.ping: %v %v", m, err)
	}
	m, err := peer.Request("fail", nil, 5*time.Second)
	if err != nil || m.Header.Get(micro.ErrorHeader) != "boom" || m.Header.Get(micro.ErrorCodeHeader) != "500" ||
		string(m.Data) != "details" {
		t.Fatalf("fail: %v %v", m, err)
	}

	var stats micro.Stats
	ask("$SRV.STATS", &stats)
	if stats.Type != micro.StatsResponseType || stats.ID != id {
		t.Fatalf("stats: %+v", stats)
	}
	for _, e := range stats.Endpoints {
		switch e.Name {
		case "echo", "ping":
			if e.NumRequests != 1 || e.NumErrors != 0 {
				t.Fatalf("stats %s: %+v", e.Name, e)
			}
		case "fail":
			if e.NumRequests != 1 || e.NumErrors != 1 || e.LastError != "500:boom" {
				t.Fatalf("stats fail: %+v", e)
			}
		}
	}

	// The device's clock was never set: "started" is unknown, not 1970.
	if !stats.Started.IsZero() {
		t.Fatalf("started with no clock: %v", stats.Started)
	}

	// Set the clock after start(), as SNTP usually does: "started" is
	// back-dated by the time the service has been up.
	time.Sleep(2 * time.Second)
	clock := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	d.must("settime " + strconv.FormatInt(clock.Unix(), 10))
	up := time.Since(serviceCmd)
	ask("$SRV.STATS", &stats)
	// The device truncates to whole seconds, and QEMU's clock may run
	// slower than the host's: allow for both.
	if !stats.Started.Before(clock.Add(-time.Second)) || stats.Started.Before(clock.Add(-up-5*time.Second)) {
		t.Fatalf("started %v: want within %v before %v", stats.Started, up, clock)
	}
}

// Endpoints added from another task while the service answers STATS: the
// endpoint list grows while the client task reads it. INFO then lists them
// all, and the last one answers.
func TestServiceGrowsWhileServing(t *testing.T) {
	s := startServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	d.must("service thermo 1.2.3")
	d.must("flush")

	stop := make(chan struct{})
	done := make(chan int)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				done <- n
				return
			default:
			}
			if _, err := peer.Request("$SRV.STATS.thermo", nil, 5*time.Second); err == nil {
				n++
			}
		}
	}()
	d.must("svcgrow 60")
	close(stop)
	if n := <-done; n == 0 {
		t.Fatal("no STATS answered while the endpoints were added")
	}

	m, err := peer.Request("$SRV.INFO.thermo", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var info micro.Info
	if err := json.Unmarshal(m.Data, &info); err != nil {
		t.Fatal(err)
	}
	if len(info.Endpoints) != 63 {
		t.Fatalf("%d endpoints, want 63", len(info.Endpoints))
	}
	if r, err := peer.Request("e59", []byte("hi"), 5*time.Second); err != nil || string(r.Data) != "hi" {
		t.Fatalf("e59: %v, %v", r, err)
	}
}

// Issue 4.1: a .creds file is enough to connect: the client signs the
// server's nonce itself.
func TestCredsFile(t *testing.T) {
	a := startOperatorServer(t)
	_, peerJWT, peerSeed, _ := a.user()
	peer := a.s.peer(t, nats.UserJWTAndSeed(peerJWT, string(peerSeed)))
	_, _, _, creds := a.user()

	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(a.s, "creds="+b64(string(creds))))

	sub, err := peer.SubscribeSync("from.device")
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d.must("pub from.device " + b64("signed in"))
	if m, err := sub.NextMsg(10 * time.Second); err != nil || string(m.Data) != "signed in" {
		t.Fatalf("got %v, %v", m, err)
	}
}

// A user JWT with many permissions is over 2 KB, the CONNECT buffer's old
// fixed size, and still inside the server's 4 KB control line limit.
func TestLargeJWT(t *testing.T) {
	a := startOperatorServer(t)
	_, peerJWT, peerSeed, _ := a.user()
	peer := a.s.peer(t, nats.UserJWTAndSeed(peerJWT, string(peerSeed)))
	_, userJWT, _, creds := a.user(func(uc *jwt.UserClaims) {
		for i := 0; i < 50; i++ {
			uc.Pub.Allow.Add(fmt.Sprintf("devices.d%03d.telemetry.>", i))
		}
	})
	if len(userJWT) < 2500 || len(userJWT) > 3500 {
		t.Fatalf("the JWT is %d bytes, want 2.5 to 3.5 KB", len(userJWT))
	}

	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(a.s, "creds="+b64(string(creds))))

	sub, err := peer.SubscribeSync("devices.d042.telemetry.temp")
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Flush()
	d.must("pub devices.d042.telemetry.temp " + b64("21.5"))
	if m, err := sub.NextMsg(10 * time.Second); err != nil || string(m.Data) != "21.5" {
		t.Fatalf("got %v, %v", m, err)
	}
}

// Issue 4.1: a bare NKey seed is enough too; the client derives the public
// key. A seed the server does not know is refused.
func TestNKeySeed(t *testing.T) {
	known, _ := nkeys.CreateUser()
	knownPub, _ := known.PublicKey()
	knownSeed, _ := known.Seed()
	stranger, _ := nkeys.CreateUser()
	strangerSeed, _ := stranger.Seed()
	s := startServer(t, func(o *server.Options) {
		o.Nkeys = []*server.NkeyUser{{Nkey: knownPub}}
	})
	d := bootDevice(t)
	d.checkSockets()

	if r := d.do(connectArgs(s, "seed="+b64(string(strangerSeed)))); !strings.HasPrefix(r, "@err") {
		t.Fatalf("an unknown seed connected: %s", r)
	}
	d.must(connectArgs(s, "seed="+b64(string(knownSeed))))
}

// Issue 4.2: the user is revoked while connected. The disconnect says auth,
// with the server's text; the application sets a new credential, and the
// client reconnects with it, without being told to.
func TestCredentialReplaced(t *testing.T) {
	a := startOperatorServer(t)
	oldPub, _, _, oldCreds := a.user()
	_, _, _, newCreds := a.user()

	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(a.s, "creds="+b64(string(oldCreds))))

	a.revoke(oldPub)
	e := d.event("disconnected", 15*time.Second)
	f := strings.Fields(e)
	if len(f) < 3 || f[1] != "auth" || !strings.Contains(unb64(t, f[2]), "Revoked") {
		t.Fatalf("want an auth disconnect naming the revocation, got: %s", e)
	}

	d.must("setcreds " + b64(string(newCreds)))
	d.event("connected", 45*time.Second)
	d.must("flush")
}

// The server restarts while the device is connected. The device reconnects by
// itself, its subscription comes back, and what it published while the server
// was down is sent once it is back. The device subscribes to what it publishes:
// a reconnect restores subscriptions before it sends the buffer, so it receives
// its own buffered message, and no peer has to win a race to subscribe first.
func TestServerRestart(t *testing.T) {
	s := startServer(t, nil)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	serverRestart(t, s, d)
}

func serverRestart(t *testing.T, s *testServer, d *device) {
	t.Helper()
	d.must("sub restart.test")
	d.must("flush")

	s.stop()
	if e := d.event("disconnected", 15*time.Second); !strings.HasPrefix(e, "disconnected network") {
		t.Fatalf("want a network disconnect, got: %s", e)
	}
	d.must("pub restart.test " + b64("while down"))
	d.must("sub restart.late")  // made while down: sent on reconnecting
	time.Sleep(5 * time.Second) // a few reconnect attempts fail
	s.start(t)

	d.event("connected", 45*time.Second)
	want := func(subject, data string) {
		t.Helper()
		e := d.event("msg", 10*time.Second)
		if f := strings.Fields(e); len(f) < 5 || f[2] != subject || unb64(t, f[4]) != data {
			t.Fatalf("want %q on %s, got: %s", data, subject, e)
		}
	}
	want("restart.test", "while down")
	if r := d.must("metrics"); !strings.Contains(r, " reconnections=1") {
		t.Fatalf("one reconnection, got: %s", r)
	}

	peer := s.peer(t)
	if err := peer.Publish("restart.test", []byte("after restart")); err != nil {
		t.Fatal(err)
	}
	want("restart.test", "after restart")
	if err := peer.Publish("restart.late", []byte("subscribed while down")); err != nil {
		t.Fatal(err)
	}
	want("restart.late", "subscribed while down")
}

// Issue 1.8: the same over WebSocket (ws://): pub/sub, request, and a server
// restart, which the WebSocket transport reconnects through on its own.
func TestWebSocket(t *testing.T) {
	s := startWSServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(wsConnectArgs(s))

	pubSubRequest(t, d, peer)
	serverRestart(t, s, d)
}

// More than the WebSocket receive buffer (8 KB) at once, faster than the
// device prints it: every message arrives whole and in order. The buffer
// used to overwrite unread bytes when full.
func TestWebSocketBurst(t *testing.T) {
	s := startWSServer(t, nil)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(wsConnectArgs(s))
	d.must("sub burst")
	d.must("flush")

	const n = 40
	payload := func(i int) string { return fmt.Sprintf("%02d", i) + strings.Repeat(string(rune('a'+i%26)), 4000) }
	for i := 0; i < n; i++ {
		if err := peer.Publish("burst", []byte(payload(i))); err != nil {
			t.Fatal(err)
		}
	}
	_ = peer.Flush()
	for i := 0; i < n; i++ {
		if got := msgData(t, d.event("msg ", 30*time.Second)); got != payload(i) {
			t.Fatalf("message %d: got %d bytes starting %q", i, len(got), got[:min(len(got), 8)])
		}
	}
	if r := d.must("metrics"); !strings.Contains(r, " reconnections=0") {
		t.Fatalf("the connection should have stayed up: %s", r)
	}
}

// Issue 1.8: wss://, checking the server certificate against the run's CA and
// a name that is not the address dialled; a server signed by another CA is
// refused.
func TestWebSocketTLS(t *testing.T) {
	p, other := newPKI(t), newPKI(t)
	s := startWSServer(t, p)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()

	if r := d.do(wsConnectArgs(s, tlsOpts(other)...)); !strings.HasPrefix(r, "@err") {
		t.Fatalf("connected to a server signed by another CA: %s", r)
	}
	// create_websocket_uri: wss:// with no CA or bundle is refused at once,
	// not connected unchecked; with a CA it connects.
	if r := d.do(wsConnectArgs(s, "uri=wss")); !strings.Contains(r, "Invalid configuration") {
		t.Fatalf("wss:// with nothing to check the server with: %s", r)
	}
	d.must(wsConnectArgs(s, append(tlsOpts(p), "uri=wss")...))
	d.must(wsConnectArgs(s, tlsOpts(p)...))
	pubSubRequest(t, d, peer)
}

// startJetStream is startServer with JetStream, and a Go peer that is the
// admin: it creates the streams and buckets, as on a real system.
func startJetStream(t *testing.T) (*testServer, nats.JetStreamContext) {
	t.Helper()
	s := startServer(t, func(o *server.Options) {
		o.JetStream = true
		o.StoreDir = t.TempDir()
	})
	js, err := s.peer(t).JetStream()
	if err != nil {
		t.Fatal(err)
	}
	return s, js
}

// jsAck is a JetStream publish ack, from a reply event.
func jsAck(t *testing.T, e string) (ack struct {
	Stream    string `json:"stream"`
	Seq       uint64 `json:"seq"`
	Duplicate bool   `json:"duplicate"`
}) {
	t.Helper()
	f := strings.Fields(e)
	if len(f) < 2 || json.Unmarshal([]byte(unb64(t, f[1])), &ack) != nil || ack.Stream == "" {
		t.Fatalf("not a publish ack: %s", e)
	}
	return ack
}

// JetStream publish: the ack names the stream and sequence; the same message
// id again is a duplicate, not stored twice.
func TestJetStreamPublish(t *testing.T) {
	s, js := startJetStream(t)
	if _, err := js.AddStream(&nats.StreamConfig{Name: "EVENTS", Subjects: []string{"events.>"}, Storage: nats.MemoryStorage}); err != nil {
		t.Fatal(err)
	}
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	d.must("jspub events.a " + b64("one") + " m1")
	if a := jsAck(t, d.event("reply ", 10*time.Second)); a.Stream != "EVENTS" || a.Seq != 1 || a.Duplicate {
		t.Fatalf("first publish: %+v", a)
	}
	d.must("jspub events.a " + b64("one") + " m1")
	if a := jsAck(t, d.event("reply ", 10*time.Second)); a.Seq != 1 || !a.Duplicate {
		t.Fatalf("same message id: %+v", a)
	}
	d.must("jspub events.b " + b64("two") + " -")
	if a := jsAck(t, d.event("reply ", 10*time.Second)); a.Seq != 2 || a.Duplicate {
		t.Fatalf("no message id: %+v", a)
	}
	if si, err := js.StreamInfo("EVENTS"); err != nil || si.State.Msgs != 2 {
		t.Fatalf("stream holds %v, %v", si, err)
	}
}

// JetStream fetch from a pull consumer an admin made: ack, nak (redelivered
// at once) and nak with a delay (held back until it has passed).
func TestJetStreamFetch(t *testing.T) {
	s, js := startJetStream(t)
	if _, err := js.AddStream(&nats.StreamConfig{Name: "WORK", Subjects: []string{"work.>"}, Storage: nats.MemoryStorage}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"one", "two", "three"} {
		if _, err := js.Publish("work."+m, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := js.AddConsumer("WORK", &nats.ConsumerConfig{Durable: "dev", AckPolicy: nats.AckExplicitPolicy, AckWait: time.Minute}); err != nil {
		t.Fatal(err)
	}
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	// next is one fetched message: its data and ack subject.
	next := func() (string, string) {
		t.Helper()
		f := strings.Fields(d.event("msg ", 10*time.Second))
		if len(f) < 5 || f[3] == "-" {
			t.Fatalf("fetched message without an ack subject: %v", f)
		}
		return unb64(t, f[4]), f[3]
	}
	d.must("fetch WORK dev 3 5000")
	var acks []string
	for _, want := range []string{"one", "two", "three"} {
		data, ack := next()
		if data != want {
			t.Fatalf("fetched %q, want %q", data, want)
		}
		acks = append(acks, ack)
	}
	d.must("ack " + acks[0])
	d.must("nak " + acks[1])
	d.must("nakdelay " + acks[2] + " 2000")
	start := time.Now()

	d.must("fetch WORK dev 1 5000")
	if data, ack := next(); data != "two" {
		t.Fatalf("after a nak, fetched %q, want two", data)
	} else {
		d.must("ack " + ack)
	}
	// During the delay, a short fetch gets nothing: a 408 status message
	// (no ack subject) or the client's own timeout, whichever comes first.
	d.must("fetch WORK dev 1 1000")
	if e := d.event("", 10*time.Second); !strings.HasPrefix(e, "timeout") && !strings.HasSuffix(e, " - -") {
		t.Fatalf("during the delay: %s", e)
	}
	// The server hands a redelivery to a pull made after the delay, not to
	// one already waiting.
	time.Sleep(time.Until(start.Add(2500 * time.Millisecond)))
	d.must("fetch WORK dev 1 5000")
	data, ack := next()
	if data != "three" {
		t.Fatalf("after the delay, fetched %q", data)
	}
	d.must("ack " + ack)
	d.must("flush")

	deadline := time.Now().Add(5 * time.Second)
	for {
		ci, err := js.ConsumerInfo("WORK", "dev")
		if err == nil && ci.NumAckPending == 0 && ci.NumPending == 0 && ci.AckFloor.Stream == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("consumer: %+v, %v", ci, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// A fetch that gets fewer messages than its batch ends once, at the server's
// 408 or the client's timeout, and frees its subscription. Idle heartbeats
// are not passed on as messages.
func TestJetStreamFetchEnds(t *testing.T) {
	s, js := startJetStream(t)
	if _, err := js.AddStream(&nats.StreamConfig{Name: "WORK", Subjects: []string{"work.>"}, Storage: nats.MemoryStorage}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"one", "two"} {
		if _, err := js.Publish("work."+m, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := js.AddConsumer("WORK", &nats.ConsumerConfig{Durable: "dev", AckPolicy: nats.AckExplicitPolicy, AckWait: time.Minute}); err != nil {
		t.Fatal(err)
	}
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	d.must("flush")
	before := serverSubs(t, s)

	d.must("fetch WORK dev 10 3000 hb=500")
	for _, want := range []string{"one", "two"} {
		if got := msgData(t, d.event("msg ", 10*time.Second)); got != want {
			t.Fatalf("fetched %q, want %q", got, want)
		}
	}
	if e := d.event("", 10*time.Second); e != "timeout" && !strings.HasSuffix(e, " - -") {
		t.Fatalf("want the fetch to end, got: %s", e)
	}
	d.noEvent("", 3*time.Second)
	d.must("flush")
	if after := serverSubs(t, s); after != before {
		t.Fatalf("%d subscriptions before the fetch, %d after", before, after)
	}
}

// Key-Value on a bucket an admin made: put, watch a change, delete.
func TestKeyValue(t *testing.T) {
	s, js := startJetStream(t)
	kv, err := js.CreateKeyValue(&nats.KeyValueConfig{Bucket: "cfg"})
	if err != nil {
		t.Fatal(err)
	}
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	d.must("kvput cfg mode " + b64("eco"))
	if a := jsAck(t, d.event("reply ", 10*time.Second)); a.Stream != "KV_cfg" {
		t.Fatalf("put ack: %+v", a)
	}
	if e, err := kv.Get("mode"); err != nil || string(e.Value()) != "eco" {
		t.Fatalf("after put: %v, %v", e, err)
	}

	// Get is a direct get: the reply is the value. A key never set is a 404.
	d.must("kvget cfg mode 5000")
	if f := strings.Fields(d.event("reply ", 10*time.Second)); unb64(t, f[1]) != "eco" {
		t.Fatalf("kv get: %v", f)
	}
	d.must("kvget cfg nothing 5000")
	if f := strings.Fields(d.event("reply ", 10*time.Second)); len(f) < 3 || !strings.Contains(unb64(t, f[2]), " 404") {
		t.Fatalf("kv get of a missing key: %v", f)
	}

	d.must("kvwatch cfg mode")
	d.must("flush")
	if _, err := kv.Put("mode", []byte("boost")); err != nil {
		t.Fatal(err)
	}
	e := d.event("msg ", 10*time.Second)
	if f := strings.Fields(e); len(f) < 5 || f[2] != "$KV.cfg.mode" || unb64(t, f[4]) != "boost" {
		t.Fatalf("watch: %s", e)
	}

	d.must("kvdel cfg mode")
	jsAck(t, d.event("reply ", 10*time.Second))
	if _, err := kv.Get("mode"); !errors.Is(err, nats.ErrKeyNotFound) {
		t.Fatalf("after delete: %v", err)
	}

	// Keys may hold / and =, which the client's subject check refused.
	d.must("kvput cfg wifi/ssid=home " + b64("on"))
	jsAck(t, d.event("reply ", 10*time.Second))
	if e, err := kv.Get("wifi/ssid=home"); err != nil || string(e.Value()) != "on" {
		t.Fatalf("after put of wifi/ssid=home: %v, %v", e, err)
	}
	d.must("kvget cfg wifi/ssid=home 5000")
	if f := strings.Fields(d.event("reply ", 10*time.Second)); unb64(t, f[1]) != "on" {
		t.Fatalf("kv get of wifi/ssid=home: %v", f)
	}
}

// A Key-Value mirror: every key's current entry, a delete marker included,
// then each change. A delete the device never heard, because the link died
// with it on the way, arrives after the reconnect. A stopped mirror says
// nothing more, and one started after a revision gets only what came after.
func TestKeyValueMirror(t *testing.T) {
	s, js := startJetStream(t)
	kv, err := js.CreateKeyValue(&nats.KeyValueConfig{Bucket: "cfg"})
	if err != nil {
		t.Fatal(err)
	}
	put := func(key, value string) {
		t.Helper()
		if _, err := kv.Put(key, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	del := func(key string) {
		t.Helper()
		if err := kv.Delete(key); err != nil {
			t.Fatal(err)
		}
	}
	put("a", "1")
	put("b", "2")
	put("c", "3")
	del("c")

	px := startProxy(t, s)
	d := bootDevice(t)
	d.checkSockets()
	d.must(px.connectArgs())
	d.must("kvmirror cfg >")

	// want is the next entry: kv <key> <op> <b64 value or -> <revision>.
	want := func(key, op, value string) uint64 {
		t.Helper()
		e := d.event("kv ", 15*time.Second)
		f := strings.Fields(e)
		if len(f) != 5 || f[1] != key || f[2] != op ||
			(value == "" && f[3] != "-") || (value != "" && unb64(t, f[3]) != value) {
			t.Fatalf("want %s %s %q, got: %s", key, op, value, e)
		}
		rev, err := strconv.ParseUint(f[4], 10, 64)
		if err != nil {
			t.Fatalf("revision: %s", e)
		}
		return rev
	}
	want("a", "PUT", "1")
	want("b", "PUT", "2")
	if rev := want("c", "DEL", ""); rev != 4 {
		t.Fatalf("c's delete marker is revision %d, want 4", rev)
	}
	d.event("synced", 10*time.Second)

	put("a", "9")
	want("a", "PUT", "9")
	del("b")
	afterB := want("b", "DEL", "")

	// What the server sends next is held at the proxy, then the link is
	// reset: the device never gets it.
	px.hold()
	del("a")
	put("d", "4")
	time.Sleep(500 * time.Millisecond)
	px.reset()
	d.event("disconnected", 15*time.Second)
	d.event("connected", 30*time.Second)
	want("a", "DEL", "")
	want("d", "PUT", "4")
	d.event("synced", 15*time.Second)

	d.must("kvmirrorstop 0")
	put("e", "5")
	d.noEvent("kv ", 3*time.Second)

	d.must(fmt.Sprintf("kvmirror cfg > %d", afterB))
	want("a", "DEL", "")
	want("d", "PUT", "4")
	want("e", "PUT", "5")
	d.event("synced", 10*time.Second)
}

// Token authentication; a wrong token is refused.
func TestToken(t *testing.T) {
	s := startServer(t, func(o *server.Options) { o.Authorization = "s3cret" })
	d := bootDevice(t)
	d.checkSockets()
	if r := d.do(connectArgs(s, "token="+b64("wrong"))); !strings.HasPrefix(r, "@err") {
		t.Fatalf("a wrong token connected: %s", r)
	}
	d.must(connectArgs(s, "token="+b64("s3cret")))
	d.must("flush")
}

// A server given by name: the device resolves it, and TLS checks the
// certificate against that name, with no server_name set.
func TestDNSHostname(t *testing.T) {
	startDNS(t, serverName)
	p := newPKI(t)
	s := startTLSServer(t, p, false)
	peer := s.peer(t)
	d := bootDevice(t)
	d.checkSockets()

	args := []string{"connect", serverName, strconv.Itoa(s.port), "dns=" + hostFromDevice, "ca=" + b64(string(p.ca.certPEM))}
	d.must(strings.Join(args, " "))
	pubSubRequest(t, d, peer)
}

// Two servers: the device connects with one of them down, then fails over
// when the other goes down and the first comes up.
func TestFailover(t *testing.T) {
	a := startServer(t, nil)
	bPort := freePort(t)
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(a, "alt="+strconv.Itoa(bPort)))
	d.must("sub failover.test")
	d.must("flush")

	b := startServer(t, func(o *server.Options) { o.Port = bPort })
	a.stop()
	d.event("disconnected", 15*time.Second)
	d.event("connected", 45*time.Second)
	d.must("flush")
	if err := b.peer(t).Publish("failover.test", []byte("on b")); err != nil {
		t.Fatal(err)
	}
	e := d.event("msg ", 10*time.Second)
	if f := strings.Fields(e); len(f) < 5 || unb64(t, f[4]) != "on b" {
		t.Fatalf("after failover: %s", e)
	}
}

// TLS 1.2, against a server that offers nothing newer.
func TestTLS12(t *testing.T) {
	p := newPKI(t)
	s := startServer(t, func(o *server.Options) {
		p.withTLS(false)(o)
		o.TLSConfig.MaxVersion = tls.VersionTLS12
	})
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s, tlsOpts(p)...))
	d.must("flush")

	cz, err := s.srv.Connz(nil)
	if err != nil || len(cz.Conns) != 1 || cz.Conns[0].TLSVersion != "1.2" {
		t.Fatalf("connections: %+v, %v", cz, err)
	}
}

// jsErrCode is the err_code of a JetStream error ack, from a reply event, or
// 0 if the reply is not an error.
func jsErrCode(t *testing.T, e string) int {
	t.Helper()
	var r struct {
		Error *struct {
			ErrCode int `json:"err_code"`
		} `json:"error"`
	}
	f := strings.Fields(e)
	if len(f) < 2 || json.Unmarshal([]byte(unb64(t, f[1])), &r) != nil {
		t.Fatalf("not a JetStream reply: %s", e)
	}
	if r.Error == nil {
		return 0
	}
	return r.Error.ErrCode
}

// JetStream publish of binary data with a header the server checks: a
// wrong Nats-Expected-Stream is refused.
func TestJetStreamPublishHeaders(t *testing.T) {
	s, js := startJetStream(t)
	if _, err := js.AddStream(&nats.StreamConfig{Name: "EVENTS", Subjects: []string{"events.>"}, Storage: nats.MemoryStorage}); err != nil {
		t.Fatal(err)
	}
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	d.must("jshpub events.a Nats-Expected-Stream " + b64("EVENTS") + " " + b64("x\x00y"))
	if a := jsAck(t, d.event("reply ", 10*time.Second)); a.Seq != 1 {
		t.Fatalf("publish: %+v", a)
	}
	if m, err := js.GetMsg("EVENTS", 1); err != nil || string(m.Data) != "x\x00y" {
		t.Fatalf("stored: %v, %v", m, err)
	}
	d.must("jshpub events.a Nats-Expected-Stream " + b64("OTHER") + " " + b64("z"))
	if c := jsErrCode(t, d.event("reply ", 10*time.Second)); c == 0 {
		t.Fatal("a publish expecting another stream was stored")
	}
}

// Term drops a message for good; in-progress keeps one past its AckWait.
// Neither comes back.
func TestJetStreamTermAndInProgress(t *testing.T) {
	s, js := startJetStream(t)
	if _, err := js.AddStream(&nats.StreamConfig{Name: "WORK", Subjects: []string{"work.>"}, Storage: nats.MemoryStorage}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"one", "two"} {
		if _, err := js.Publish("work."+m, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := js.AddConsumer("WORK", &nats.ConsumerConfig{Durable: "dev", AckPolicy: nats.AckExplicitPolicy, AckWait: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	d.must("fetch WORK dev 2 5000")
	var acks []string
	for range 2 {
		f := strings.Fields(d.event("msg ", 10*time.Second))
		if len(f) < 5 || f[3] == "-" {
			t.Fatalf("fetched message without an ack subject: %v", f)
		}
		acks = append(acks, f[3])
	}
	d.must("term " + acks[0])
	// Hold the second for almost twice its AckWait.
	for range 8 {
		d.must("wpi " + acks[1])
		time.Sleep(700 * time.Millisecond)
	}
	d.must("fetch WORK dev 1 1000")
	if e := d.event("", 10*time.Second); !strings.HasPrefix(e, "timeout") && !strings.HasSuffix(e, " - -") {
		t.Fatalf("redelivered: %s", e)
	}
	d.must("ack " + acks[1])
	d.must("flush")

	deadline := time.Now().Add(5 * time.Second)
	for {
		ci, err := js.ConsumerInfo("WORK", "dev")
		if err == nil && ci.NumAckPending == 0 && ci.NumPending == 0 && ci.NumRedelivered == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("consumer: %+v, %v", ci, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Key-Value writes that check the key's revision first, purge, and a binary
// value.
func TestKeyValueCreateUpdatePurge(t *testing.T) {
	s, js := startJetStream(t)
	kv, err := js.CreateKeyValue(&nats.KeyValueConfig{Bucket: "cfg", History: 10})
	if err != nil {
		t.Fatal(err)
	}
	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))
	value := func(key, want string) {
		t.Helper()
		if e, err := kv.Get(key); err != nil || string(e.Value()) != want {
			t.Fatalf("%s: %v, %v; want %q", key, e, err, want)
		}
	}

	// Create takes a key nobody holds, and only that.
	d.must("kvcreate cfg owner " + b64("dev1"))
	first := jsAck(t, d.event("reply ", 10*time.Second))
	d.must("kvcreate cfg owner " + b64("dev2"))
	if c := jsErrCode(t, d.event("reply ", 10*time.Second)); c != 10071 {
		t.Fatalf("create of a held key: err_code %d", c)
	}
	value("owner", "dev1")

	// Update needs the key's last revision.
	d.must(fmt.Sprintf("kvupdate cfg owner %s %d", b64("dev3"), first.Seq+100))
	if c := jsErrCode(t, d.event("reply ", 10*time.Second)); c != 10071 {
		t.Fatalf("update at a wrong revision: err_code %d", c)
	}
	d.must(fmt.Sprintf("kvupdate cfg owner %s %d", b64("dev3"), first.Seq))
	jsAck(t, d.event("reply ", 10*time.Second))
	value("owner", "dev3")

	// A deleted key is free to create again.
	if err := kv.Delete("owner"); err != nil {
		t.Fatal(err)
	}
	d.must("kvcreate cfg owner " + b64("dev4"))
	jsAck(t, d.event("reply ", 10*time.Second))
	value("owner", "dev4")

	// Purge leaves only its own marker of the key's history.
	for _, v := range []string{"a", "b", "c"} {
		if _, err := kv.Put("log", []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	d.must("kvpurge cfg log")
	jsAck(t, d.event("reply ", 10*time.Second))
	if h, err := kv.History("log"); err != nil || len(h) != 1 || h[0].Operation() != nats.KeyValuePurge {
		t.Fatalf("history after purge: %v, %v", h, err)
	}

	// A binary value keeps its NUL.
	d.must("kvputbin cfg blob " + b64("a\x00b"))
	jsAck(t, d.event("reply ", 10*time.Second))
	value("blob", "a\x00b")
}

// An ordered consumer reads a stream in order, across several pulls and past
// one that expired. One that starts at new messages still gets those stored
// while its link was down. One can start after a sequence a previous run kept.
func TestOrderedConsume(t *testing.T) {
	s, js := startJetStream(t)
	if _, err := js.AddStream(&nats.StreamConfig{Name: "EVENTS", Subjects: []string{"events.>"}, Storage: nats.MemoryStorage}); err != nil {
		t.Fatal(err)
	}
	pub := func(subject, data string) {
		t.Helper()
		if _, err := js.Publish(subject, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	// More than two pulls' worth (NATS_ORDERED_BATCH is 64).
	for i := 1; i <= 150; i++ {
		pub(fmt.Sprintf("events.%d", i%3), fmt.Sprintf("m%d", i))
	}

	px := startProxy(t, s)
	d := bootDevice(t)
	d.checkSockets()
	d.must(px.connectArgs())

	// want is the next message: omsg <subject> <seq> <b64 data>.
	want := func(seq int, data string) {
		t.Helper()
		e := d.event("omsg ", 15*time.Second)
		if f := strings.Fields(e); len(f) != 4 || f[2] != strconv.Itoa(seq) || unb64(t, f[3]) != data {
			t.Fatalf("want %d %q, got: %s", seq, data, e)
		}
	}
	d.must("oconsume EVENTS - all")
	for i := 1; i <= 150; i++ {
		want(i, fmt.Sprintf("m%d", i))
	}
	d.event("synced", 10*time.Second)

	// Idle past a pull's expiry (5 s in the puppet): the next pull gets it.
	time.Sleep(7 * time.Second)
	pub("events.x", "late")
	want(151, "late")
	d.must("oconsumestop 0")
	pub("events.x", "unseen")
	d.noEvent("omsg ", 2*time.Second)

	// New messages only, on one subject.
	d.must("oconsume EVENTS events.1 new")
	d.event("synced", 10*time.Second)
	pub("events.2", "other")
	pub("events.1", "one")
	want(154, "one")
	px.reset()
	d.event("disconnected", 15*time.Second)
	pub("events.1", "while down")
	d.event("connected", 30*time.Second)
	want(155, "while down")
	d.must("oconsumestop 1")

	// After a kept sequence.
	d.must("oconsume EVENTS - all 152")
	want(153, "other")
	want(154, "one")
	want(155, "while down")
	d.event("synced", 10*time.Second)
}

// consume() pulls from a durable consumer without end: across several
// pulls, past one that expired, a nak's redelivery, the consumer deleted and
// made again, and a reconnect. Stopped, it gets nothing more.
func TestConsume(t *testing.T) {
	s, js := startJetStream(t)
	if _, err := js.AddStream(&nats.StreamConfig{Name: "WORK", Subjects: []string{"work.>"}, Storage: nats.MemoryStorage}); err != nil {
		t.Fatal(err)
	}
	durable := func(policy nats.DeliverPolicy) {
		t.Helper()
		if _, err := js.AddConsumer("WORK", &nats.ConsumerConfig{Durable: "dev", AckPolicy: nats.AckExplicitPolicy,
			AckWait: time.Minute, DeliverPolicy: policy}); err != nil {
			t.Fatal(err)
		}
	}
	pub := func(data string) {
		t.Helper()
		if _, err := js.Publish("work.job", []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	durable(nats.DeliverAllPolicy)
	for i := 1; i <= 30; i++ {
		pub(fmt.Sprintf("j%d", i))
	}

	px := startProxy(t, s)
	d := bootDevice(t)
	d.checkSockets()
	d.must(px.connectArgs())

	// next is the next message's data and ack subject.
	next := func() (string, string) {
		t.Helper()
		f := strings.Fields(d.event("msg ", 15*time.Second))
		if len(f) < 5 || f[3] == "-" {
			t.Fatalf("a message without an ack subject: %v", f)
		}
		return unb64(t, f[4]), f[3]
	}
	settled := func() {
		t.Helper()
		d.must("flush")
		deadline := time.Now().Add(5 * time.Second)
		for {
			ci, err := js.ConsumerInfo("WORK", "dev")
			if err == nil && ci.NumAckPending == 0 && ci.NumPending == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("consumer: %+v, %v", ci, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Batches of 8: four pulls at least.
	d.must("consume WORK dev 8")
	for i := 1; i <= 30; i++ {
		data, ack := next()
		if data != fmt.Sprintf("j%d", i) {
			t.Fatalf("got %q, want j%d", data, i)
		}
		d.must("ack " + ack)
	}
	settled()

	// Idle past a pull's expiry (5 s in the puppet); a nak comes back.
	time.Sleep(7 * time.Second)
	pub("late")
	data, ack := next()
	if data != "late" {
		t.Fatalf("after the expiry, got %q", data)
	}
	d.must("nak " + ack)
	if data, ack = next(); data != "late" {
		t.Fatalf("after a nak, got %q", data)
	}
	d.must("ack " + ack)
	settled()

	// The consumer deleted and made again: pulls find it.
	if err := js.DeleteConsumer("WORK", "dev"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	durable(nats.DeliverNewPolicy)
	pub("remade")
	if data, ack = next(); data != "remade" {
		t.Fatalf("after the consumer was made again, got %q", data)
	}
	d.must("ack " + ack)
	d.must("flush") // the ack reaches the server before the link is cut

	// A reconnect.
	px.reset()
	d.event("disconnected", 15*time.Second)
	d.event("connected", 30*time.Second)
	pub("reconnected")
	if data, ack = next(); data != "reconnected" {
		t.Fatalf("after a reconnect, got %q", data)
	}
	d.must("ack " + ack)
	settled()

	d.must("consumestop 0")
	pub("unseen")
	d.noEvent("msg ", 3*time.Second)
}

// objectData is n bytes that differ from chunk to chunk.
func objectData(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i) ^ byte(i>>8)*31 ^ seed
	}
	return b
}

// putObject stores data as name, in chunks of chunkSize bytes.
func putObject(t *testing.T, obs nats.ObjectStore, name string, data []byte, chunkSize uint32) {
	t.Helper()
	meta := &nats.ObjectMeta{Name: name, Opts: &nats.ObjectMetaOptions{ChunkSize: chunkSize}}
	if _, err := obs.Put(meta, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
}

// objDone waits for an objdone event: its result, byte count and hash.
func objDone(t *testing.T, d *device, within time.Duration) (string, int, string) {
	t.Helper()
	e := d.event("objdone ", within)
	f := strings.Fields(e)
	if len(f) != 4 {
		t.Fatalf("objdone: %s", e)
	}
	n, err := strconv.Atoi(f[2])
	if err != nil {
		t.Fatalf("objdone: %s", e)
	}
	return f[1], n, f[3]
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Object Store reads: an object in several chunks, an empty one, a link,
// what is missing or deleted, a chunk too big (refused, the link kept),
// cancelling, a reconnect mid-way (it carries on), and an object replaced
// mid-way (it ends).
func TestObjectGet(t *testing.T) {
	s, js := startJetStream(t)
	obs, err := js.CreateObjectStore(&nats.ObjectStoreConfig{Bucket: "files", Storage: nats.MemoryStorage})
	if err != nil {
		t.Fatal(err)
	}
	data := objectData(100000, 1)
	putObject(t, obs, "dir/data v1.bin", data, 16384) // 7 chunks, the last partial
	if _, err := obs.PutBytes("empty", nil); err != nil {
		t.Fatal(err)
	}
	info, err := obs.GetInfo("dir/data v1.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obs.AddLink("latest", info); err != nil {
		t.Fatal(err)
	}
	putObject(t, obs, "gone", data[:100], 16384)
	if err := obs.Delete("gone"); err != nil {
		t.Fatal(err)
	}
	putObject(t, obs, "big", objectData(70000, 2), 65536)

	px := startProxy(t, s)
	d := bootDevice(t)
	d.checkSockets()
	d.must(px.connectArgs())

	get := func(name string, opts ...string) {
		t.Helper()
		d.must(strings.Join(append([]string{"objget files", b64(name)}, opts...), " "))
	}
	want := func(result string, wantData []byte) {
		t.Helper()
		r, n, h := objDone(t, d, 60*time.Second)
		if r != result || (wantData != nil && (n != len(wantData) || h != sha256Hex(wantData))) {
			t.Fatalf("got %s %d %s; want %s %d %s", r, n, h, result, len(wantData), sha256Hex(wantData))
		}
	}

	get("dir/data v1.bin")
	if e := d.event("objinfo ", 10*time.Second); e != "objinfo 100000 7" {
		t.Fatalf("info: %s", e)
	}
	want("OK", data)
	get("empty")
	want("OK", []byte{})
	get("latest")
	want("OK", data)
	get("nothing")
	want("NOT_FOUND", nil)
	get("gone")
	want("NOT_FOUND", nil)
	d.must("objget nobucket " + b64("x"))
	want("NOT_FOUND", nil)

	// A 64 KB chunk is refused by the server, not read into a buffer.
	get("big")
	want("CHUNK_TOO_BIG", nil)
	d.must("flush")
	d.noEvent("disconnected", time.Second)

	get("dir/data v1.bin", "cancelat=2")
	want("CANCELLED", data[:32768])
	get("dir/data v1.bin", "skip=1")
	want("CANCELLED", []byte{})

	// The link is cut after the third chunk: the read carries on after it.
	large := objectData(600000, 3) // 37 chunks
	putObject(t, obs, "large", large, 16384)
	get("large")
	d.event("objchunk 3", 30*time.Second)
	px.hold()
	time.Sleep(300 * time.Millisecond)
	px.reset()
	d.event("disconnected", 15*time.Second)
	d.event("connected", 30*time.Second)
	want("OK", large)

	// Replaced after the first chunk: the old chunks are purged.
	get("large")
	d.event("objchunk 1", 30*time.Second)
	putObject(t, obs, "large", objectData(600000, 4), 16384)
	want("CHANGED", nil)
}

// A firmware update: a corrupt image is downloaded but refused by
// esp_ota_end, and the boot partition stays; the puppet's own image is
// installed into the first OTA slot.
func TestOTA(t *testing.T) {
	s, js := startJetStream(t)
	obs, err := js.CreateObjectStore(&nats.ObjectStoreConfig{Bucket: "firmware", Storage: nats.MemoryStorage})
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile("puppet/build/nats-qemu-puppet.bin")
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(image)
	bad[len(bad)/2] ^= 0xff
	putObject(t, obs, "bad.bin", bad, 16384)
	putObject(t, obs, "app.bin", image, 16384)

	d := bootDevice(t)
	d.checkSockets()
	d.must(connectArgs(s))

	d.must("ota firmware " + b64("bad.bin"))
	e := d.event("ota ", 3*time.Minute)
	if f := strings.Fields(e); len(f) != 5 || f[1] != "OK" || f[2] != "ESP_ERR_OTA_VALIDATE_FAILED" || f[4] != "factory" {
		t.Fatalf("a corrupt image: %s", e)
	}
	d.must("ota firmware " + b64("app.bin"))
	e = d.event("ota ", 3*time.Minute)
	if f := strings.Fields(e); len(f) != 5 || f[1] != "OK" || f[2] != "ESP_OK" || f[4] != "ota_0" {
		t.Fatalf("the image: %s", e)
	}
	d.must("ota firmware " + b64("missing.bin"))
	if f := strings.Fields(d.event("ota ", 30*time.Second)); len(f) != 5 || f[1] != "NOT_FOUND" || f[2] != "ESP_FAIL" {
		t.Fatalf("a missing image: %v", f)
	}
}
