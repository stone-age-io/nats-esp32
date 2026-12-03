package qemu_test

// One test per scenario in the integration test plan. Each names the issue
// its "done when" belongs to.

import (
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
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
