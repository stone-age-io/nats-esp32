package qemu_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

// From inside QEMU's user-mode network, the host is 10.0.2.2.
const hostFromDevice = "10.0.2.2"

// The name in the server certificate. The device checks it, so it connects
// with name=nats.test rather than relying on matching an IP address.
const serverName = "nats.test"

// QEMU is slow at public-key crypto, so give TLS and auth room.
const handshakeTimeout = 15 * time.Second

func TestMain(m *testing.M) {
	if os.Getenv("IDF_PATH") == "" {
		fmt.Println("skipping: run inside the ESP-IDF environment (see tests/qemu/README.md)")
		os.Exit(0)
	}
	cmd := exec.Command("idf.py", "build")
	cmd.Dir = "puppet"
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Println("building the puppet failed:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// ---------- server ----------

type testServer struct {
	srv    *server.Server
	opts   *server.Options
	port   int
	wsPort int         // the WebSocket listener, when there is one
	tls    *tls.Config // client side, for the Go peer; nil without TLS
}

// startServer runs a nats-server for one test. mod adjusts its options.
func startServer(t *testing.T, mod func(*server.Options)) *testServer {
	t.Helper()
	opts := &server.Options{
		Host:        "0.0.0.0",
		Port:        server.RANDOM_PORT,
		NoLog:       true,
		NoSigs:      true,
		AuthTimeout: handshakeTimeout.Seconds(),
		TLSTimeout:  handshakeTimeout.Seconds(),
	}
	if mod != nil {
		mod(opts)
	}
	if os.Getenv("NATS_LOG") != "" { // NoLog would win over ConfigureLogger
		opts.NoLog, opts.Trace, opts.Debug = false, true, true
	}
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NATS_LOG") != "" {
		srv.ConfigureLogger()
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats-server did not start")
	}
	t.Cleanup(srv.Shutdown)
	return &testServer{srv: srv, opts: opts, port: srv.Addr().(*net.TCPAddr).Port}
}

// reload changes the running server's options, as a config reload does.
func (s *testServer) reload(t *testing.T, mod func(*server.Options)) {
	t.Helper()
	o := s.opts.Clone()
	o.Port = s.port
	mod(o)
	if err := s.srv.ReloadOptions(o); err != nil {
		t.Fatal(err)
	}
	s.opts = o
}

// stop and start restart the server: start runs a fresh one with the same
// options on the same port, as a device sees a restart.
func (s *testServer) stop() {
	s.srv.Shutdown()
	s.srv.WaitForShutdown()
}

func (s *testServer) start(t *testing.T) {
	t.Helper()
	o := s.opts.Clone()
	o.Port = s.port
	srv, err := server.NewServer(o)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NATS_LOG") != "" {
		srv.ConfigureLogger()
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats-server did not restart")
	}
	t.Cleanup(srv.Shutdown)
	s.srv = srv
}

// peer is the Go client on the other end of the device's messages.
func (s *testServer) peer(t *testing.T, opts ...nats.Option) *nats.Conn {
	t.Helper()
	if s.tls != nil {
		opts = append(opts, nats.Secure(s.tls))
	}
	nc, err := nats.Connect(fmt.Sprintf("nats://127.0.0.1:%d", s.port), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// ---------- operator mode (JWT) ----------

// account is one account under a test operator, with the server that trusts
// them.
type account struct {
	t      *testing.T
	s      *testServer
	key    nkeys.KeyPair
	pub    string
	claims *jwt.AccountClaims
	op     nkeys.KeyPair
}

// startOperatorServer runs a server that trusts a fresh operator, with one
// account in a memory resolver.
func startOperatorServer(t *testing.T) *account {
	t.Helper()
	op, _ := nkeys.CreateOperator()
	opPub, _ := op.PublicKey()
	opJWT, err := jwt.NewOperatorClaims(opPub).Encode(op)
	if err != nil {
		t.Fatal(err)
	}
	opClaims, err := jwt.DecodeOperatorClaims(opJWT)
	if err != nil {
		t.Fatal(err)
	}
	acc, _ := nkeys.CreateAccount()
	accPub, _ := acc.PublicKey()
	ac := jwt.NewAccountClaims(accPub)
	accJWT, err := ac.Encode(op)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &server.MemAccResolver{}
	if err := resolver.Store(accPub, accJWT); err != nil {
		t.Fatal(err)
	}
	s := startServer(t, func(o *server.Options) {
		o.TrustedOperators = []*jwt.OperatorClaims{opClaims}
		o.AccountResolver = resolver
	})
	return &account{t: t, s: s, key: acc, pub: accPub, claims: ac, op: op}
}

// user makes a user in the account: its public key, JWT and .creds file.
// edit, if given, changes the claims before they are signed.
func (a *account) user(edit ...func(*jwt.UserClaims)) (pub, userJWT string, seed, creds []byte) {
	a.t.Helper()
	u, _ := nkeys.CreateUser()
	pub, _ = u.PublicKey()
	seed, _ = u.Seed()
	uc := jwt.NewUserClaims(pub)
	for _, e := range edit {
		e(uc)
	}
	userJWT, err := uc.Encode(a.key)
	if err != nil {
		a.t.Fatal(err)
	}
	creds, err = jwt.FormatUserConfig(userJWT, seed)
	if err != nil {
		a.t.Fatal(err)
	}
	return pub, userJWT, seed, creds
}

// revoke revokes a user's JWTs and pushes the account to the server.
func (a *account) revoke(userPub string) {
	a.t.Helper()
	a.claims.RevokeAt(userPub, time.Now().Add(2*time.Second))
	if _, err := a.claims.Encode(a.op); err != nil {
		a.t.Fatal(err)
	}
	acc, err := a.s.srv.LookupAccount(a.pub)
	if err != nil {
		a.t.Fatal(err)
	}
	a.s.srv.UpdateAccountClaims(acc, a.claims)
}

// ---------- certificates ----------

type keyPair struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	keyPEM  []byte
}

// ECDSA P-256: QEMU does RSA very slowly.
func newCert(t *testing.T, tmpl *x509.Certificate, parent *keyPair) *keyPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl.SerialNumber = serial
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return &keyPair{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

type pki struct {
	ca, server, client *keyPair
}

func newPKI(t *testing.T) *pki {
	ca := newCert(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "nats-esp32 test CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil)
	return &pki{
		ca: ca,
		server: newCert(t, &x509.Certificate{
			Subject:     pkix.Name{CommonName: serverName},
			DNSNames:    []string{serverName},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, ca),
		client: newCert(t, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "device"},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, ca),
	}
}

func (p *pki) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.ca.cert)
	return pool
}

// withTLS turns on TLS for a server, and client certificates if verify.
func (p *pki) withTLS(verify bool) func(*server.Options) {
	return func(o *server.Options) {
		pair, err := tls.X509KeyPair(p.server.certPEM, p.server.keyPEM)
		if err != nil {
			panic(err)
		}
		o.TLS = true
		o.TLSVerify = verify
		o.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{pair},
			ClientCAs:    p.pool(),
			MinVersion:   tls.VersionTLS12,
		}
		if verify {
			o.TLSConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
}

// startTLSServer is startServer with TLS, and a Go peer that trusts it.
func startTLSServer(t *testing.T, p *pki, verify bool) *testServer {
	s := startServer(t, p.withTLS(verify))
	s.tls = &tls.Config{RootCAs: p.pool(), ServerName: serverName}
	if verify {
		pair, _ := tls.X509KeyPair(p.client.certPEM, p.client.keyPEM)
		s.tls.Certificates = []tls.Certificate{pair}
	}
	return s
}

// startWSServer is startServer with a WebSocket listener too: plain, or
// with p, TLS (wss). The Go peer uses the plain TCP port.
func startWSServer(t *testing.T, p *pki) *testServer {
	t.Helper()
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	wsPort := l.Addr().(*net.TCPAddr).Port
	l.Close()
	s := startServer(t, func(o *server.Options) {
		o.Websocket.Host = "0.0.0.0"
		o.Websocket.Port = wsPort
		if p == nil {
			o.Websocket.NoTLS = true
			return
		}
		pair, err := tls.X509KeyPair(p.server.certPEM, p.server.keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		o.Websocket.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	})
	s.wsPort = wsPort
	return s
}

// freePort is a TCP port nothing listens on, for a server started later.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// ---------- DNS ----------

// startDNS answers A queries for one name with the host as the device sees
// it, and nothing else. The device reaches it at hostFromDevice:53, which is
// why it needs port 53, and so root (the CI container is root).
func startDNS(t *testing.T, name string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		t.Skipf("DNS scenario needs UDP port 53 (root): %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	ip := net.ParseIP(hostFromDevice).To4()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := dnsAnswer(buf[:n], name, ip); r != nil {
				_, _ = pc.WriteTo(r, addr)
			}
		}
	}()
}

// dnsAnswer is the response to one query: the address for an A query for
// name, otherwise no answer (NXDOMAIN for another name).
func dnsAnswer(q []byte, name string, ip net.IP) []byte {
	if len(q) < 12 {
		return nil
	}
	var labels []string
	i := 12
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if i+1+l > len(q) {
			return nil
		}
		labels = append(labels, string(q[i+1:i+1+l]))
		i += 1 + l
	}
	if i+5 > len(q) {
		return nil
	}
	qtype := int(q[i+1])<<8 | int(q[i+2])
	question := q[12 : i+5]
	r := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
	switch {
	case !strings.EqualFold(strings.Join(labels, "."), name):
		r[3] |= 3 // NXDOMAIN
	case qtype == 1:
		r[7] = 1
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		r = append(r, ip...)
	}
	return r
}

// ---------- device ----------

type device struct {
	t       *testing.T
	stdin   io.Writer
	replies chan string // @ready, @ok, @err
	events  chan string // @event ...

	mu         sync.Mutex
	transcript []string
	repeats    int
}

// bootDevice starts the puppet in QEMU and waits until its network is up.
// It is stopped when the test ends; if the test failed, its serial output is
// printed.
func bootDevice(t *testing.T) *device {
	t.Helper()
	cmd := exec.Command("idf.py", "qemu", "--qemu-extra-args=-no-reboot")
	cmd.Dir = "puppet"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	d := &device{
		t:       t,
		stdin:   stdin,
		replies: make(chan string, 16),
		events:  make(chan string, 256),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r")
			d.record(line)
			switch {
			case strings.HasPrefix(line, "@event "):
				d.events <- strings.TrimPrefix(line, "@event ")
			case strings.HasPrefix(line, "@"):
				d.replies <- line
			}
		}
	}()

	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		<-done
		if t.Failed() {
			d.mu.Lock()
			defer d.mu.Unlock()
			lines := d.transcript
			if len(lines) > 300 {
				lines = lines[len(lines)-300:]
			}
			t.Logf("device serial output (last %d lines):\n%s", len(lines), strings.Join(lines, "\n"))
		}
	})

	if got := d.reply(90 * time.Second); got != "@ready" {
		t.Fatalf("device did not boot: %q", got)
	}
	return d
}

// record keeps a line of serial output for the failure report, collapsing
// runs of the same log line (timestamps aside) into one with a count.
func (d *device) record(line string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := len(d.transcript)
	if n > 0 && withoutTimestamp(d.transcript[n-1]) == withoutTimestamp(line) {
		d.repeats++
		return
	}
	if d.repeats > 0 {
		d.transcript = append(d.transcript, fmt.Sprintf("        [previous line repeated %d more times]", d.repeats))
		d.repeats = 0
	}
	d.transcript = append(d.transcript, line)
}

// withoutTimestamp drops the "E (12345) " prefix of an ESP-IDF log line.
func withoutTimestamp(line string) string {
	if len(line) > 3 && line[1] == 0x20 && line[2] == 0x28 {
		if i := strings.Index(line, ") "); i > 0 {
			return line[:1] + line[i+1:]
		}
	}
	return line
}

func (d *device) reply(within time.Duration) string {
	select {
	case r := <-d.replies:
		return r
	case <-time.After(within):
		return "(no reply within " + within.String() + ")"
	}
}

// do sends one command line and returns its reply (@ok ... or @err ...).
func (d *device) do(line string) string {
	d.t.Helper()
	if _, err := io.WriteString(d.stdin, line+"\n"); err != nil {
		d.t.Fatal(err)
	}
	return d.reply(2 * handshakeTimeout)
}

// must is do, failing the test unless the reply is @ok.
func (d *device) must(line string) string {
	d.t.Helper()
	r := d.do(line)
	if !strings.HasPrefix(r, "@ok") {
		d.t.Fatalf("%s: %s", strings.SplitN(line, " ", 2)[0], r)
	}
	return strings.TrimSpace(strings.TrimPrefix(r, "@ok"))
}

// event waits for the next event starting with prefix, skipping others.
// "connected" is skipped unless asked for: every connect produces one.
func (d *device) event(prefix string, within time.Duration) string {
	d.t.Helper()
	deadline := time.After(within)
	for {
		select {
		case e := <-d.events:
			if e == "connected" && prefix != "connected" {
				continue
			}
			if strings.HasPrefix(e, prefix) {
				return e
			}
		case <-deadline:
			d.t.Fatalf("no %q event within %s", prefix, within)
		}
	}
}

// noEvent fails if an event starting with prefix arrives within the window.
func (d *device) noEvent(prefix string, within time.Duration) {
	d.t.Helper()
	deadline := time.After(within)
	for {
		select {
		case e := <-d.events:
			if strings.HasPrefix(e, prefix) {
				d.t.Fatalf("unexpected event: %s", e)
			}
		case <-deadline:
			return
		}
	}
}

// sockets returns the device's count of open lwIP sockets.
func (d *device) sockets() int {
	d.t.Helper()
	for _, f := range strings.Fields(d.must("stat")) {
		if v, ok := strings.CutPrefix(f, "sockets="); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	d.t.Fatal("stat: no sockets field")
	return 0
}

// checkSockets makes the test fail if the device ends it with more sockets
// open than it started with (see issue 1.2). Call it right after boot.
func (d *device) checkSockets() {
	before := d.sockets()
	d.t.Cleanup(func() {
		if d.t.Failed() {
			return
		}
		d.do("disconnect")
		if after := d.sockets(); after != before {
			d.t.Errorf("sockets open: %d at start, %d at end", before, after)
		}
	})
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func unb64(t *testing.T, s string) string {
	t.Helper()
	if s == "-" {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("bad base64 %q: %v", s, err)
	}
	return string(b)
}

// connectArgs is the device's connect command for a server.
func connectArgs(s *testServer, opts ...string) string {
	return strings.Join(append([]string{"connect", hostFromDevice, strconv.Itoa(s.port)}, opts...), " ")
}

// wsConnectArgs is connectArgs over WebSocket.
func wsConnectArgs(s *testServer, opts ...string) string {
	return strings.Join(append([]string{"connect", hostFromDevice, strconv.Itoa(s.wsPort), "ws=1"}, opts...), " ")
}

func tlsOpts(p *pki) []string {
	return []string{"ca=" + b64(string(p.ca.certPEM)), "name=" + serverName}
}

func mtlsOpts(p *pki) []string {
	return append(tlsOpts(p), "cert="+b64(string(p.client.certPEM)), "key="+b64(string(p.client.keyPEM)))
}
