package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// capturedMail is what the in-process relay received for one message.
type capturedMail struct {
	From    string
	To      []string
	Headers map[string]string
	Body    string
	Authed  bool // AUTH PLAIN was accepted on this connection
}

// testServer is a minimal in-process SMTP relay: 220 greeting, EHLO 250,
// STARTTLS 220 when a certificate is set, AUTH PLAIN 235, MAIL/RCPT 250,
// DATA 354 with dot-stuffing on receive, QUIT 221. It records what arrives so
// the tests can assert on the wire.
type testServer struct {
	user, pass string
	cert       *tls.Certificate // non-nil: STARTTLS is offered; implicit: wraps at once
	implicit   bool
	failAuth   bool

	mu   sync.Mutex
	got  []capturedMail
	auth bool // AUTH PLAIN reached the server at all
}

func (s *testServer) start(t *testing.T) (addr string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.handle(conn)
		}
	}()
	return l.Addr().String()
}

func (s *testServer) mails() []capturedMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]capturedMail(nil), s.got...)
}

func (s *testServer) sawAuth() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth
}

func (s *testServer) handle(conn net.Conn) {
	defer conn.Close()
	if s.implicit {
		if s.cert == nil {
			return
		}
		tconn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*s.cert}})
		if err := tconn.Handshake(); err != nil {
			return
		}
		conn = tconn
	}
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	send := func(line string) {
		_, _ = w.WriteString(line + "\r\n")
		_ = w.Flush()
	}
	var mail capturedMail
	var inData bool
	var headerDone bool
	authed := false
	send("220 relay.test ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if inData {
			if line == "." {
				inData = false
				send("250 queued")
				s.mu.Lock()
				s.got = append(s.got, mail)
				s.mu.Unlock()
				mail = capturedMail{}
				headerDone = false
				continue
			}
			// One leading dot is the escape, per RFC 5321; remove it again.
			if v, ok := strings.CutPrefix(line, "."); ok {
				line = v
			}
			if !headerDone {
				if line == "" { // headers end, the body starts
					headerDone = true
					continue
				}
				if mail.Headers == nil {
					mail.Headers = map[string]string{}
				}
				if name, value, ok := strings.Cut(line, ": "); ok {
					mail.Headers[name] = value
				}
				continue
			}
			mail.Body += line + "\n"
			continue
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			if s.cert != nil && !s.implicit {
				send("250-relay.test")
				send("250-STARTTLS")
				send("250 AUTH PLAIN")
			} else {
				send("250-relay.test")
				send("250 AUTH PLAIN")
			}
		case upper == "STARTTLS":
			if s.cert == nil || s.implicit {
				send("502 STARTTLS not available")
				continue
			}
			send("220 go ahead")
			tconn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*s.cert}})
			if err := tconn.Handshake(); err != nil {
				return
			}
			conn = tconn
			r = bufio.NewReader(conn)
			w = bufio.NewWriter(conn)
			// send still writes through the new writer: the closure reads the
			// variable each call.
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			s.mu.Lock()
			s.auth = true
			s.mu.Unlock()
			payload := strings.TrimSpace(strings.TrimPrefix(line, "AUTH PLAIN "))
			raw, derr := base64.StdEncoding.DecodeString(payload)
			if derr != nil {
				send("501 cannot decode")
				continue
			}
			parts := strings.Split(string(raw), "\x00")
			if len(parts) != 3 || parts[1] != s.user || parts[2] != s.pass || s.failAuth {
				send("535 5.7.8 authentication credentials rejected")
				continue
			}
			authed = true
			mail.Authed = true
			send("235 ok")
		case upper == "NOOP":
			send("250 ok")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			mail.From = strings.Trim(strings.TrimPrefix(line, "MAIL FROM:"), "<> ")
			send("250 ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			mail.To = append(mail.To, strings.Trim(strings.TrimPrefix(line, "RCPT TO:"), "<> "))
			send("250 ok")
		case upper == "DATA":
			send("354 end with a lone dot")
			inData = true
		case upper == "QUIT":
			send("221 bye")
			_ = authed
			return
		default:
			send("500 unknown command")
		}
	}
}

// selfCert makes one self-signed certificate for localhost and the pool that
// verifies it, the way a private relay's operator would install it.
func selfCert(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// testEmail builds a client for the in-process relay. The host is still a name
// (localhost), and the dial hook reaches the loopback listener directly, so the
// host-name rule stays tested.
func testEmail(t *testing.T, addr string, tlsMode string, rootCAs *x509.CertPool, username, password string) *Email {
	t.Helper()
	_, portS, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEmail("localhost", port, username, password, "broker@example.com", "owner@example.com", tlsMode)
	if err != nil {
		t.Fatal(err)
	}
	e.dialer = func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	e.rootCAs = rootCAs
	return e
}

func TestFromEmailConfig(t *testing.T) {
	if n, err := FromEmailConfig("", "", 0, "", "", "", "", ""); err != nil || n != nil {
		t.Fatalf("empty config: %v %v", n, err)
	}
	partial := []struct {
		host                 string
		port                 int
		user, pass, from, to string
	}{
		{"smtp.example.com", 0, "", "", "", ""},
		{"", 465, "", "", "", ""},
		{"smtp.example.com", 465, "u", "", "", ""},
		{"smtp.example.com", 465, "", "pw", "", ""},
		{"smtp.example.com", 465, "", "", "a@b", ""},
		{"smtp.example.com", 465, "", "", "", "a@b"},
	}
	for _, c := range partial {
		_, err := FromEmailConfig("", c.host, c.port, c.user, c.pass, c.from, c.to, "")
		if err == nil {
			t.Errorf("partial config %+v accepted", c)
			continue
		}
		// A one-sided auth credential is its own error; a missing required field is named.
		if (c.user == "") != (c.pass == "") {
			if !strings.Contains(err.Error(), "username and password together") {
				t.Errorf("partial config %+v: %v", c, err)
			}
			continue
		}
		if !strings.Contains(err.Error(), "leave all of them empty") {
			t.Errorf("partial config %+v: %v", c, err)
		}
		if !strings.Contains(err.Error(), "missing") {
			t.Errorf("error does not name what is missing: %v", err)
		}
	}
	// username and password are an optional pair for relays that ask for auth.
	n, err := FromEmailConfig("", "smtp.example.com", 465, "", "", "a@b", "a@b,c@d", "none")
	if err != nil || n == nil || n.Host != "smtp.example.com" || n.Port != 465 {
		t.Fatalf("passwordless relay rejected: %v %v", n, err)
	}
	n, err = FromEmailConfig("", "smtp.example.com", 465, "u", "pw", "a@b", "a@b,c@d", "none")
	if err != nil || n == nil || n.Host != "smtp.example.com" || n.Port != 465 {
		t.Fatalf("full config: %v %v", n, err)
	}
}

func TestNewEmailRefusesBadHost(t *testing.T) {
	bad := []string{
		"https://smtp.example.com", // scheme
		"smtp.example.com:465",     // port in the host
		"smtp.example.com/mail",    // path
		"user:pw@smtp.example.com", // credentials
		"127.0.0.1",                // IP literal
		"::1",                      // IPv6 literal
		"",                         // empty
		"-bad.example.com",         // label starts with a hyphen
	}
	for _, h := range bad {
		if _, err := NewEmail(h, 465, "", "", "a@b", "a@b", "none"); err == nil {
			t.Errorf("host %q accepted", h)
		}
	}
	for _, h := range []string{"smtp.example.com", "localhost", "relay.internal"} {
		if _, err := NewEmail(h, 465, "", "", "a@b", "a@b", "none"); err != nil {
			t.Errorf("host %q rejected: %v", h, err)
		}
	}
	if _, err := NewEmail("smtp.example.com", 0, "", "", "a@b", "a@b", "none"); err == nil {
		t.Error("port 0 accepted")
	}
	if _, err := NewEmail("smtp.example.com", 465, "", "", "a@b", "a@b", "ssl"); err == nil {
		t.Error("unknown tls mode accepted")
	}
	if _, err := NewEmail("smtp.example.com", 465, "", "", "not an address", "a@b", "none"); err == nil {
		t.Error("bad from accepted")
	}
	if _, err := NewEmail("smtp.example.com", 465, "", "", "a@b", "a@b, nope", "none"); err == nil {
		t.Error("bad recipient accepted")
	}
}

// TestSendHeaders checks the exact header set, the Q-encoded subject, the appended
// click link, and that a title carrying CRLF cannot inject a header.
func TestSendHeaders(t *testing.T) {
	var srv testServer
	addr := srv.start(t)
	e := testEmail(t, addr, "none", nil, "", "")
	title := "Approve: item\r\nBcc: thief@example.com"
	body := "claude wants the password field.\r\nReason: line one\r\n.line two\r\n"
	if err := e.Send(context.Background(), Message{Title: title, Body: body, Click: "http://100.64.0.1:8787/a/tok"}); err != nil {
		t.Fatal(err)
	}
	mails := srv.mails()
	if len(mails) != 1 {
		t.Fatalf("got %d messages", len(mails))
	}
	m := mails[0]
	if m.From != "broker@example.com" {
		t.Fatalf("envelope from %q", m.From)
	}
	if len(m.To) != 1 || m.To[0] != "owner@example.com" {
		t.Fatalf("envelope to %v", m.To)
	}
	h := m.Headers
	for _, name := range []string{"From", "To", "Subject", "Date", "MIME-Version", "Content-Type", "Content-Transfer-Encoding"} {
		if h[name] == "" {
			t.Fatalf("header %s missing: %v", name, h)
		}
	}
	if !strings.Contains(h["Subject"], "=?utf-8?q?") {
		t.Fatalf("subject is not Q-encoded: %q", h["Subject"])
	}
	// A CRLF in the title must not add a header: the Q-encoded subject is the
	// seventh and last header, and there is no Bcc.
	want := map[string]bool{"From": true, "To": true, "Subject": true, "Date": true,
		"MIME-Version": true, "Content-Type": true, "Content-Transfer-Encoding": true}
	if len(h) != len(want) {
		t.Fatalf("CRLF in the title injected a header: %v", headerLines(m))
	}
	for name := range h {
		if !want[name] {
			t.Fatalf("CRLF in the title injected a header: %v", headerLines(m))
		}
	}
	if !strings.Contains(h["Subject"], "=0D=0A") {
		t.Fatalf("subject did not encode the line break: %q", h["Subject"])
	}
	if h["MIME-Version"] != "1.0" || h["Content-Type"] != "text/plain; charset=utf-8" || h["Content-Transfer-Encoding"] != "8bit" {
		t.Fatalf("wrong MIME headers: %v", h)
	}
	if !strings.Contains(m.Body, "Open the approval page:\nhttp://100.64.0.1:8787/a/tok") {
		t.Fatalf("click link not appended: %q", m.Body)
	}
	if !strings.Contains(m.Body, ".line two") {
		t.Fatalf("dot line lost: %q", m.Body)
	}
}

// headerLines flattens one message's raw headers for inspection.
func headerLines(m capturedMail) []string {
	var out []string
	for k, v := range m.Headers {
		out = append(out, k+": "+v)
	}
	return out
}

func TestSendContextDeadline(t *testing.T) {
	// A relay that accepts and then never answers: the budget, not the server,
	// ends the send.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); select {} }(conn)
		}
	}()
	e := testEmail(t, l.Addr().String(), "none", nil, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := e.Send(ctx, Message{Body: "x"}); err == nil {
		t.Fatal("a silent relay did not time out")
	}
}

func TestImplicitTLS(t *testing.T) {
	cert, pool := selfCert(t)
	var srv testServer
	srv.cert, srv.implicit = cert, true
	addr := srv.start(t)
	e := testEmail(t, addr, "tls", pool, "", "")
	if err := e.Send(context.Background(), Message{Title: "t", Body: "b"}); err != nil {
		t.Fatalf("send over implicit TLS: %v", err)
	}
	// Without the relay's certificate the TLS handshake must fail: plaintext is
	// never a fallback for an implicit-TLS relay.
	ePlain := testEmail(t, addr, "tls", nil, "", "")
	if err := ePlain.Send(context.Background(), Message{Body: "x"}); err == nil {
		t.Fatal("unverified implicit TLS accepted")
	}
}

func TestStartTLSRequired(t *testing.T) {
	cert, pool := selfCert(t)
	var withTLS testServer
	withTLS.cert = cert
	addr := withTLS.start(t)
	e := testEmail(t, addr, "", pool, "", "") // auto, port != 465: STARTTLS mandatory
	if err := e.Send(context.Background(), Message{Title: "t", Body: "b"}); err != nil {
		t.Fatalf("send over STARTTLS: %v", err)
	}
	// A relay that does not offer STARTTLS is refused in auto and starttls modes.
	var plain testServer
	addr2 := plain.start(t)
	for _, mode := range []string{"", "starttls"} {
		e := testEmail(t, addr2, mode, nil, "", "")
		if err := e.Send(context.Background(), Message{Body: "x"}); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
			t.Fatalf("mode %q: no STARTTLS not refused: %v", mode, err)
		}
	}
	// The explicit plaintext mode still reaches the same relay.
	e = testEmail(t, addr2, "none", nil, "", "")
	if err := e.Send(context.Background(), Message{Body: "lan relay"}); err != nil {
		t.Fatalf("explicit none: %v", err)
	}
}

func TestAuthPlain(t *testing.T) {
	var srv testServer
	srv.user, srv.pass = "broker", "secret"
	addr := srv.start(t)
	e := testEmail(t, addr, "none", nil, "broker", "secret")
	if err := e.Send(context.Background(), Message{Title: "t", Body: "b"}); err != nil {
		t.Fatal(err)
	}
	if !srv.sawAuth() {
		t.Fatal("AUTH PLAIN was not sent")
	}
	for _, m := range srv.mails() {
		if !m.Authed {
			t.Fatal("message delivered without accepted auth")
		}
	}
	// A relay that refuses the credentials: the error names the relay.
	srv2 := testServer{user: "broker", pass: "secret", failAuth: true}
	addr2 := srv2.start(t)
	e2 := testEmail(t, addr2, "none", nil, "broker", "wrong")
	err := e2.Send(context.Background(), Message{Body: "x"})
	if err == nil || !strings.Contains(err.Error(), "535") {
		t.Fatalf("auth failure not surfaced: %v", err)
	}
	// Probe fails the same way.
	if err := e2.Probe(context.Background()); err == nil {
		t.Fatal("probe accepted rejected credentials")
	}
	// No username means no AUTH and a normal delivery.
	var noAuth testServer
	addr3 := noAuth.start(t)
	e3 := testEmail(t, addr3, "none", nil, "", "")
	if err := e3.Send(context.Background(), Message{Body: "b"}); err != nil {
		t.Fatal(err)
	}
	if noAuth.sawAuth() {
		t.Fatal("AUTH sent without a username")
	}
}

func TestProbe(t *testing.T) {
	var srv testServer
	srv.user, srv.pass = "broker", "secret"
	addr := srv.start(t)
	e := testEmail(t, addr, "none", nil, "broker", "secret")
	if err := e.Probe(context.Background()); err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(srv.mails()) != 0 {
		t.Fatal("the probe sent a message")
	}
	// A relay that is not listening: the error names the relay.
	bad, err := NewEmail("localhost", 1, "", "", "a@b", "a@b", "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Probe(context.Background()); err == nil || !strings.Contains(err.Error(), "localhost:1") {
		t.Fatalf("probe of a dead relay: %v", err)
	}
	// A cancelled context is honoured.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.Send(ctx, Message{Body: "x"}); err == nil {
		t.Fatal("a cancelled context still sent")
	}
}

func TestNewResendEmail(t *testing.T) {
	if _, err := NewResendEmail("", "a@b", "a@b", ""); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := NewResendEmail("key", "not-an-address", "a@b", ""); err == nil {
		t.Fatal("bad from accepted")
	}
	if _, err := NewResendEmail("key", "a@b", "a@b", "ftp://x"); err == nil {
		t.Fatal("bad api url accepted")
	}
	n, err := NewResendEmail("key", " a@b ", "a@b,c@d", "https://relay.example/send")
	if err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if n.Mode != modeResend || n.APIURL != "https://relay.example/send" {
		t.Fatalf("mode/url: %+v", n)
	}
	n, _ = NewResendEmail("key", "a@b", "a@b", "")
	if n.APIURL != defaultResendAPIURL {
		t.Fatalf("default api url: %q", n.APIURL)
	}
}

func TestResendSend(t *testing.T) {
	var got struct {
		From    string   `json:"from"`
		To      []string `json:"to"`
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/emails" || r.Method != http.MethodPost {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer key-123" {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		fmt.Fprint(w, `{"id":"abc"}`)
	}))
	defer srv.Close()
	n, err := NewResendEmail("key-123", "broker@example.com", "a@b , c@d", srv.URL+"/emails")
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	msg := Message{Title: "Approve: item / field", Body: "line one", Click: "http://x/approve"}
	if err := n.Send(context.Background(), msg); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got.From != "broker@example.com" || len(got.To) != 2 || got.To[0] != "a@b" || got.To[1] != "c@d" {
		t.Fatalf("envelope: %+v", got)
	}
	if got.Subject != "Approve: item / field" {
		t.Fatalf("subject %q", got.Subject)
	}
	want := "line one\n\nOpen the approval page:\nhttp://x/approve"
	if got.Text != want {
		t.Fatalf("text %q, want %q", got.Text, want)
	}
}

func TestResendSendError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"name":"validation_error"}`)
	}))
	defer srv.Close()
	n, _ := NewResendEmail("key", "a@b", "a@b", srv.URL)
	err := n.Send(context.Background(), Message{Title: "t"})
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "validation_error") {
		t.Fatalf("error %v", err)
	}
}

func TestFromEmailConfigResend(t *testing.T) {
	if n, err := FromEmailConfig("resend", "", 0, "", "", "", "", ""); err != nil || n != nil {
		t.Fatalf("empty resend config: %v %v", n, err)
	}
	_, err := FromEmailConfig("resend", "", 0, "", "", "a@b", "a@b", "")
	if err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("missing key error: %v", err)
	}
	n, err := FromEmailConfig("resend", "", 0, "", "key", "a@b", "a@b,c@d", "")
	if err != nil || n == nil || n.Mode != modeResend || n.Host != "" {
		t.Fatalf("resend config: %v %v", n, err)
	}
}

func TestResendProbe(t *testing.T) {
	// http endpoint: a plain TCP dial must succeed against the test server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	n, _ := NewResendEmail("key", "a@b", "a@b", srv.URL)
	if err := n.Probe(context.Background()); err != nil {
		t.Fatalf("probe http: %v", err)
	}
}
