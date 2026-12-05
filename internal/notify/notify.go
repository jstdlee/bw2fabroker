// Package notify sends approval notifications as email through one SMTP relay.
// The relay must be named by host (never an IP literal, never a URL), the whole
// exchange is capped at 30 seconds, and the message never carries a secret value.
package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/mail"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// TLS modes. "" is automatic: implicit TLS on port 465, mandatory STARTTLS on any
// other port. "none" is plaintext and only allowed when written explicitly; it is
// the LAN-relay escape hatch.
const (
	tlsImplicit = "tls"
	tlsStart    = "starttls"
	tlsNone     = "none"
)

// Message is one email. Title is the subject, Body the plain-text body, and Click
// an optional approval link appended to the body. A message never carries a
// secret value; the callers guarantee that and this type keeps it that way.
type Message struct {
	Title string // email subject
	Body  string // plain-text body
	Click string // optional approval link, appended to the body
}

// Notifier sends a message.
type Notifier interface {
	Send(ctx context.Context, m Message) error
}

// Email sends approval mail through one SMTP relay.
//   - Host is a DNS name: no scheme, no port, no path, no credentials, and no IP
//     literal. An approval link points at the broker, so a relay is always a name.
//   - Port is required, 1-65535.
//   - Username empty means no authentication; otherwise AUTH PLAIN is sent.
//   - From and every comma-separated entry of To parse as a mail address.
//   - TLSMode is "", "tls", "starttls", or "none" (see the constants above).
//
// dialer and rootCAs stand in for the in-process SMTP server in tests; production
// code leaves both nil and gets a plain dialer and standard verification.
type Email struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	To       string
	TLSMode  string

	dialer  func(ctx context.Context, addr string) (net.Conn, error)
	rootCAs *x509.CertPool
}

// NewEmail builds the relay client and validates every setting before any
// connection is made. A setting that fails the rules above is an error here,
// not a surprise at the first approval.
func NewEmail(host string, port int, username, password, from, to, tlsMode string) (*Email, error) {
	host = strings.TrimSpace(host)
	if !validEmailHost(host) {
		return nil, errors.New("email host must be a host name, without scheme, port, path, or credentials; an IP literal is refused")
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("email port must be between 1 and 65535")
	}
	switch tlsMode {
	case "", tlsImplicit, tlsStart, tlsNone:
	default:
		return nil, fmt.Errorf("email tls_mode must be tls, starttls, or none; got %q", tlsMode)
	}
	if _, err := mail.ParseAddress(strings.TrimSpace(from)); err != nil {
		return nil, fmt.Errorf("email from: %w", err)
	}
	for _, a := range strings.Split(to, ",") {
		if _, err := mail.ParseAddress(strings.TrimSpace(a)); err != nil {
			return nil, fmt.Errorf("email to %q: %w", strings.TrimSpace(a), err)
		}
	}
	return &Email{Host: host, Port: port, Username: username, Password: password, From: strings.TrimSpace(from), To: to, TLSMode: tlsMode}, nil
}

// validEmailHost reports whether host is a DNS name with no scheme, port, path,
// or credentials. An IP literal is refused: a relay is addressed by name, and a
// name keeps TLS verification possible.
func validEmailHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /\\:@") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// FromEmailConfig is NewEmail for a deployment where notifications are optional.
// Every required setting empty returns a nil client: the broker runs, and approval
// links go to the log and the admin panel. Host, port, from, and to are required
// together; username and password are an optional pair for relays that ask for
// auth — one without the other is an error, and a partly filled required set is
// an error naming what is missing rather than a silent downgrade. The caller must
// not put this nil *Email into a Notifier interface.
func FromEmailConfig(host string, port int, username, password, from, to, tlsMode string) (*Email, error) {
	have := map[string]bool{}
	if strings.TrimSpace(host) != "" {
		have["host"] = true
	}
	if port != 0 {
		have["port"] = true
	}
	hasUser := strings.TrimSpace(username) != ""
	hasPass := strings.TrimSpace(password) != ""
	if hasUser {
		have["username"] = true
	}
	if hasPass {
		have["password"] = true
	}
	if strings.TrimSpace(from) != "" {
		have["from"] = true
	}
	if strings.TrimSpace(to) != "" {
		have["to"] = true
	}
	switch {
	case len(have) == 0:
		return nil, nil
	case hasUser != hasPass:
		return nil, errors.New("email auth needs username and password together; leave both empty for a relay without authentication")
	case have["host"] && have["port"] && have["from"] && have["to"]:
		return NewEmail(host, port, username, password, from, to, tlsMode)
	default:
		var missing []string
		for _, name := range []string{"host", "port", "from", "to"} {
			if !have[name] {
				missing = append(missing, name)
			}
		}
		return nil, fmt.Errorf("email needs host, port, from, and to together; missing %s; leave all of them empty to run without notifications", strings.Join(missing, ", "))
	}
}

// effectiveTLS resolves TLSMode to one of the three concrete modes.
func (e *Email) effectiveTLS() string {
	switch e.TLSMode {
	case tlsImplicit, tlsStart, tlsNone:
		return e.TLSMode
	default:
		if e.Port == 465 {
			return tlsImplicit
		}
		return tlsStart
	}
}

// budget caps the whole exchange at 30 seconds unless the caller set a tighter
// deadline. Cancellation is honoured through the connection deadlines.
func (e *Email) budget(ctx context.Context) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= 30*time.Second {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, 30*time.Second)
}

// tlsConf is the client TLS configuration. The relay is verified by its host name.
func (e *Email) tlsConf() *tls.Config {
	return &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12, RootCAs: e.rootCAs}
}

// connect dials the relay and returns the conversation. Implicit TLS wraps the
// connection before any byte is sent; the other modes dial plain and upgrade later.
func (e *Email) connect(ctx context.Context) (c *textproto.Conn, raw net.Conn, err error) {
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	dial := e.dialer
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
		}
	}
	switch e.effectiveTLS() {
	case tlsImplicit:
		raw, err = tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, e.tlsConf())
	default:
		raw, err = dial(ctx, addr)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("email relay %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	return textproto.NewConn(raw), raw, nil
}

// cmd sends one SMTP command and reads the reply. A reply outside the expected
// code comes back as an error carrying the relay's own text.
func cmd(c *textproto.Conn, expect int, format string, args ...any) (string, error) {
	id, err := c.Cmd(format, args...)
	if err != nil {
		return "", err
	}
	c.StartResponse(id)
	defer c.EndResponse(id)
	_, reply, err := c.ReadResponse(expect)
	if err != nil {
		if te, ok := err.(*textproto.Error); ok {
			return "", errors.New(strings.ReplaceAll(te.Error(), "\n", " / "))
		}
		return "", err
	}
	return reply, nil
}

// readReply reads one reply inside a response bracket the caller owns. It is how
// the end-of-DATA reply is read after the dot writer closed the payload.
func readReply(c *textproto.Conn, expect int) error {
	_, _, err := c.ReadResponse(expect)
	if err != nil {
		if te, ok := err.(*textproto.Error); ok {
			return errors.New(strings.ReplaceAll(te.Error(), "\n", " / "))
		}
		return err
	}
	return nil
}

// ehlo says hello and, in the starttls mode, upgrades the connection first. The
// upgrade is mandatory: a relay that does not offer STARTTLS is not used.
func ehlo(c *textproto.Conn, raw net.Conn, addr string, mode string, conf *tls.Config) (*textproto.Conn, error) {
	fail := func(step string, err error) error {
		return fmt.Errorf("email relay %s: %s: %w", addr, step, err)
	}
	if _, _, err := c.ReadResponse(220); err != nil { // the greeting belongs to no command
		return nil, fail("greeting", err)
	}
	if _, err := cmd(c, 250, "EHLO bw2fabroker"); err != nil {
		return nil, fail("EHLO", err)
	}
	if mode != tlsStart {
		return c, nil
	}
	reply, err := cmd(c, 220, "STARTTLS")
	if err != nil {
		return nil, fail("STARTTLS", err)
	}
	_ = reply
	tconn := tls.Client(raw, conf)
	if err := tconn.HandshakeContext(context.Background()); err != nil {
		return nil, fail("STARTTLS handshake", err)
	}
	up := textproto.NewConn(tconn)
	if _, err := cmd(up, 250, "EHLO bw2fabroker"); err != nil {
		return nil, fail("EHLO after STARTTLS", err)
	}
	return up, nil
}

// auth sends AUTH PLAIN over the conversation itself, so the explicit plaintext
// mode still works for LAN relays. A relay that refuses the credentials is an
// error naming the relay.
func auth(c *textproto.Conn, addr, username, password string) error {
	payload := base64.StdEncoding.EncodeToString([]byte("\x00" + username + "\x00" + password))
	if _, err := cmd(c, 235, "AUTH PLAIN %s", payload); err != nil {
		return fmt.Errorf("email relay %s: %w", addr, err)
	}
	return nil
}

// Send delivers one message: MAIL FROM, one RCPT TO per recipient, DATA with the
// headers and the body, then QUIT. Any step the relay answers with a 4xx or 5xx
// is an error carrying the relay's reply text.
func (e *Email) Send(ctx context.Context, m Message) error {
	ctx, cancel := e.budget(ctx)
	defer cancel()
	c, raw, err := e.connect(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	defer raw.Close()
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	fail := func(step string, err error) error {
		return fmt.Errorf("email relay %s: %s: %w", addr, step, err)
	}
	up, err := ehlo(c, raw, addr, e.effectiveTLS(), e.tlsConf())
	if err != nil {
		return err
	}
	if e.Username != "" {
		if err := auth(up, addr, e.Username, e.Password); err != nil {
			return err
		}
	}
	fromAddr, err := mail.ParseAddress(strings.TrimSpace(e.From))
	if err != nil {
		return fmt.Errorf("email from: %w", err)
	}
	if _, err := cmd(up, 250, "MAIL FROM:<%s>", fromAddr.Address); err != nil {
		return fail("MAIL FROM", err)
	}
	for _, a := range strings.Split(e.To, ",") {
		rcpt, err := mail.ParseAddress(strings.TrimSpace(a))
		if err != nil {
			return fmt.Errorf("email to %q: %w", strings.TrimSpace(a), err)
		}
		if _, err := cmd(up, 250, "RCPT TO:<%s>", rcpt.Address); err != nil {
			return fail("RCPT TO", err)
		}
	}
	// The DATA exchange is one bracket: the 354 go-ahead, the payload through the
	// dot writer, and the final reply all belong to the same command id.
	id, err := up.Cmd("DATA")
	if err != nil {
		return fail("DATA", err)
	}
	up.StartResponse(id)
	err = func() error {
		if _, _, err := up.ReadResponse(354); err != nil {
			return fail("DATA", err)
		}
		if err := e.writeMessage(up.DotWriter(), m); err != nil {
			return fail("message body", err)
		}
		if err := readReply(up, 250); err != nil { // the dot writer ended the data
			return fail("end of DATA", err)
		}
		return nil
	}()
	up.EndResponse(id)
	if err != nil {
		return err
	}
	_, _ = cmd(up, 221, "QUIT")
	return nil
}

// writeMessage writes the headers and the body into the relay's data stream. The
// dot writer escapes the body, so a body line starting with a dot cannot end the
// message early. Every header value is checked for line breaks: a value that
// carries CR or LF would inject headers, so it is refused instead.
func (e *Email) writeMessage(w io.WriteCloser, m Message) error {
	headers := []struct{ name, value string }{
		{"From", e.From},
		{"To", e.To},
		{"Subject", mime.QEncoding.Encode("utf-8", m.Title)},
		{"Date", time.Now().Format(time.RFC1123Z)},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "8bit"},
	}
	for _, h := range headers {
		if strings.ContainsAny(h.value, "\r\n") {
			return fmt.Errorf("%s header would inject a line break", h.name)
		}
		if _, err := fmt.Fprintf(w, "%s: %s\r\n", h.name, h.value); err != nil {
			return err
		}
	}
	body := m.Body
	if m.Click != "" {
		body += "\n\nOpen the approval page:\n" + m.Click
	}
	if _, err := fmt.Fprint(w, "\r\n"+crlf(body)); err != nil {
		return err
	}
	return w.Close()
}

// crlf normalizes text to CRLF line endings, so the DATA payload is valid SMTP.
func crlf(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// Probe dials the relay, says hello, upgrades TLS when the mode asks for it,
// authenticates when a username is set, and quits. It never sends a message.
func (e *Email) Probe(ctx context.Context) error {
	ctx, cancel := e.budget(ctx)
	defer cancel()
	c, raw, err := e.connect(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	defer raw.Close()
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	up, err := ehlo(c, raw, addr, e.effectiveTLS(), e.tlsConf())
	if err != nil {
		return err
	}
	if e.Username != "" {
		if err := auth(up, addr, e.Username, e.Password); err != nil {
			return err
		}
	}
	if _, err := cmd(up, 250, "NOOP"); err != nil {
		return fmt.Errorf("email relay %s: NOOP: %w", addr, err)
	}
	_, _ = cmd(up, 221, "QUIT")
	return nil
}
