package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SMTPConfig describes an SMTP relay. Port defaults to 587 (submission with
// STARTTLS); set ImplicitTLS for port 465. From defaults to Username.
type SMTPConfig struct {
	Host        string
	Port        int
	Username    string
	Password    string
	From        string
	ImplicitTLS bool
	Timeout     time.Duration
}

// SMTPMailer delivers mail through an SMTP server. It uses STARTTLS when the
// server offers it and refuses to authenticate over a plaintext connection.
type SMTPMailer struct {
	Config SMTPConfig
}

// Deliver sends one plain-text message.
func (m *SMTPMailer) Deliver(ctx context.Context, e Email) error {
	cfg := m.Config
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return errors.New("auth: SMTP host is required")
	}
	port := cfg.Port
	if port == 0 {
		if cfg.ImplicitTLS {
			port = 465
		} else {
			port = 587
		}
	}
	from := strings.TrimSpace(cfg.From)
	if from == "" {
		from = cfg.Username
	}
	fromAddr, err := mail.ParseAddress(from)
	if err != nil {
		return fmt.Errorf("auth: invalid SMTP From address: %w", err)
	}
	toAddr, err := mail.ParseAddress(strings.TrimSpace(e.To))
	if err != nil {
		return fmt.Errorf("auth: invalid recipient: %w", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	conn, err := m.dial(ctx, host, port, timeout)
	if err != nil {
		return fmt.Errorf("auth: SMTP dial: %w", err)
	}
	// Bound every later read and write too, not just the dial. A relay that
	// accepts the connection and then stalls must not hold the caller forever.
	deadline := time.Now().Add(timeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return fmt.Errorf("auth: SMTP deadline: %w", err)
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("auth: SMTP handshake: %w", err)
	}
	defer func() { _ = client.Close() }()
	if !cfg.ImplicitTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return fmt.Errorf("auth: SMTP STARTTLS: %w", err)
			}
		}
	}
	if cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, host)); err != nil {
			return fmt.Errorf("auth: SMTP auth: %w", err)
		}
	}
	if err := client.Mail(fromAddr.Address); err != nil {
		return fmt.Errorf("auth: SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(toAddr.Address); err != nil {
		return fmt.Errorf("auth: SMTP RCPT TO: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("auth: SMTP DATA: %w", err)
	}
	message := buildSMTPMessage(fromAddr, toAddr, e)
	if _, err := writer.Write([]byte(message)); err != nil {
		_ = writer.Close()
		return fmt.Errorf("auth: SMTP write: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("auth: SMTP finish: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("auth: SMTP quit: %w", err)
	}
	return nil
}

func (m *SMTPMailer) dial(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}
	if m.Config.ImplicitTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		return tlsDialer.DialContext(ctx, "tcp", address)
	}
	return dialer.DialContext(ctx, "tcp", address)
}

func buildSMTPMessage(from *mail.Address, to *mail.Address, e Email) string {
	subject := strings.NewReplacer("\r", " ", "\n", " ").Replace(e.Subject)
	var b strings.Builder
	b.WriteString("From: ")
	b.WriteString(from.String())
	b.WriteString("\r\nTo: ")
	b.WriteString(to.String())
	b.WriteString("\r\nSubject: ")
	b.WriteString(mime.QEncoding.Encode("utf-8", subject))
	b.WriteString("\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(e.Body, "\r\n", "\n"), "\n", "\r\n"))
	b.WriteString("\r\n")
	return b.String()
}

// QueueMailer hands messages to a bounded in-memory queue. Deliver returns as
// soon as the message is queued; one background worker retries transient
// failures. Close drains the queue. A full queue returns an error instead of
// blocking the caller.
type QueueMailer struct {
	next     Mailer
	queue    chan Email
	timeout  time.Duration
	attempts int
	backoff  time.Duration

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup

	errMu   sync.Mutex
	lastErr error
}

// NewQueueMailer starts a queue that delivers through next. A size below one
// uses 256 messages.
func NewQueueMailer(next Mailer, size int) *QueueMailer {
	if next == nil {
		next = noopMailer{}
	}
	if size < 1 {
		size = 256
	}
	q := &QueueMailer{
		next:     next,
		queue:    make(chan Email, size),
		timeout:  30 * time.Second,
		attempts: 3,
		backoff:  100 * time.Millisecond,
	}
	q.wg.Add(1)
	go q.work()
	return q
}

// Deliver queues a message.
func (q *QueueMailer) Deliver(_ context.Context, e Email) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return errors.New("auth: mail queue is closed")
	}
	select {
	case q.queue <- e:
		return nil
	default:
		return errors.New("auth: mail queue is full")
	}
}

// Close stops accepting work, drains the queue, and waits for the worker.
func (q *QueueMailer) Close() error {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.queue)
	}
	q.mu.Unlock()
	q.wg.Wait()
	return q.LastError()
}

// LastError returns the most recent delivery failure, or nil.
func (q *QueueMailer) LastError() error {
	q.errMu.Lock()
	defer q.errMu.Unlock()
	return q.lastErr
}

func (q *QueueMailer) work() {
	defer q.wg.Done()
	for e := range q.queue {
		q.deliver(e)
	}
}

func (q *QueueMailer) deliver(e Email) {
	var err error
	for attempt := 0; attempt < q.attempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), q.timeout)
		err = q.next.Deliver(ctx, e)
		cancel()
		if err == nil {
			return
		}
		if attempt+1 < q.attempts {
			time.Sleep(q.backoff * time.Duration(attempt+1))
		}
	}
	q.errMu.Lock()
	q.lastErr = err
	q.errMu.Unlock()
}
