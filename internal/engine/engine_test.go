package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hadi/ssl-cert-monitor/internal/checker"
	"github.com/hadi/ssl-cert-monitor/internal/config"
	"github.com/hadi/ssl-cert-monitor/internal/notifier"
	"github.com/hadi/ssl-cert-monitor/internal/state"
)

// fakeNotifier records the notifications it receives
type fakeNotifier struct {
	sent []notifier.Notification
	err  error
}

func (f *fakeNotifier) Name() string { return "fake" }

func (f *fakeNotifier) Send(ctx context.Context, n notifier.Notification) error {
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, n)
	return nil
}

func newTestEngine(t *testing.T, reminderDays []int, n notifier.Notifier) (*Engine, *bytes.Buffer) {
	t.Helper()

	stateManager, err := state.NewManager(filepath.Join(t.TempDir(), "state.json"), 24)
	if err != nil {
		t.Fatalf("failed to create state manager: %v", err)
	}

	logs := &bytes.Buffer{}
	cfg := config.DefaultConfig()
	cfg.ReminderDays = reminderDays

	engine := &Engine{
		config:   cfg,
		checker:  checker.NewChecker(),
		notifier: notifier.NewManager(n),
		state:    stateManager,
		logger:   slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	return engine, logs
}

func TestCheckThresholdsNotifiesOnlyTightestThreshold(t *testing.T) {
	fake := &fakeNotifier{}
	engine, _ := newTestEngine(t, []int{30, 14, 7, 1}, fake)

	domain := config.DomainConfig{Host: "example.com", Port: 443, Name: "Example"}
	result := config.CheckResult{
		Domain:        domain,
		Success:       true,
		State:         config.CertStateOK,
		DaysRemaining: 3,
		Expiry:        time.Now().Add(72 * time.Hour),
	}

	if got := engine.checkThresholds(domain, result); got != 1 {
		t.Fatalf("expected 1 notification, got %d", got)
	}
	if len(fake.sent) != 1 {
		t.Fatalf("expected 1 notification to be sent, got %d", len(fake.sent))
	}
	if fake.sent[0].Threshold != 7 {
		t.Errorf("expected the tightest threshold 7, got %d", fake.sent[0].Threshold)
	}
	if fake.sent[0].DaysRemaining != 3 {
		t.Errorf("expected 3 days remaining, got %v", fake.sent[0].DaysRemaining)
	}
}

func TestCheckThresholdsNoNotificationWhenFarFromExpiry(t *testing.T) {
	fake := &fakeNotifier{}
	engine, _ := newTestEngine(t, []int{30, 14, 7, 1}, fake)

	domain := config.DomainConfig{Host: "example.com", Port: 443}
	result := config.CheckResult{
		Domain:        domain,
		Success:       true,
		State:         config.CertStateOK,
		DaysRemaining: 45,
		Expiry:        time.Now().Add(45 * 24 * time.Hour),
	}

	if got := engine.checkThresholds(domain, result); got != 0 {
		t.Fatalf("expected no notification, got %d", got)
	}
	if len(fake.sent) != 0 {
		t.Fatalf("expected no notification to be sent, got %d", len(fake.sent))
	}
}

// TestCheckThresholdsExpiredSendsUrgentNotification is the regression test for
// the reported bug: an expired certificate was never alerted on, because the
// check failed before its expiry could be read.
func TestCheckThresholdsExpiredSendsUrgentNotification(t *testing.T) {
	fake := &fakeNotifier{}
	engine, logs := newTestEngine(t, []int{30, 14, 7, 1}, fake)

	domain := config.DomainConfig{Host: "expired.example.com", Port: 443, Name: "SeeSharp Domain"}
	result := config.CheckResult{
		Domain:        domain,
		Success:       true,
		State:         config.CertStateExpired,
		DaysRemaining: -5.4,
		Expiry:        time.Date(2026, 7, 16, 22, 57, 14, 0, time.UTC),
	}

	if got := engine.checkThresholds(domain, result); got != 1 {
		t.Fatalf("expected 1 notification, got %d", got)
	}
	if len(fake.sent) != 1 {
		t.Fatalf("expected 1 notification to be sent, got %d", len(fake.sent))
	}
	if fake.sent[0].Threshold != expiredThreshold {
		t.Errorf("expected the expired state key %d, got %d", expiredThreshold, fake.sent[0].Threshold)
	}
	if fake.sent[0].DaysRemaining != -5.4 {
		t.Errorf("expected -5.4 days remaining, got %v", fake.sent[0].DaysRemaining)
	}
	if !strings.Contains(logs.String(), "Certificate has expired!") {
		t.Errorf("expected an expired certificate log line, got: %s", logs)
	}
}

func TestCheckThresholdsNotYetValidSendsUrgentNotification(t *testing.T) {
	fake := &fakeNotifier{}
	engine, _ := newTestEngine(t, []int{30, 14, 7, 1}, fake)

	domain := config.DomainConfig{Host: "future.example.com", Port: 443}
	result := config.CheckResult{
		Domain:        domain,
		Success:       true,
		State:         config.CertStateNotYetValid,
		DaysRemaining: 2,
		Expiry:        time.Now().Add(2 * 24 * time.Hour),
	}

	if got := engine.checkThresholds(domain, result); got != 1 {
		t.Fatalf("expected 1 notification, got %d", got)
	}
	if len(fake.sent) != 1 {
		t.Fatalf("expected 1 notification to be sent, got %d", len(fake.sent))
	}
	if fake.sent[0].Threshold != expiredThreshold {
		t.Errorf("expected the state key %d, got %d", expiredThreshold, fake.sent[0].Threshold)
	}
}

func TestCheckThresholdsExpiredRespectsCooldown(t *testing.T) {
	fake := &fakeNotifier{}
	engine, _ := newTestEngine(t, []int{30, 14, 7, 1}, fake)

	domain := config.DomainConfig{Host: "expired.example.com", Port: 443}
	result := config.CheckResult{
		Domain:        domain,
		Success:       true,
		State:         config.CertStateExpired,
		DaysRemaining: -1,
		Expiry:        time.Now().Add(-24 * time.Hour),
	}

	if got := engine.checkThresholds(domain, result); got != 1 {
		t.Fatalf("expected 1 notification on the first run, got %d", got)
	}
	if got := engine.checkThresholds(domain, result); got != 0 {
		t.Fatalf("expected the cooldown to suppress the second notification, got %d", got)
	}
	if len(fake.sent) != 1 {
		t.Errorf("expected 1 notification in total, got %d", len(fake.sent))
	}
}

func TestCheckThresholdsDoesNotMarkSentOnFailure(t *testing.T) {
	fake := &fakeNotifier{err: errors.New("webhook unavailable")}
	engine, _ := newTestEngine(t, []int{30, 14, 7, 1}, fake)

	domain := config.DomainConfig{Host: "example.com", Port: 443}
	result := config.CheckResult{
		Domain:        domain,
		Success:       true,
		State:         config.CertStateOK,
		DaysRemaining: 3,
		Expiry:        time.Now().Add(72 * time.Hour),
	}

	if got := engine.checkThresholds(domain, result); got != 0 {
		t.Fatalf("expected no notification to be counted, got %d", got)
	}

	// The failed send must not start a cooldown, so the next run retries.
	fake.err = nil
	if got := engine.checkThresholds(domain, result); got != 1 {
		t.Fatalf("expected the retry to notify, got %d", got)
	}
	if len(fake.sent) != 1 {
		t.Errorf("expected 1 successful notification, got %d", len(fake.sent))
	}
}

func TestTightestThreshold(t *testing.T) {
	tests := []struct {
		name        string
		thresholds  []int
		days        float64
		want        int
		wantReached bool
	}{
		{name: "no thresholds configured", thresholds: nil, days: 3, want: 0, wantReached: false},
		{name: "far from expiry", thresholds: []int{30, 14, 7, 1}, days: 45, want: 0, wantReached: false},
		{name: "just over the widest", thresholds: []int{30, 14, 7, 1}, days: 30.1, want: 0, wantReached: false},
		{name: "widest reached", thresholds: []int{30, 14, 7, 1}, days: 29.9, want: 30, wantReached: true},
		{name: "tightest reached", thresholds: []int{30, 14, 7, 1}, days: 3, want: 7, wantReached: true},
		{name: "on the threshold", thresholds: []int{30, 14, 7, 1}, days: 1, want: 1, wantReached: true},
		{name: "expired", thresholds: []int{30, 14, 7, 1}, days: -2, want: 1, wantReached: true},
		{name: "unsorted thresholds", thresholds: []int{7, 30, 14}, days: 10, want: 14, wantReached: true},
		{name: "zero days", thresholds: []int{30}, days: 0, want: 30, wantReached: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reached := tightestThreshold(tc.thresholds, tc.days)
			if reached != tc.wantReached {
				t.Fatalf("expected reached=%v, got %v", tc.wantReached, reached)
			}
			if got != tc.want {
				t.Errorf("expected threshold %d, got %d", tc.want, got)
			}
		})
	}
}

// TestRunAlertsOnExpiredCertificate exercises the whole path: an expired
// certificate presented by a real TLS endpoint ends up as a notification
// instead of a check error.
func TestRunAlertsOnExpiredCertificate(t *testing.T) {
	host, port := startExpiredTLSServer(t)

	fake := &fakeNotifier{}
	engine, logs := newTestEngine(t, []int{30, 14, 7, 1}, fake)
	engine.config.Domains = []config.DomainConfig{
		{
			Host:               host,
			Port:               port,
			Name:               "SeeSharp Domain",
			InsecureSkipVerify: true,
		},
	}

	if err := engine.Run(context.Background()); err != nil {
		t.Fatalf("expected Run to succeed, got: %v", err)
	}

	if len(fake.sent) != 1 {
		t.Fatalf("expected 1 notification, got %d (logs: %s)", len(fake.sent), logs)
	}
	if fake.sent[0].Threshold != expiredThreshold {
		t.Errorf("expected the expired state key %d, got %d", expiredThreshold, fake.sent[0].Threshold)
	}
	if fake.sent[0].DaysRemaining >= 0 {
		t.Errorf("expected negative days remaining, got %v", fake.sent[0].DaysRemaining)
	}
	if !strings.Contains(logs.String(), "Certificate has expired!") {
		t.Errorf("expected an expired certificate log line, got: %s", logs)
	}
	if strings.Contains(logs.String(), "Failed to check domain") {
		t.Errorf("an expired certificate must not be reported as a failed check, got: %s", logs)
	}
}

func TestRunReportsUnreachableDomainAsError(t *testing.T) {
	fake := &fakeNotifier{}
	engine, logs := newTestEngine(t, []int{30, 14, 7, 1}, fake)
	engine.config.Domains = []config.DomainConfig{
		{Host: "127.0.0.1", Port: freePort(t), Name: "Unreachable"},
	}

	if err := engine.Run(context.Background()); err != nil {
		t.Fatalf("expected Run to succeed, got: %v", err)
	}

	if len(fake.sent) != 0 {
		t.Fatalf("expected no notification, got %d", len(fake.sent))
	}
	if !strings.Contains(logs.String(), "Failed to check domain") {
		t.Errorf("expected a failed check log line, got: %s", logs)
	}
}

func TestVerifyAllReportsExpiredChain(t *testing.T) {
	host, port := startExpiredTLSServer(t)

	fake := &fakeNotifier{}
	engine, logs := newTestEngine(t, []int{30, 14, 7, 1}, fake)
	engine.config.Domains = []config.DomainConfig{{Host: host, Port: port, Name: "Expired"}}

	if err := engine.VerifyAll(); err != nil {
		t.Fatalf("expected VerifyAll to succeed, got: %v", err)
	}
	if !strings.Contains(logs.String(), "Certificate verification failed") {
		t.Errorf("expected a verification failure log line, got: %s", logs)
	}
}

// startExpiredTLSServer serves a self-signed certificate whose validity window
// has already passed
func startExpiredTLSServer(t *testing.T) (string, int) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "expired.example.com"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"expired.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	go func() {
		for {
			conn, err := tlsListener.Accept()
			if err != nil {
				return
			}
			go func() {
				// The client only needs the peer certificates; complete the
				// handshake if it can, then hang up.
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}()
		}
	}()

	t.Cleanup(func() { _ = listener.Close() })

	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func freePort(t *testing.T) int {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to find a free port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()

	return port
}
