package engine

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/hadi/ssl-cert-monitor/internal/checker"
	"github.com/hadi/ssl-cert-monitor/internal/config"
	"github.com/hadi/ssl-cert-monitor/internal/notifier"
	"github.com/hadi/ssl-cert-monitor/internal/state"
)

// Engine orchestrates the certificate checking and notification process
type Engine struct {
	config   *config.Config
	checker  *checker.Checker
	notifier *notifier.Manager
	state    *state.Manager
	logger   *slog.Logger
}

// NewEngine creates a new engine instance
func NewEngine(cfg *config.Config, logger *slog.Logger) (*Engine, error) {
	// Create state manager
	stateManager, err := state.NewManager(cfg.State.File, cfg.State.CooldownHours)
	if err != nil {
		return nil, fmt.Errorf("failed to create state manager: %w", err)
	}

	// Create notifier manager
	notifierManager, err := notifier.BuildNotifiers(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to build notifiers: %w", err)
	}

	return &Engine{
		config:   cfg,
		checker:  checker.NewChecker(),
		notifier: notifierManager,
		state:    stateManager,
		logger:   logger,
	}, nil
}

// Run executes the certificate checking and notification process
func (e *Engine) Run(ctx context.Context) error {
	e.logger.Info("Starting SSL certificate monitoring", "domains", len(e.config.Domains))

	var totalChecked, totalErrors, totalNotifications int

	for _, domain := range e.config.Domains {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		domainName := domainLabel(domain)

		e.logger.Debug("Checking domain", "domain", domainName, "host", domain.Host, "port", domain.Port)
		result := e.checker.CheckDomain(domain)
		totalChecked++

		// Only a transport failure leaves us without a certificate. An expired
		// or untrusted certificate still arrives here with its expiry date, and
		// is alerted on rather than counted as a check error.
		if !result.Success {
			e.logger.Warn("Failed to check domain", "domain", domainName, "error", result.Error)
			totalErrors++
			continue
		}

		e.logCheckResult(domainName, result)

		// Check thresholds and send notifications
		notificationsSent := e.checkThresholds(domain, result)
		totalNotifications += notificationsSent
	}

	e.logger.Info("Monitoring completed",
		"domains_checked", totalChecked,
		"errors", totalErrors,
		"notifications_sent", totalNotifications,
	)

	return nil
}

// logCheckResult logs the outcome of a certificate check
func (e *Engine) logCheckResult(domainName string, result config.CheckResult) {
	attrs := []any{
		"domain", domainName,
		"days_remaining", result.DaysRemaining,
		"expiry", result.Expiry.Format("2006-01-02"),
		"state", result.State,
	}

	if result.VerifyError != nil {
		attrs = append(attrs, "verify_error", result.VerifyError)
	}

	switch {
	case result.State == config.CertStateExpired || result.State == config.CertStateNotYetValid:
		e.logger.Error("Certificate is not currently valid", attrs...)
	case result.VerifyError != nil:
		e.logger.Warn("Certificate verification failed", attrs...)
	default:
		e.logger.Info("Certificate check successful", attrs...)
	}
}

// expiredThreshold is the state key used for notifications about certificates
// that are already expired or not yet valid. Real thresholds are positive day
// counts, so 0 cannot clash with them.
const expiredThreshold = 0

// checkThresholds evaluates certificate expiry against configured thresholds
func (e *Engine) checkThresholds(domain config.DomainConfig, result config.CheckResult) int {
	domainName := domainLabel(domain)

	// A certificate outside its validity window is the most urgent case and is
	// reported under its own state key, so the per-threshold cooldowns never
	// mask the expired alert.
	if result.State == config.CertStateExpired || result.State == config.CertStateNotYetValid {
		e.logger.Error("Certificate has expired!",
			"domain", domainName,
			"days_remaining", result.DaysRemaining,
			"expiry", result.Expiry.Format("2006-01-02"),
			"state", result.State,
		)

		if e.notify(domain, result, expiredThreshold) {
			return 1
		}
		return 0
	}

	// Only the tightest threshold reached is notified: with thresholds
	// [30 14 7 1], a certificate with 3 days left would otherwise send three
	// notifications in a single run.
	threshold, reached := tightestThreshold(e.config.ReminderDays, result.DaysRemaining)
	if !reached {
		return 0
	}

	if e.notify(domain, result, threshold) {
		return 1
	}
	return 0
}

// tightestThreshold returns the smallest configured threshold that
// daysRemaining has reached
func tightestThreshold(thresholds []int, daysRemaining float64) (int, bool) {
	tightest := 0
	reached := false

	for _, threshold := range thresholds {
		if threshold <= 0 || daysRemaining > float64(threshold) {
			continue
		}
		if !reached || threshold < tightest {
			tightest = threshold
			reached = true
		}
	}

	return tightest, reached
}

// notify sends one notification for the given threshold, respecting the
// cooldown recorded in the state file
func (e *Engine) notify(domain config.DomainConfig, result config.CheckResult, threshold int) bool {
	domainName := domainLabel(domain)

	if !e.state.ShouldSend(domain.Host, threshold) {
		lastSent, _ := e.state.GetLastSent(domain.Host, threshold)
		e.logger.Debug("Skipping notification due to cooldown",
			"domain", domainName,
			"threshold", threshold,
			"last_sent", lastSent.Format(time.RFC3339),
		)
		return false
	}

	e.logger.Info("Sending notification",
		"domain", domainName,
		"days_remaining", result.DaysRemaining,
		"threshold", threshold,
		"state", result.State,
	)

	notification := notifier.Notification{
		Domain:        domain,
		DaysRemaining: result.DaysRemaining,
		Expiry:        result.Expiry,
		Threshold:     threshold,
	}

	if err := e.notifier.Send(context.Background(), notification); err != nil {
		e.logger.Error("Failed to send notification",
			"domain", domainName,
			"threshold", threshold,
			"error", err,
		)
		return false
	}

	// Mark as sent in state
	if err := e.state.MarkSent(domain.Host, threshold); err != nil {
		e.logger.Error("Failed to update state",
			"domain", domainName,
			"error", err,
		)
		return false
	}

	return true
}

// domainLabel returns the display name configured for a domain, falling back to
// its host
func domainLabel(domain config.DomainConfig) string {
	if domain.Name != "" {
		return domain.Name
	}
	return domain.Host
}

// VerifyAll attempts to verify certificate chains for all domains
func (e *Engine) VerifyAll() error {
	e.logger.Info("Verifying certificate chains")

	for _, domain := range e.config.Domains {
		domainName := domainLabel(domain)

		e.logger.Debug("Verifying domain", "domain", domainName)
		if err := e.checker.VerifyCertificateChain(domain); err != nil {
			e.logger.Warn("Certificate verification failed",
				"domain", domainName,
				"error", err,
			)
		} else {
			e.logger.Info("Certificate verification successful", "domain", domainName)
		}
	}

	return nil
}
