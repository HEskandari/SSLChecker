package checker

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"time"

	"github.com/hadi/ssl-cert-monitor/internal/config"
)

// dialTimeout bounds the TCP connection and the TLS handshake
const dialTimeout = 10 * time.Second

// systemCertPool is the pool of trusted roots used to verify chains. It is a
// variable so tests can supply their own roots instead of the system ones.
var systemCertPool = x509.SystemCertPool

// Checker performs SSL certificate checks
type Checker struct{}

// NewChecker creates a new Checker instance
func NewChecker() *Checker {
	return &Checker{}
}

// CheckDomain connects to the domain and reports its certificate state.
//
// The certificate is always read, even when it is expired, not yet valid or
// otherwise fails verification. The handshake runs with verification disabled
// and the chain is verified separately afterwards: otherwise an expired
// certificate would abort the handshake and its expiry date would be lost.
func (c *Checker) CheckDomain(domain config.DomainConfig) config.CheckResult {
	result := config.CheckResult{
		Domain: domain,
	}

	certs, err := fetchCertificates(domain)
	if err != nil {
		result.Success = false
		result.Error = err
		return result
	}

	// Use the leaf certificate (first in chain)
	leaf := certs[0]
	result.Success = true
	result.NotBefore = leaf.NotBefore
	result.Expiry = leaf.NotAfter
	result.DaysRemaining = daysRemaining(leaf.NotAfter)
	result.State = expiryState(leaf, time.Now())

	if domain.InsecureSkipVerify {
		result.VerifySkipped = true
		return result
	}

	if err := verifyChain(leaf, certs[1:], domain.Host); err != nil {
		result.VerifyError = err
		// A leaf outside its validity window is the actionable fact; a chain
		// error is often just a consequence of it, so it does not overwrite it.
		if result.State == config.CertStateOK {
			result.State = classifyVerifyError(err, time.Now())
		}
	}

	return result
}

// VerifyCertificateChain fetches the certificate chain for a domain and verifies it.
//
// It verifies even when the domain is configured with insecure_skip_verify, as
// verification is the whole point of this call.
func (c *Checker) VerifyCertificateChain(domain config.DomainConfig) error {
	certs, err := fetchCertificates(domain)
	if err != nil {
		return err
	}

	if err := verifyChain(certs[0], certs[1:], domain.Host); err != nil {
		return fmt.Errorf("certificate verification failed: %w", err)
	}

	return nil
}

// fetchCertificates dials the domain and returns the chain it presents.
//
// Verification is deliberately disabled for the handshake: an expired,
// self-signed or hostname-mismatched certificate would otherwise fail the
// handshake and hide the certificate we are here to inspect.
func fetchCertificates(domain config.DomainConfig) ([]*x509.Certificate, error) {
	address := net.JoinHostPort(domain.Host, strconv.Itoa(domain.Port))

	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: dialTimeout},
		"tcp",
		address,
		&tls.Config{
			InsecureSkipVerify: true,
			ServerName:         domain.Host,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates presented")
	}

	return certs, nil
}

// verifyChain verifies leaf against the system roots, using the rest of the
// presented chain as intermediates
func verifyChain(leaf *x509.Certificate, intermediates []*x509.Certificate, host string) error {
	roots, err := systemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}

	// Roots belong in Roots, not here: only the presented intermediates go in
	// the intermediates pool.
	pool := x509.NewCertPool()
	for _, cert := range intermediates {
		pool.AddCert(cert)
	}

	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: pool,
	}); err != nil {
		return err
	}

	return nil
}

// daysRemaining returns the time left until expiry in days, rounded to a tenth
// so logs and notifications stay readable
func daysRemaining(notAfter time.Time) float64 {
	return math.Round(time.Until(notAfter).Hours()/24*10) / 10
}

// expiryState reports whether the certificate's own validity window has passed
// or has not started yet, independent of chain verification
func expiryState(cert *x509.Certificate, now time.Time) config.CertState {
	switch {
	case now.After(cert.NotAfter):
		return config.CertStateExpired
	case now.Before(cert.NotBefore):
		return config.CertStateNotYetValid
	default:
		return config.CertStateOK
	}
}

// classifyVerifyError maps a chain verification failure to a certificate state
func classifyVerifyError(err error, now time.Time) config.CertState {
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		if invalid.Reason == x509.Expired {
			// Go reports both "expired" and "not yet valid" with x509.Expired
			if !invalid.Cert.NotBefore.IsZero() && now.Before(invalid.Cert.NotBefore) {
				return config.CertStateNotYetValid
			}
			return config.CertStateExpired
		}
		return config.CertStateVerifyFailed
	}

	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return config.CertStateHostnameMismatch
	}

	var authorityErr x509.UnknownAuthorityError
	if errors.As(err, &authorityErr) {
		return config.CertStateUntrusted
	}

	return config.CertStateVerifyFailed
}
