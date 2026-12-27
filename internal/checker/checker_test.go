package checker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hadi/ssl-cert-monitor/internal/config"
)

func TestCheckDomainValidCertificate(t *testing.T) {
	ca, caKey := newCA(t)
	trustRoots(t, ca)

	leafKey := newKey(t)
	tmpl := leafTemplate(time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf := sign(t, tmpl, ca, &leafKey.PublicKey, caKey)

	host, port := startTLSServer(t, serverCert(leaf, leafKey))

	result := NewChecker().CheckDomain(config.DomainConfig{Host: host, Port: port})

	if !result.Success {
		t.Fatalf("expected a successful check, got error: %v", result.Error)
	}
	if result.Error != nil {
		t.Errorf("expected no transport error, got: %v", result.Error)
	}
	if result.State != config.CertStateOK {
		t.Errorf("expected state %q, got %q (verify error: %v)", config.CertStateOK, result.State, result.VerifyError)
	}
	if result.VerifyError != nil {
		t.Errorf("expected the chain to verify, got: %v", result.VerifyError)
	}
	if result.VerifySkipped {
		t.Error("expected verification to run")
	}
	if !result.Expiry.Equal(leaf.NotAfter) {
		t.Errorf("expected expiry %v, got %v", leaf.NotAfter, result.Expiry)
	}
	if !result.NotBefore.Equal(leaf.NotBefore) {
		t.Errorf("expected NotBefore %v, got %v", leaf.NotBefore, result.NotBefore)
	}
	if result.DaysRemaining < 89.9 || result.DaysRemaining > 90.1 {
		t.Errorf("expected about 90 days remaining, got %v", result.DaysRemaining)
	}
}

// TestCheckDomainExpiredCertificateIsReportedNotFailed is the regression test
// for the reported bug: an expired certificate used to fail the TLS handshake,
// so the check errored out and the expiry date was never reported.
func TestCheckDomainExpiredCertificateIsReportedNotFailed(t *testing.T) {
	ca, caKey := newCA(t)
	trustRoots(t, ca)

	leafKey := newKey(t)
	tmpl := leafTemplate(time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf := sign(t, tmpl, ca, &leafKey.PublicKey, caKey)

	host, port := startTLSServer(t, serverCert(leaf, leafKey))

	result := NewChecker().CheckDomain(config.DomainConfig{Host: host, Port: port})

	if !result.Success {
		t.Fatalf("an expired certificate must still be read, got error: %v", result.Error)
	}
	if result.State != config.CertStateExpired {
		t.Errorf("expected state %q, got %q", config.CertStateExpired, result.State)
	}
	if !result.Expiry.Equal(leaf.NotAfter) {
		t.Errorf("expected expiry %v, got %v", leaf.NotAfter, result.Expiry)
	}
	if result.DaysRemaining >= 0 {
		t.Errorf("expected a negative days remaining, got %v", result.DaysRemaining)
	}
	if result.DaysRemaining < -1.1 || result.DaysRemaining > -0.9 {
		t.Errorf("expected about -1 day remaining, got %v", result.DaysRemaining)
	}
	// The chain verification still flags the expiry, but only as data.
	if result.VerifyError == nil {
		t.Fatal("expected the verification error to be recorded")
	}
	if !strings.Contains(result.VerifyError.Error(), "expired") {
		t.Errorf("expected an expiry verification error, got: %v", result.VerifyError)
	}
}

func TestCheckDomainExpiredWithInsecureSkipVerify(t *testing.T) {
	leafKey := newKey(t)
	tmpl := leafTemplate(time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf := sign(t, tmpl, tmpl, &leafKey.PublicKey, leafKey) // self-signed on purpose

	host, port := startTLSServer(t, serverCert(leaf, leafKey))

	result := NewChecker().CheckDomain(config.DomainConfig{
		Host:               host,
		Port:               port,
		InsecureSkipVerify: true,
	})

	if !result.Success {
		t.Fatalf("expected a successful check, got error: %v", result.Error)
	}
	if result.State != config.CertStateExpired {
		t.Errorf("expected state %q, got %q", config.CertStateExpired, result.State)
	}
	if !result.VerifySkipped {
		t.Error("expected verification to be skipped")
	}
	if result.VerifyError != nil {
		t.Errorf("expected no verification error when skipped, got: %v", result.VerifyError)
	}
}

func TestCheckDomainSelfSignedCertificateIsUntrusted(t *testing.T) {
	leafKey := newKey(t)
	tmpl := leafTemplate(time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf := sign(t, tmpl, tmpl, &leafKey.PublicKey, leafKey)

	host, port := startTLSServer(t, serverCert(leaf, leafKey))

	result := NewChecker().CheckDomain(config.DomainConfig{Host: host, Port: port})

	if !result.Success {
		t.Fatalf("expected a successful check, got error: %v", result.Error)
	}
	if result.State != config.CertStateUntrusted {
		t.Errorf("expected state %q, got %q", config.CertStateUntrusted, result.State)
	}
	if result.VerifyError == nil {
		t.Fatal("expected a verification error")
	}
	var unknownAuthority x509.UnknownAuthorityError
	if !errors.As(result.VerifyError, &unknownAuthority) {
		t.Errorf("expected an UnknownAuthorityError, got: %v", result.VerifyError)
	}
	if result.DaysRemaining < 29.9 || result.DaysRemaining > 30.1 {
		t.Errorf("expected about 30 days remaining, got %v", result.DaysRemaining)
	}
}

func TestCheckDomainHostnameMismatch(t *testing.T) {
	ca, caKey := newCA(t)
	trustRoots(t, ca)

	leafKey := newKey(t)
	tmpl := leafTemplate(time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	tmpl.DNSNames = []string{"example.com"} // not the loopback address we dial
	leaf := sign(t, tmpl, ca, &leafKey.PublicKey, caKey)

	host, port := startTLSServer(t, serverCert(leaf, leafKey))

	result := NewChecker().CheckDomain(config.DomainConfig{Host: host, Port: port})

	if !result.Success {
		t.Fatalf("expected a successful check, got error: %v", result.Error)
	}
	if result.State != config.CertStateHostnameMismatch {
		t.Errorf("expected state %q, got %q", config.CertStateHostnameMismatch, result.State)
	}
	var hostnameErr x509.HostnameError
	if !errors.As(result.VerifyError, &hostnameErr) {
		t.Errorf("expected a HostnameError, got: %v", result.VerifyError)
	}
}

func TestCheckDomainNotYetValidCertificate(t *testing.T) {
	ca, caKey := newCA(t)
	trustRoots(t, ca)

	leafKey := newKey(t)
	tmpl := leafTemplate(time.Now().Add(24*time.Hour), time.Now().Add(30*24*time.Hour))
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf := sign(t, tmpl, ca, &leafKey.PublicKey, caKey)

	host, port := startTLSServer(t, serverCert(leaf, leafKey))

	result := NewChecker().CheckDomain(config.DomainConfig{Host: host, Port: port})

	if !result.Success {
		t.Fatalf("expected a successful check, got error: %v", result.Error)
	}
	if result.State != config.CertStateNotYetValid {
		t.Errorf("expected state %q, got %q", config.CertStateNotYetValid, result.State)
	}
	if result.VerifyError == nil {
		t.Fatal("expected a verification error")
	}
	if !result.NotBefore.Equal(leaf.NotBefore) {
		t.Errorf("expected NotBefore %v, got %v", leaf.NotBefore, result.NotBefore)
	}
}

// TestCheckDomainNotYetValidIntermediate covers the case where the leaf is
// fine but a presented intermediate is outside its validity window.
func TestCheckDomainNotYetValidIntermediate(t *testing.T) {
	ca, caKey := newCA(t)
	trustRoots(t, ca)

	interKey := newKey(t)
	inter := sign(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "SSLChecker Test Intermediate"},
		NotBefore:             time.Now().Add(24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, ca, &interKey.PublicKey, caKey)

	leafKey := newKey(t)
	tmpl := leafTemplate(time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf := sign(t, tmpl, inter, &leafKey.PublicKey, interKey)

	host, port := startTLSServer(t, serverCert(leaf, leafKey, inter))

	result := NewChecker().CheckDomain(config.DomainConfig{Host: host, Port: port})

	if !result.Success {
		t.Fatalf("expected a successful check, got error: %v", result.Error)
	}
	if result.State != config.CertStateNotYetValid {
		t.Errorf("expected state %q, got %q (verify error: %v)", config.CertStateNotYetValid, result.State, result.VerifyError)
	}
	if result.VerifyError == nil {
		t.Fatal("expected a verification error")
	}
}

// TestCheckDomainUnreachable covers the genuine transport failure, where there
// is no certificate to report.
func TestCheckDomainUnreachable(t *testing.T) {
	port := freePort(t)

	result := NewChecker().CheckDomain(config.DomainConfig{Host: "127.0.0.1", Port: port})

	if result.Success {
		t.Fatal("expected the check to fail on a closed port")
	}
	if result.Error == nil {
		t.Fatal("expected a transport error")
	}
	if !strings.Contains(result.Error.Error(), "TLS handshake failed") {
		t.Errorf("expected a handshake error, got: %v", result.Error)
	}
	if result.State != "" {
		t.Errorf("expected no state on a failed check, got %q", result.State)
	}
	if !result.Expiry.IsZero() {
		t.Errorf("expected a zero expiry on a failed check, got %v", result.Expiry)
	}
	if result.DaysRemaining != 0 {
		t.Errorf("expected zero days remaining on a failed check, got %v", result.DaysRemaining)
	}
}

func TestVerifyCertificateChain(t *testing.T) {
	ca, caKey := newCA(t)
	trustRoots(t, ca)

	validKey := newKey(t)
	validTmpl := leafTemplate(time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	validTmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	validLeaf := sign(t, validTmpl, ca, &validKey.PublicKey, caKey)

	expiredKey := newKey(t)
	expiredTmpl := leafTemplate(time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	expiredTmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	expiredLeaf := sign(t, expiredTmpl, ca, &expiredKey.PublicKey, caKey)

	t.Run("valid chain", func(t *testing.T) {
		host, port := startTLSServer(t, serverCert(validLeaf, validKey))

		if err := NewChecker().VerifyCertificateChain(config.DomainConfig{Host: host, Port: port}); err != nil {
			t.Errorf("expected the chain to verify, got: %v", err)
		}
	})

	t.Run("expired chain", func(t *testing.T) {
		host, port := startTLSServer(t, serverCert(expiredLeaf, expiredKey))

		err := NewChecker().VerifyCertificateChain(config.DomainConfig{Host: host, Port: port})
		if err == nil {
			t.Fatal("expected the expired chain to fail verification")
		}
		if !strings.Contains(err.Error(), "expired") {
			t.Errorf("expected an expiry error, got: %v", err)
		}
	})

	t.Run("verifies even with insecure_skip_verify", func(t *testing.T) {
		host, port := startTLSServer(t, serverCert(expiredLeaf, expiredKey))

		err := NewChecker().VerifyCertificateChain(config.DomainConfig{
			Host:               host,
			Port:               port,
			InsecureSkipVerify: true,
		})
		if err == nil {
			t.Fatal("expected verification to run regardless of insecure_skip_verify")
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		err := NewChecker().VerifyCertificateChain(config.DomainConfig{Host: "127.0.0.1", Port: freePort(t)})
		if err == nil {
			t.Fatal("expected an error on a closed port")
		}
	})
}

// trustRoots makes verifyChain trust the given certificates for this test
func trustRoots(t *testing.T, certs ...*x509.Certificate) {
	t.Helper()

	previous := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		for _, cert := range certs {
			pool.AddCert(cert)
		}
		return pool, nil
	}
	t.Cleanup(func() { systemCertPool = previous })
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return key
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()

	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SSLChecker Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	return sign(t, tmpl, tmpl, &key.PublicKey, key), key
}

func leafTemplate(notBefore, notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "sslcert-test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
}

func sign(t *testing.T, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}
	return cert
}

// serverCert bundles a leaf with the intermediates a server would send after it
func serverCert(leaf *x509.Certificate, key *ecdsa.PrivateKey, intermediates ...*x509.Certificate) tls.Certificate {
	chain := [][]byte{leaf.Raw}
	for _, cert := range intermediates {
		chain = append(chain, cert.Raw)
	}
	return tls.Certificate{Certificate: chain, PrivateKey: key}
}

// startTLSServer serves the certificate on a loopback port and returns its host
// and port
func startTLSServer(t *testing.T, cert tls.Certificate) (string, int) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}})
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
