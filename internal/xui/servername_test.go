package xui

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// domainPanel is an https panel with a certificate for panel.example that,
// like 3x-ui's webDomain check, refuses any other Host with an empty 403.
func domainPanel(t *testing.T) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"panel.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, _ := net.SplitHostPort(r.Host); host != "panel.example" && r.Host != "panel.example" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		reply(w, true, "", map[string]any{"panelVersion": "3.10.0"})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return srv, pool
}

func TestServerNameForAnHTTPSPanelWithADomain(t *testing.T) {
	srv, roots := domainPanel(t)
	url := srv.URL // https://127.0.0.1:port
	c, _ := New(url, "t", 2*time.Second, testOwner(), WithServerName("panel.example", roots))
	st, err := c.Status(context.Background())
	if err != nil || st.PanelVersion != "3.10.0" {
		t.Fatalf("status %+v, %v", st, err)
	}

	// Without the name: the certificate does not match 127.0.0.1.
	c, _ = New(url, "t", 2*time.Second, testOwner(), WithServerName("", roots))
	if _, err := c.Status(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("without the name: %v", err)
	}
	// Untrusted CA: refused.
	c, _ = New(url, "t", 2*time.Second, testOwner(), WithServerName("panel.example", x509.NewCertPool()))
	if _, err := c.Status(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("untrusted CA: %v", err)
	}
}

func TestDomainCheckRefusalExplained(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	t.Cleanup(srv.Close)
	c, _ := New(srv.URL, "t", time.Second, testOwner())
	_, err := c.Status(context.Background())
	if !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "XUI_SERVER_NAME") {
		t.Fatalf("err = %v", err)
	}
}
