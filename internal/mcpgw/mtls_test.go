package mcpgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testPKI is a CA with certificates it signed, written as PEM files.
type testPKI struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPool *x509.CertPool
}

func newPKI(t *testing.T, name string) *testPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &testPKI{dir: t.TempDir(), ca: ca, caKey: key, caPool: x509.NewCertPool()}
	p.caPool.AddCert(ca)
	p.write(t, "ca.pem", "CERTIFICATE", der)
	return p
}

func (p *testPKI) write(t *testing.T, file, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(p.dir, file)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// issue signs a leaf certificate and returns its tls.Certificate and the paths of its PEM files.
func (p *testPKI) issue(t *testing.T, name string, usage x509.ExtKeyUsage, dns ...string) (tls.Certificate, string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: dns, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	certPath := p.write(t, name+".pem", "CERTIFICATE", der)
	keyPath := p.write(t, name+"-key.pem", "EC PRIVATE KEY", kder)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPath, keyPath
}

// TestProxyMutualTLS runs the proxy against an upstream that requires a client certificate from its
// CA and presents a certificate for "printer" only, while being reached by an IP address.
func TestProxyMutualTLS(t *testing.T) {
	pki := newPKI(t, "bridge")
	serverCert, _, _ := pki.issue(t, "printer", x509.ExtKeyUsageServerAuth, "printer")
	_, clientCert, clientKey := pki.issue(t, "agent", x509.ExtKeyUsageClientAuth)
	other := newPKI(t, "other")
	_, otherCert, otherKey := other.issue(t, "intruder", x509.ExtKeyUsageClientAuth)

	var sawClient string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			sawClient = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: pki.caPool, MinVersion: tls.VersionTLS12}
	up.StartTLS()
	defer up.Close()

	call := func(t *testing.T, cfg ProxyConfig) int {
		t.Helper()
		cfg.Version, cfg.Name, cfg.Listen, cfg.Path = Version, "printer", ":8080", "/mcp"
		cfg.Upstream = "https://192.168.1.245:8765/mcp" // an IP its certificate does not name
		cfg.CAFile = filepath.Join(pki.dir, "ca.pem")
		p, err := NewProxy(ProxyOptions{Config: &cfg, Audit: &memSink{}})
		if err != nil {
			t.Fatal(err)
		}
		p.dialIP = func(ctx context.Context, n, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, n, up.Listener.Addr().String())
		}
		srv := httptest.NewServer(p)
		defer srv.Close()
		resp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(callEcho))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	t.Run("client certificate and server_name: accepted", func(t *testing.T) {
		if got := call(t, ProxyConfig{ClientCert: clientCert, ClientKey: clientKey, ServerName: "printer"}); got != 200 || sawClient != "agent" {
			t.Fatalf("status %d, upstream saw client %q", got, sawClient)
		}
	})
	t.Run("no client certificate: refused by the upstream", func(t *testing.T) {
		if got := call(t, ProxyConfig{ServerName: "printer"}); got != http.StatusBadGateway {
			t.Fatalf("status %d", got)
		}
	})
	t.Run("client certificate from another CA: refused", func(t *testing.T) {
		if got := call(t, ProxyConfig{ClientCert: otherCert, ClientKey: otherKey, ServerName: "printer"}); got != http.StatusBadGateway {
			t.Fatalf("status %d", got)
		}
	})
	t.Run("without server_name the IP is checked and fails", func(t *testing.T) {
		if got := call(t, ProxyConfig{ClientCert: clientCert, ClientKey: clientKey}); got != http.StatusBadGateway {
			t.Fatalf("status %d: a certificate for \"printer\" must not satisfy an IP address", got)
		}
	})
}

func TestProxyConfigTLSValidation(t *testing.T) {
	base := ProxyConfig{Version: Version, Name: "p", Listen: ":8080", Path: "/mcp", Upstream: "https://10.0.0.1:8765/mcp", CAFile: "/run/secrets/ca"}
	cases := []struct {
		mut  func(*ProxyConfig)
		want string
	}{
		{func(c *ProxyConfig) { c.ClientCert = "/c" }, "go together"},
		{func(c *ProxyConfig) { c.ClientKey = "/k" }, "go together"},
		{func(c *ProxyConfig) { c.Upstream, c.CAFile, c.ServerName = "http://10.0.0.1/mcp", "", "printer" }, "https upstream only"},
		{func(c *ProxyConfig) { c.ServerName = "bad name!" }, "not a valid host name"},
	}
	for _, tc := range cases {
		c := base
		tc.mut(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
	ok := base
	ok.ClientCert, ok.ClientKey, ok.ServerName = "/c", "/k", "printer.local"
	if err := ok.Validate(); err != nil {
		t.Errorf("valid mTLS config refused: %v", err)
	}
}
