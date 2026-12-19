package proxy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeCert writes a self-signed certificate for names, which are DNS names or
// IP addresses, to <file>.crt and its key to <file>.key in dir.
func writeCert(t *testing.T, dir, file string, key crypto.Signer, names ...string) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: file},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		file + ".crt": {Type: "CERTIFICATE", Bytes: der},
		file + ".key": {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func ecdsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// loadCert returns the certificate that writeCert writes.
func loadCert(t *testing.T, file string, key crypto.Signer, names ...string) tls.Certificate {
	t.Helper()
	dir := t.TempDir()
	writeCert(t, dir, file, key, names...)
	cert, err := loadCertificate("tls[0]", filepath.Join(dir, file+".crt"), filepath.Join(dir, file+".key"))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestParseTLS(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	writeCert(t, dir, "a", ecdsaKey(t), "a.example")
	writeCert(t, dir, "b", ecdsaKey(t), "b.example")
	if err := os.WriteFile(filepath.Join(dir, "bad.crt"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := func(cert, key string) *TLSSettings { return &TLSSettings{Cert: &cert, Key: &key} }
	a, b, empty := entry("a.crt", "a.key"), entry("b.crt", "b.key"), ""

	if certs, err := ParseTLS("agent_listener.tls", path, nil); err != nil || certs != nil {
		t.Errorf("no settings: certs=%v err=%v", certs, err)
	}
	for _, tc := range []struct {
		name string
		raw  []*TLSSettings
		want []string
	}{
		{"one", []*TLSSettings{a}, []string{"a"}},
		{"several, in order", []*TLSSettings{b, a}, []string{"b", "a"}},
		{"absolute paths", []*TLSSettings{entry(filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key"))}, []string{"a"}},
	} {
		certs, err := ParseTLS("agent_listener.tls", path, tc.raw)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		var got []string
		for _, cert := range certs {
			if cert.Leaf == nil {
				t.Fatalf("%s: a certificate has no Leaf", tc.name)
			}
			got = append(got, cert.Leaf.Subject.CommonName)
		}
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("%s: certificates = %v, want %v", tc.name, got, tc.want)
		}
	}
	for _, tc := range []struct {
		name string
		raw  []*TLSSettings
		want string
	}{
		{"empty array", []*TLSSettings{}, "agent_listener.tls: must not be empty"},
		{"null entry", []*TLSSettings{a, nil}, "agent_listener.tls[1]: must be an object"},
		{"empty entry", []*TLSSettings{{}}, "agent_listener.tls[0].cert: is required"},
		{"no cert", []*TLSSettings{{Key: a.Key}}, "agent_listener.tls[0].cert: is required"},
		{"no key", []*TLSSettings{a, {Cert: b.Cert}}, "agent_listener.tls[1].key: is required"},
		{"empty cert", []*TLSSettings{{Cert: &empty, Key: a.Key}}, "agent_listener.tls[0].cert: must not be empty"},
		{"empty key", []*TLSSettings{{Cert: a.Cert, Key: &empty}}, "agent_listener.tls[0].key: must not be empty"},
		{"invalid PEM", []*TLSSettings{a, entry("bad.crt", "a.key")}, "agent_listener.tls[1]: load certificate and key: "},
		{"missing cert file", []*TLSSettings{entry("missing.crt", "a.key")}, "agent_listener.tls[0].cert: open " + filepath.Join(dir, "missing.crt")},
		{"missing key file", []*TLSSettings{entry("a.crt", "missing.key")}, "agent_listener.tls[0].key: open " + filepath.Join(dir, "missing.key")},
		{"unreadable key file", []*TLSSettings{entry("a.crt", ".")}, "agent_listener.tls[0].key: read " + dir},
		{"key of another certificate", []*TLSSettings{entry("a.crt", "b.key")}, "agent_listener.tls[0]: load certificate and key: "},
	} {
		if _, err := ParseTLS("agent_listener.tls", path, tc.raw); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want prefix %q", tc.name, err, tc.want)
		}
	}
}

func TestLoadCertificateAlwaysHasLeaf(t *testing.T) {
	t.Setenv("GODEBUG", "x509keypairleaf=0")
	if cert := loadCert(t, "a", ecdsaKey(t), "a.example"); cert.Leaf == nil {
		t.Error("Leaf is nil")
	}
}

// TestSelectCertificate makes a TLS handshake for each case, so that the
// ClientHelloInfo is a real one, and also calls selectCertificate with names
// that Go's client does not send.
func TestSelectCertificate(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	first := loadCert(t, "first", ecdsaKey(t), "first.example")
	wildcard := loadCert(t, "wildcard", ecdsaKey(t), "*.Example.com")
	exact := loadCert(t, "exact", ecdsaKey(t), "other.example", "API.example.com")
	duplicate := loadCert(t, "duplicate", ecdsaKey(t), "api.example.com")
	address := loadCert(t, "address", ecdsaKey(t), "10.0.0.1")
	rsaExact := loadCert(t, "rsa-exact", rsaKey, "api.example.com")
	rsaOther := loadCert(t, "rsa-other", rsaKey, "rsa.example")
	nameless := loadCert(t, "nameless", ecdsaKey(t))
	all := []tls.Certificate{first, wildcard, exact, duplicate, address}

	// TLS 1.2 cipher suites for a client that takes only certificates with an
	// RSA key.
	rsaOnly := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	for _, tc := range []struct {
		name   string
		certs  []tls.Certificate
		server string
		suites []uint16
		want   string
	}{
		{"exact before an earlier wildcard", all, "api.example.com", nil, "exact"},
		{"wildcard", all, "www.example.com", nil, "wildcard"},
		{"any case", all, "WWW.EXAMPLE.COM", nil, "wildcard"},
		{"any case, exact", all, "Api.Example.Com", nil, "exact"},
		{"wildcard covers one label", all, "a.b.example.com", nil, "first"},
		{"wildcard does not cover its parent", all, "example.com", nil, "first"},
		{"unknown name", all, "unknown.example", nil, "first"},
		{"no name", all, "", nil, "first"},
		{"common name is not a name", []tls.Certificate{first, nameless}, "nameless", nil, "first"},
		{"one certificate", []tls.Certificate{first}, "unknown.example", nil, "first"},
		{"key the client supports", []tls.Certificate{exact, rsaExact}, "api.example.com", rsaOnly, "rsa-exact"},
		{"supported wildcard before unsupported exact", []tls.Certificate{rsaExact, wildcard}, "api.example.com", []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, "wildcard"},
		{"no name, key the client supports", []tls.Certificate{first, rsaOther}, "", rsaOnly, "rsa-other"},
		{"unknown name, key the client supports", []tls.Certificate{first, rsaOther}, "unknown.example", rsaOnly, "rsa-other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			go func() {
				_ = tls.Server(server, ServerTLSConfig(func() []tls.Certificate { return tc.certs })).HandshakeContext(ctx)
			}()
			cfg := &tls.Config{ServerName: tc.server, InsecureSkipVerify: true}
			if tc.suites != nil {
				cfg.CipherSuites, cfg.MaxVersion = tc.suites, tls.VersionTLS12
			}
			conn := tls.Client(client, cfg)
			if err := conn.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			if got := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; got != tc.want {
				t.Errorf("certificate = %s, want %s", got, tc.want)
			}
		})
	}

	hello := func(name string) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{
			ServerName: name, SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		}
	}
	for name, want := range map[string]string{
		"api.example.com.": "exact",
		"www.example.com.": "wildcard",
		"10.0.0.1":         "address",
	} {
		if got := selectCertificate(all, hello(name)).Leaf.Subject.CommonName; got != want {
			t.Errorf("%s: certificate = %s, want %s", name, got, want)
		}
	}
	// Nothing that the client supports.
	unsupported := hello("rsa.example")
	if got := selectCertificate([]tls.Certificate{rsaExact, rsaOther}, unsupported).Leaf.Subject.CommonName; got != "rsa-exact" {
		t.Errorf("no supported certificate: got %s, want the first", got)
	}
	if unsupported.ServerName != "rsa.example" {
		t.Error("selectCertificate changed the ClientHelloInfo")
	}
}

func TestServerTLSConfigWithoutCertificates(t *testing.T) {
	for name, certs := range map[string][]tls.Certificate{"nil": nil, "empty": {}} {
		cfg := ServerTLSConfig(func() []tls.Certificate { return certs })
		cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example"})
		if cert != nil || err == nil || err.Error() != "no certificates are configured" {
			t.Errorf("%s: certificate = %v, error = %v", name, cert, err)
		}
	}
}

func TestSameCertificates(t *testing.T) {
	a, b := loadCert(t, "a", ecdsaKey(t), "a.example"), loadCert(t, "b", ecdsaKey(t), "b.example")
	list := func(certs ...tls.Certificate) []tls.Certificate { return certs }
	// Another object with the same contents, as a reload makes.
	reloaded := tls.Certificate{Certificate: [][]byte{append([]byte(nil), a.Certificate[0]...)}, PrivateKey: a.PrivateKey}
	for _, tc := range []struct {
		name string
		x, y []tls.Certificate
		want bool
	}{
		{"same contents", list(a, b), list(reloaded, b), true},
		{"other certificate and key", list(a), list(b), false},
		{"other chain", list(a), list(tls.Certificate{Certificate: b.Certificate, PrivateKey: a.PrivateKey}), false},
		{"other key", list(a), list(tls.Certificate{Certificate: a.Certificate, PrivateKey: b.PrivateKey}), false},
		{"longer chain", list(a), list(tls.Certificate{Certificate: [][]byte{a.Certificate[0], b.Certificate[0]}, PrivateKey: a.PrivateKey}), false},
		{"added", list(a), list(a, b), false},
		{"removed", list(a, b), list(a), false},
		{"reordered", list(a, b), list(b, a), false},
		{"second replaced", list(a, a), list(a, b), false},
		{"none", nil, nil, true},
		{"one side", list(a), nil, false},
	} {
		if got := SameCertificates(tc.x, tc.y); got != tc.want {
			t.Errorf("%s: SameCertificates = %v, want %v", tc.name, got, tc.want)
		}
	}
}
