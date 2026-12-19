package proxy

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
)

// TLSSettings is an entry of a "tls" array, holding the paths of a PEM
// certificate and its private key. A nil path is one that is not set.
type TLSSettings struct {
	Cert *string `json:"cert"`
	Key  *string `json:"key"`
}

// ParseTLS validates and loads the certificates and private keys of the "tls"
// array at field, resolving paths relative to path. It returns nil, meaning
// plain HTTP, when the array is absent, and at least one certificate
// otherwise. Errors name field.
func ParseTLS(field, path string, raw []*TLSSettings) ([]tls.Certificate, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s: must not be empty", field)
	}
	certs := make([]tls.Certificate, len(raw))
	for i, entry := range raw {
		at := fmt.Sprintf("%s[%d]", field, i)
		if entry == nil {
			return nil, fmt.Errorf("%s: must be an object", at)
		}
		for _, file := range []struct {
			name string
			path *string
		}{{"cert", entry.Cert}, {"key", entry.Key}} {
			if file.path == nil {
				return nil, fmt.Errorf("%s.%s: is required", at, file.name)
			}
			if *file.path == "" {
				return nil, fmt.Errorf("%s.%s: must not be empty", at, file.name)
			}
		}
		cert, err := loadCertificate(at, configfile.Resolve(path, *entry.Cert), configfile.Resolve(path, *entry.Key))
		if err != nil {
			return nil, err
		}
		certs[i] = cert
	}
	return certs, nil
}

// loadCertificate loads the PEM certificate and key pair of the entry at
// field. The result always has its Leaf, which selectCertificate needs. An
// error reading a file names its key, and one about the pair names the entry.
func loadCertificate(field, certFile, keyFile string) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s.cert: %w", field, err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s.key: %w", field, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err == nil && cert.Leaf == nil {
		// GODEBUG=x509keypairleaf=0 leaves it out.
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
	}
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: load certificate and key: %w", field, err)
	}
	return cert, nil
}

// ServerTLSConfig returns the TLS configuration of a listener. Each handshake
// calls certificates for the current ones and serves the one that fits the
// server name the client asks for. The handshake fails if there are none.
func ServerTLSConfig(certificates func() []tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certs := certificates()
			if len(certs) == 0 {
				return nil, errors.New("no certificates are configured")
			}
			return selectCertificate(certs, hello), nil
		},
	}
}

// selectCertificate returns the certificate to serve to the client that sent
// hello. Only a certificate whose key and signature the client supports can
// match its server name, and one that lists the name itself goes before one
// that covers it with a wildcard. Without a match, or without a server name,
// it is the first certificate that the client supports, or the first one if it
// supports none. certs must not be empty.
func selectCertificate(certs []tls.Certificate, hello *tls.ClientHelloInfo) *tls.Certificate {
	if len(certs) == 1 {
		return &certs[0]
	}
	if hello.ServerName != "" {
		name := strings.TrimSuffix(hello.ServerName, ".")
		var covers *tls.Certificate
		for i := range certs {
			// This checks the server name too.
			if hello.SupportsCertificate(&certs[i]) != nil {
				continue
			}
			if slices.ContainsFunc(certs[i].Leaf.DNSNames, func(san string) bool { return strings.EqualFold(san, name) }) {
				return &certs[i]
			}
			if covers == nil {
				covers = &certs[i]
			}
		}
		if covers != nil {
			return covers
		}
	}
	anyName := *hello
	anyName.ServerName = ""
	for i := range certs {
		if anyName.SupportsCertificate(&certs[i]) == nil {
			return &certs[i]
		}
	}
	return &certs[0]
}

// SameCertificates reports whether a and b serve the same certificate chains
// with the same private keys in the same order, by their contents and not
// their file names, so that a certificate renewed in place differs.
func SameCertificates(a, b []tls.Certificate) bool {
	return slices.EqualFunc(a, b, sameCertificate)
}

func sameCertificate(a, b tls.Certificate) bool {
	if !slices.EqualFunc(a.Certificate, b.Certificate, bytes.Equal) {
		return false
	}
	key, ok := a.PrivateKey.(interface{ Equal(crypto.PrivateKey) bool })
	return ok && key.Equal(b.PrivateKey)
}

// WarnCertificateChange logs a warning if a reload changed the certificates
// that a listener serves, which applies only to the TLS handshakes of
// connections made afterwards. field names the settings that hold the
// certificates, and clients names who connects, such as "clients" or "agents".
// A listener without certificates on either side is not a change. The warning
// never includes a key.
func WarnCertificateChange(log *logging.Logger, field, clients string, old, cfg []tls.Certificate) {
	if len(old) == 0 || len(cfg) == 0 || SameCertificates(old, cfg) {
		return
	}
	log.Warnf("%s changed; the new certificates apply to %s that connect afterwards, and connections already open keep the one they have", field, clients)
}
