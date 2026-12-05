package tlsconfig

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func newTestCA(t *testing.T, name string) (*x509.Certificate, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestTLSConfigStructTags(t *testing.T) {
	typ := reflect.TypeOf(TLSConfig{})
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		var name string
		for _, format := range []string{"json", "yaml", "toml"} {
			value, ok := field.Tag.Lookup(format)
			if !ok || value == "" {
				t.Errorf("field %s: %s tag is missing or malformed: `%s`", field.Name, format, field.Tag)
				continue
			}
			if name == "" {
				name = value
			} else if value != name {
				t.Errorf("field %s: %s tag is '%s', but another tag uses '%s'", field.Name, format, value, name)
			}
		}
	}
}

func TestCACertificates(t *testing.T) {
	dir := t.TempDir()
	var cfg TLSConfig
	var cas []*x509.Certificate
	for _, name := range []string{"ca1", "ca2", "ca3"} {
		ca, caPEM := newTestCA(t, name)
		cas = append(cas, ca)
		file := filepath.Join(dir, name+".pem")
		if err := os.WriteFile(file, []byte(caPEM), 0600); err != nil {
			t.Fatal(err)
		}
		cfg.CACertificatesFile = append(cfg.CACertificatesFile, file)
	}
	ca, caPEM := newTestCA(t, "ca-data")
	cas = append(cas, ca)
	cfg.CACertificatesData = caPEM

	goCfg, err := cfg.ToGoTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, ca := range cas {
		if _, err := ca.Verify(x509.VerifyOptions{Roots: goCfg.RootCAs}); err != nil {
			t.Errorf("%s is not part of RootCAs: %v", ca.Subject.CommonName, err)
		}
		if _, err := ca.Verify(x509.VerifyOptions{Roots: goCfg.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Errorf("%s is not part of ClientCAs: %v", ca.Subject.CommonName, err)
		}
	}
}

var testCurves = []struct {
	id    tls.CurveID
	names []string
}{
	{tls.CurveP256, []string{"secp256r1", "prime256v1", "SECP256R1"}},
	{tls.CurveP384, []string{"secp384r1", "prime384v1"}},
	{tls.CurveP521, []string{"secp521r1", "prime521v1"}},
	{tls.X25519, []string{"x25519", "X25519"}},
	{tls.X25519MLKEM768, []string{"X25519MLKEM768", "x25519mlkem768"}},
	{tls.SecP256r1MLKEM768, []string{"SecP256r1MLKEM768", "secp256r1mlkem768"}},
	{tls.SecP384r1MLKEM1024, []string{"SecP384r1MLKEM1024", "secp384r1mlkem1024"}},
	{tls.MLKEM1024, []string{"MLKEM1024", "mlkem1024"}},
}

func TestTLSCurve(t *testing.T) {
	for _, tc := range testCurves {
		for _, name := range tc.names {
			var c TLSCurve
			if err := c.FromString(name); err != nil {
				t.Errorf("FromString(%q): %v", name, err)
				continue
			}
			if tls.CurveID(c) != tc.id {
				t.Errorf("FromString(%q) = %v, want %v", name, tls.CurveID(c), tc.id)
			}
		}

		// what String() and MarshalText() return must be accepted by UnmarshalText()
		text, err := TLSCurve(tc.id).MarshalText()
		if err != nil {
			t.Errorf("MarshalText(%v): %v", tc.id, err)
			continue
		}
		var c TLSCurve
		if err := c.UnmarshalText(text); err != nil {
			t.Errorf("UnmarshalText(%q): %v", text, err)
		} else if tls.CurveID(c) != tc.id {
			t.Errorf("UnmarshalText(%q) = %v, want %v", text, tls.CurveID(c), tc.id)
		}
	}

	var c TLSCurve
	if err := c.FromString("secp192r1"); err == nil {
		t.Errorf("FromString(\"secp192r1\") succeeded, want error")
	}
}

func newTestMLDSACert(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pq.example.com"},
		DNSNames:              []string{"pq.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func TestMLDSACertificateNeedsTLS13(t *testing.T) {
	certPEM, keyPEM := newTestMLDSACert(t)
	for _, maxVersion := range []TLSProtocolVersion{0, tls.VersionTLS13} {
		cfg := TLSConfig{CertData: certPEM, KeyData: keyPEM, MaxVersion: maxVersion}
		if _, err := cfg.ToGoTLSConfig(); err != nil {
			t.Errorf("max-protocol-version %s: %v", maxVersion, err)
		}
	}
	for _, maxVersion := range []TLSProtocolVersion{tls.VersionTLS12, tls.VersionTLS11} {
		cfg := TLSConfig{CertData: certPEM, KeyData: keyPEM, MaxVersion: maxVersion}
		if _, err := cfg.ToGoTLSConfig(); err == nil {
			t.Errorf("max-protocol-version %s: ML-DSA certificate was accepted, want error", maxVersion)
		}
	}
}

func TestPostQuantumHandshake(t *testing.T) {
	certPEM, keyPEM := newTestMLDSACert(t)
	for _, tc := range []struct {
		serverCurves, clientCurves []TLSCurve
		want                       tls.CurveID
	}{
		{nil, nil, tls.X25519MLKEM768},
		{[]TLSCurve{TLSCurve(tls.X25519MLKEM768), TLSCurve(tls.X25519)}, nil, tls.X25519MLKEM768},
		{[]TLSCurve{TLSCurve(tls.SecP256r1MLKEM768)}, nil, tls.SecP256r1MLKEM768},
		{[]TLSCurve{TLSCurve(tls.SecP384r1MLKEM1024)}, nil, tls.SecP384r1MLKEM1024},
		{[]TLSCurve{TLSCurve(tls.MLKEM1024)}, []TLSCurve{TLSCurve(tls.MLKEM1024)}, tls.MLKEM1024},
	} {
		srvCfg, err := TLSConfig{CertData: certPEM, KeyData: keyPEM, CurvePreferences: tc.serverCurves}.ToGoTLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		cliCfg, err := TLSConfig{CACertificatesData: certPEM, ServerName: "pq.example.com", CurvePreferences: tc.clientCurves}.ToGoTLSConfig()
		if err != nil {
			t.Fatal(err)
		}

		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), cliCfg)
		_ = ln.Close()
		if err != nil {
			t.Errorf("server %v, client %v: handshake failed: %v", tc.serverCurves, tc.clientCurves, err)
			continue
		}
		state := conn.ConnectionState()
		_ = conn.Close()
		if state.CurveID != tc.want {
			t.Errorf("server %v, client %v: negotiated %v, want %v", tc.serverCurves, tc.clientCurves, state.CurveID, tc.want)
		}
		if alg := state.PeerCertificates[0].PublicKeyAlgorithm; alg != x509.MLDSA {
			t.Errorf("server %v, client %v: peer certificate uses %v, want ML-DSA", tc.serverCurves, tc.clientCurves, alg)
		}
	}
}
