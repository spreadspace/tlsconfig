package tlsconfig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type testCert struct {
	cert    *x509.Certificate
	key     crypto.Signer
	certPEM string
	keyPEM  string
}

// newTestCert creates an ECDSA P-256 certificate for name. It is self-signed if parent is nil.
func newTestCert(t *testing.T, name string, parent *testCert, isCA bool) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	} else {
		tmpl.DNSNames = []string{name}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	issuer, issuerKey := tmpl, crypto.Signer(key)
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{
		cert:    cert,
		key:     key,
		certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		keyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}
}

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustGoTLSConfig(t *testing.T, cfg TLSConfig) *tls.Config {
	t.Helper()
	goCfg, err := cfg.ToGoTLSConfig()
	if err != nil {
		t.Fatalf("ToGoTLSConfig(): %v", err)
	}
	return goCfg
}

// handshake connects a client using cliCfg to a server using srvCfg via TCP on localhost. The server
// sends a single byte after the handshake. The client reads it, so that session tickets which are
// sent after the handshake in TLSv1.3 as well as errors of the server, such as a rejected client
// certificate, are seen by the client.
func handshake(t *testing.T, srvCfg, cliCfg *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close() //nolint:errcheck
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte{'x'}); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, conn) // wait for the client to close the connection
	}()
	defer func() { <-done }()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close() //nolint:errcheck
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		return tls.ConnectionState{}, err
	}
	return conn.ConnectionState(), nil
}

func TestDecodeJSON(t *testing.T) {
	ca := newTestCert(t, "ca", nil, true)
	caFile := writeTestFile(t, "ca.pem", ca.certPEM)
	extraCA := newTestCert(t, "extra-ca", nil, true)
	server := newTestCert(t, "server.example.com", ca, false)
	certFile := writeTestFile(t, "cert.pem", server.certPEM)
	keyFile := writeTestFile(t, "key.pem", server.keyPEM)

	input, err := json.Marshal(map[string]any{
		"certificate":           certFile,
		"certificate-key":       keyFile,
		"min-protocol-version":  "TLSv1.2",
		"max-protocol-version":  "TLSv1.3",
		"ciphers":               []string{"ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"},
		"prefer-server-ciphers": true,
		"ecdh-curves":           []string{"X25519MLKEM768", "x25519"},
		"session-tickets":       true,
		"session-ticket-key":    "b947e39f50e20351bdd81046e20fff7948d359a3aec391719d60645c5972cc77",
		"insecure-skip-verify":  true,
		"ca-certificates":       []string{caFile},
		"ca-certificates-data":  extraCA.certPEM,
		"server-name":           "server.example.com",
		"client-auth":           "verify-client-cert-if-given",
	})
	if err != nil {
		t.Fatal(err)
	}

	var cfg TLSConfig
	if err := json.Unmarshal(input, &cfg); err != nil {
		t.Fatalf("json.Unmarshal(): %v", err)
	}
	goCfg := mustGoTLSConfig(t, cfg)

	if len(goCfg.Certificates) != 1 || !goCfg.Certificates[0].Leaf.Equal(server.cert) {
		t.Errorf("Certificates does not contain the server certificate")
	}
	if goCfg.MinVersion != tls.VersionTLS12 || goCfg.MaxVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion/MaxVersion = %#04x/%#04x, want %#04x/%#04x", goCfg.MinVersion, goCfg.MaxVersion, tls.VersionTLS12, tls.VersionTLS13)
	}
	if want := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384}; !slices.Equal(goCfg.CipherSuites, want) {
		t.Errorf("CipherSuites = %v, want %v", goCfg.CipherSuites, want)
	}
	if want := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}; !slices.Equal(goCfg.CurvePreferences, want) {
		t.Errorf("CurvePreferences = %v, want %v", goCfg.CurvePreferences, want)
	}
	if goCfg.SessionTicketsDisabled {
		t.Errorf("SessionTicketsDisabled = true, want false")
	}
	if !goCfg.InsecureSkipVerify {
		t.Errorf("InsecureSkipVerify = false, want true")
	}
	if goCfg.ServerName != "server.example.com" {
		t.Errorf("ServerName = %q, want %q", goCfg.ServerName, "server.example.com")
	}
	if goCfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Errorf("ClientAuth = %v, want %v", goCfg.ClientAuth, tls.VerifyClientCertIfGiven)
	}
	for _, c := range []*testCert{ca, extraCA} {
		if _, err := c.cert.Verify(x509.VerifyOptions{Roots: goCfg.RootCAs}); err != nil {
			t.Errorf("%s is not part of RootCAs: %v", c.cert.Subject.CommonName, err)
		}
	}
	if goCfg.ClientCAs != goCfg.RootCAs {
		t.Errorf("ClientCAs is not the same pool as RootCAs")
	}

	// encoding the configuration again and decoding the result must give the same configuration
	output, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal(): %v", err)
	}
	var cfg2 TLSConfig
	if err := json.Unmarshal(output, &cfg2); err != nil {
		t.Fatalf("json.Unmarshal(%s): %v", output, err)
	}
	if !reflect.DeepEqual(cfg, cfg2) {
		t.Errorf("configuration changed after encoding and decoding it again:\n got: %+v\nwant: %+v", cfg2, cfg)
	}
}

func TestEncodeDecodeEmptyConfig(t *testing.T) {
	// an empty configuration, as well as one only containing what the defaults of Go are
	// used for, must survive encoding and decoding it again
	for _, cfg := range []TLSConfig{{}, {MinVersion: tls.VersionTLS12}, {MaxVersion: tls.VersionTLS13}} {
		output, err := json.Marshal(cfg)
		if err != nil {
			t.Errorf("json.Marshal(%+v): %v", cfg, err)
			continue
		}
		var got TLSConfig
		if err := json.Unmarshal(output, &got); err != nil {
			t.Errorf("json.Unmarshal(%s): %v", output, err)
			continue
		}
		if !reflect.DeepEqual(got, cfg) {
			t.Errorf("configuration changed after encoding and decoding it again:\n got: %+v\nwant: %+v", got, cfg)
		}
	}

	var cfg TLSConfig
	if err := json.Unmarshal([]byte(`{"min-protocol-version": "", "max-protocol-version": ""}`), &cfg); err != nil {
		t.Errorf("json.Unmarshal() of empty protocol versions: %v", err)
	}
}

func TestDecodeJSONInvalidValues(t *testing.T) {
	for _, input := range []string{
		`{"min-protocol-version": "TLSv1.4"}`,
		`{"max-protocol-version": "SSLv2"}`,
		`{"ciphers": ["RSA_WITH_NULL_SHA"]}`,
		`{"ecdh-curves": ["secp192r1"]}`,
		`{"session-ticket-key": "1234"}`,
		`{"client-auth": "require"}`,
	} {
		var cfg TLSConfig
		if err := json.Unmarshal([]byte(input), &cfg); err == nil {
			t.Errorf("json.Unmarshal(%s) succeeded, want error", input)
		}
	}
}

func TestDefaults(t *testing.T) {
	goCfg := mustGoTLSConfig(t, TLSConfig{})
	if len(goCfg.Certificates) != 0 {
		t.Errorf("Certificates = %v, want none", goCfg.Certificates)
	}
	if goCfg.MinVersion != 0 || goCfg.MaxVersion != 0 {
		t.Errorf("MinVersion/MaxVersion = %#04x/%#04x, want Go defaults", goCfg.MinVersion, goCfg.MaxVersion)
	}
	if goCfg.CipherSuites != nil || goCfg.CurvePreferences != nil {
		t.Errorf("CipherSuites/CurvePreferences = %v/%v, want Go defaults", goCfg.CipherSuites, goCfg.CurvePreferences)
	}
	if goCfg.RootCAs != nil || goCfg.ClientCAs != nil {
		t.Errorf("RootCAs/ClientCAs are set, want system defaults")
	}
	if !goCfg.SessionTicketsDisabled {
		t.Errorf("SessionTicketsDisabled = false, want true")
	}
	if goCfg.ClientAuth != tls.NoClientCert {
		t.Errorf("ClientAuth = %v, want %v", goCfg.ClientAuth, tls.NoClientCert)
	}
}

func TestCertificates(t *testing.T) {
	server := newTestCert(t, "server.example.com", nil, false)
	other := newTestCert(t, "other.example.com", nil, false)
	certFile := writeTestFile(t, "cert.pem", server.certPEM)
	keyFile := writeTestFile(t, "key.pem", server.keyPEM)

	for name, cfg := range map[string]TLSConfig{
		"files":                 {CertFile: certFile, KeyFile: keyFile},
		"data":                  {CertData: server.certPEM, KeyData: server.keyPEM},
		"certificate file, key": {CertFile: certFile, KeyData: server.keyPEM},
		"certificate, key file": {CertData: server.certPEM, KeyFile: keyFile},
	} {
		goCfg, err := cfg.ToGoTLSConfig()
		if err != nil {
			t.Errorf("%s: ToGoTLSConfig(): %v", name, err)
			continue
		}
		if len(goCfg.Certificates) != 1 || !goCfg.Certificates[0].Leaf.Equal(server.cert) {
			t.Errorf("%s: Certificates does not contain the server certificate", name)
		}
	}

	for _, tc := range []struct {
		name    string
		cfg     TLSConfig
		wantErr string
	}{
		{"certificate and certificate-data", TLSConfig{CertFile: certFile, CertData: server.certPEM, KeyFile: keyFile}, "mutually exclusive"},
		{"key and key-data", TLSConfig{CertFile: certFile, KeyFile: keyFile, KeyData: server.keyPEM}, "mutually exclusive"},
		{"certificate without key", TLSConfig{CertFile: certFile}, "certificate-key or certificate-key-data must be set"},
		{"certificate-data without key", TLSConfig{CertData: server.certPEM}, "certificate-key or certificate-key-data must be set"},
		{"key without certificate", TLSConfig{KeyFile: keyFile}, "certificate or certificate-data must be set"},
		{"key-data without certificate", TLSConfig{KeyData: server.keyPEM}, "certificate or certificate-data must be set"},
		{"missing certificate file", TLSConfig{CertFile: certFile + ".missing", KeyFile: keyFile}, "failed to read certificate:"},
		{"missing key file", TLSConfig{CertFile: certFile, KeyFile: keyFile + ".missing"}, "failed to read certificate-key:"},
		{"missing key file with certificate-data", TLSConfig{CertData: server.certPEM, KeyFile: keyFile + ".missing"}, "failed to read certificate-key:"},
		{"key does not match", TLSConfig{CertData: server.certPEM, KeyData: other.keyPEM}, "failed to load certificate and key"},
		{"key file does not match", TLSConfig{CertFile: certFile, KeyData: other.keyPEM}, "failed to load certificate and key"},
		{"certificate is not PEM", TLSConfig{CertData: "garbage", KeyData: server.keyPEM}, "failed to load certificate and key"},
		{"key is not PEM", TLSConfig{CertData: server.certPEM, KeyData: "garbage"}, "failed to load certificate and key"},
	} {
		_, err := tc.cfg.ToGoTLSConfig()
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: ToGoTLSConfig() = %v, want error containing %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestCACertificatesErrors(t *testing.T) {
	ca := newTestCert(t, "ca", nil, true)
	caFile := writeTestFile(t, "ca.pem", ca.certPEM)
	emptyFile := writeTestFile(t, "empty.pem", "no certificates in here\n")

	for _, tc := range []struct {
		name    string
		cfg     TLSConfig
		wantErr string
	}{
		{"missing file", TLSConfig{CACertificatesFile: []string{caFile, caFile + ".missing"}}, "failed to load ca-certificate"},
		{"file without certificates", TLSConfig{CACertificatesFile: []string{caFile, emptyFile}}, "no ca-certificates found in file"},
		{"data without certificates", TLSConfig{CACertificatesFile: []string{caFile}, CACertificatesData: "garbage"}, "no certificates found in ca-certificates-data"},
	} {
		_, err := tc.cfg.ToGoTLSConfig()
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: ToGoTLSConfig() = %v, want error containing %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestHandshakeServerVerification(t *testing.T) {
	ca := newTestCert(t, "ca", nil, true)
	otherCA := newTestCert(t, "other-ca", nil, true)
	server := newTestCert(t, "server.example.com", ca, false)
	srvCfg := mustGoTLSConfig(t, TLSConfig{CertData: server.certPEM, KeyData: server.keyPEM})

	for _, tc := range []struct {
		name   string
		cfg    TLSConfig
		wantOK bool
	}{
		{"trusted ca", TLSConfig{CACertificatesData: ca.certPEM, ServerName: "server.example.com"}, true},
		{"wrong server-name", TLSConfig{CACertificatesData: ca.certPEM, ServerName: "other.example.com"}, false},
		{"untrusted ca", TLSConfig{CACertificatesData: otherCA.certPEM, ServerName: "server.example.com"}, false},
		{"insecure-skip-verify", TLSConfig{CACertificatesData: otherCA.certPEM, ServerName: "other.example.com", InsecureSkipVerify: true}, true},
	} {
		_, err := handshake(t, srvCfg, mustGoTLSConfig(t, tc.cfg))
		if tc.wantOK && err != nil {
			t.Errorf("%s: handshake failed: %v", tc.name, err)
		} else if !tc.wantOK && err == nil {
			t.Errorf("%s: handshake succeeded, want error", tc.name)
		}
	}
}

func TestHandshakeVersionsAndCipherSuites(t *testing.T) {
	ca := newTestCert(t, "ca", nil, true)
	server := newTestCert(t, "server.example.com", ca, false)
	client := TLSConfig{CACertificatesData: ca.certPEM, ServerName: "server.example.com"}

	for _, tc := range []struct {
		name        string
		srv         TLSConfig
		cli         TLSConfig
		wantVersion uint16
		wantSuite   uint16
	}{
		{name: "defaults", wantVersion: tls.VersionTLS13},
		{name: "server max TLSv1.2", srv: TLSConfig{MaxVersion: tls.VersionTLS12}, wantVersion: tls.VersionTLS12},
		{name: "client max TLSv1.2", cli: TLSConfig{MaxVersion: tls.VersionTLS12}, wantVersion: tls.VersionTLS12},
		{name: "server min TLSv1.3, client max TLSv1.2", srv: TLSConfig{MinVersion: tls.VersionTLS13}, cli: TLSConfig{MaxVersion: tls.VersionTLS12}},
		{
			name:        "TLSv1.2 cipher suite",
			srv:         TLSConfig{MaxVersion: tls.VersionTLS12, CipherSuites: []TLSCipherSuite{TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)}},
			wantVersion: tls.VersionTLS12,
			wantSuite:   tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		{
			name: "no common TLSv1.2 cipher suite",
			srv:  TLSConfig{MaxVersion: tls.VersionTLS12, CipherSuites: []TLSCipherSuite{TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)}},
			cli:  TLSConfig{CipherSuites: []TLSCipherSuite{TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)}},
		},
		{
			name:        "TLSv1.2 key exchange",
			srv:         TLSConfig{MaxVersion: tls.VersionTLS12, CurvePreferences: []TLSCurve{TLSCurve(tls.CurveP384)}},
			wantVersion: tls.VersionTLS12,
		},
	} {
		srv := tc.srv
		srv.CertData, srv.KeyData = server.certPEM, server.keyPEM
		cli := tc.cli
		cli.CACertificatesData, cli.ServerName = client.CACertificatesData, client.ServerName

		state, err := handshake(t, mustGoTLSConfig(t, srv), mustGoTLSConfig(t, cli))
		if tc.wantVersion == 0 {
			if err == nil {
				t.Errorf("%s: handshake succeeded with %s, want error", tc.name, tls.VersionName(state.Version))
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: handshake failed: %v", tc.name, err)
			continue
		}
		if state.Version != tc.wantVersion {
			t.Errorf("%s: negotiated %s, want %s", tc.name, tls.VersionName(state.Version), tls.VersionName(tc.wantVersion))
		}
		if tc.wantSuite != 0 && state.CipherSuite != tc.wantSuite {
			t.Errorf("%s: negotiated %s, want %s", tc.name, tls.CipherSuiteName(state.CipherSuite), tls.CipherSuiteName(tc.wantSuite))
		}
		if len(tc.srv.CurvePreferences) > 0 && state.CurveID != tls.CurveID(tc.srv.CurvePreferences[0]) {
			t.Errorf("%s: negotiated %v, want %v", tc.name, state.CurveID, tc.srv.CurvePreferences[0])
		}
	}
}

func TestHandshakeClientCertificates(t *testing.T) {
	ca := newTestCert(t, "ca", nil, true)
	otherCA := newTestCert(t, "other-ca", nil, true)
	server := newTestCert(t, "server.example.com", ca, false)
	client := newTestCert(t, "client.example.com", ca, false)
	untrustedClient := newTestCert(t, "client.example.com", otherCA, false)

	for _, tc := range []struct {
		name       string
		clientAuth tls.ClientAuthType
		clientCert *testCert
		wantOK     bool
	}{
		{"no-client-cert", tls.NoClientCert, nil, true},
		{"require-any-client-cert without certificate", tls.RequireAnyClientCert, nil, false},
		{"require-any-client-cert with untrusted certificate", tls.RequireAnyClientCert, untrustedClient, true},
		{"verify-client-cert-if-given without certificate", tls.VerifyClientCertIfGiven, nil, true},
		{"verify-client-cert-if-given with untrusted certificate", tls.VerifyClientCertIfGiven, untrustedClient, false},
		{"require-and-verify-client-cert without certificate", tls.RequireAndVerifyClientCert, nil, false},
		{"require-and-verify-client-cert with untrusted certificate", tls.RequireAndVerifyClientCert, untrustedClient, false},
		{"require-and-verify-client-cert with trusted certificate", tls.RequireAndVerifyClientCert, client, true},
	} {
		// the server verifies client certificates using ca-certificates-data
		srvCfg := mustGoTLSConfig(t, TLSConfig{
			CertData:           server.certPEM,
			KeyData:            server.keyPEM,
			CACertificatesData: ca.certPEM,
			ClientAuth:         TLSClientAuthType(tc.clientAuth),
		})
		cli := TLSConfig{CACertificatesData: ca.certPEM, ServerName: "server.example.com"}
		if tc.clientCert != nil {
			cli.CertData, cli.KeyData = tc.clientCert.certPEM, tc.clientCert.keyPEM
		}
		cliCfg := mustGoTLSConfig(t, cli)
		if tc.clientCert == untrustedClient {
			// Go clients only send certificates issued by one of the CAs the server asks for,
			// so the untrusted certificate must be forced onto the server.
			cert := cliCfg.Certificates[0]
			cliCfg.Certificates = nil
			cliCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
		}
		_, err := handshake(t, srvCfg, cliCfg)
		if tc.wantOK && err != nil {
			t.Errorf("%s: handshake failed: %v", tc.name, err)
		} else if !tc.wantOK && err == nil {
			t.Errorf("%s: handshake succeeded, want error", tc.name)
		}
	}
}

func TestSessionTickets(t *testing.T) {
	ca := newTestCert(t, "ca", nil, true)
	server := newTestCert(t, "server.example.com", ca, false)
	const key1 = "b947e39f50e20351bdd81046e20fff7948d359a3aec391719d60645c5972cc77"
	const key2 = "4fc7a56c1e1bd4c80b4b7b7a7b0e4f4c9c3e6f5d1a2b3c4d5e6f708192a3b4c5"

	newServerCfg := func(sessionTickets bool, key string) *tls.Config {
		cfg := TLSConfig{CertData: server.certPEM, KeyData: server.keyPEM, SessionTickets: sessionTickets}
		if key != "" {
			if err := cfg.SessionTicketKey.FromString(key); err != nil {
				t.Fatal(err)
			}
		}
		return mustGoTLSConfig(t, cfg)
	}

	for _, version := range []TLSProtocolVersion{tls.VersionTLS12, tls.VersionTLS13} {
		for _, tc := range []struct {
			name                 string
			sessionTickets       bool
			clientSessionTickets bool
			key1, key2           string
			wantResumed          bool
		}{
			{"session tickets disabled on the servers", false, true, key1, key1, false},
			{"session tickets disabled on the client", true, false, key1, key1, false},
			{"same session-ticket-key", true, true, key1, key1, true},
			{"different session-ticket-keys", true, true, key1, key2, false},
			{"random session ticket keys", true, true, "", "", false},
		} {
			name := version.String() + ": " + tc.name
			// two servers which share the session ticket key could resume each others sessions
			srv1 := newServerCfg(tc.sessionTickets, tc.key1)
			srv2 := newServerCfg(tc.sessionTickets, tc.key2)
			// session-tickets also applies to clients, they don't offer to resume sessions without it
			cliCfg := mustGoTLSConfig(t, TLSConfig{
				CACertificatesData: ca.certPEM,
				ServerName:         "server.example.com",
				MaxVersion:         version,
				SessionTickets:     tc.clientSessionTickets,
			})
			cliCfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)

			if _, err := handshake(t, srv1, cliCfg); err != nil {
				t.Errorf("%s: first handshake failed: %v", name, err)
				continue
			}
			state, err := handshake(t, srv2, cliCfg)
			if err != nil {
				t.Errorf("%s: second handshake failed: %v", name, err)
				continue
			}
			if state.DidResume != tc.wantResumed {
				t.Errorf("%s: DidResume = %v, want %v", name, state.DidResume, tc.wantResumed)
			}
		}
	}
}

func TestErrorsAreWrapped(t *testing.T) {
	server := newTestCert(t, "server.example.com", nil, false)
	keyFile := writeTestFile(t, "key.pem", server.keyPEM)
	missing := filepath.Join(t.TempDir(), "missing.pem")

	for name, cfg := range map[string]TLSConfig{
		"certificate":     {CertFile: missing, KeyFile: keyFile},
		"ca-certificates": {CACertificatesFile: []string{missing}},
	} {
		_, err := cfg.ToGoTLSConfig()
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: ToGoTLSConfig() = %v, want an error wrapping fs.ErrNotExist", name, err)
		}
	}

	var key TLSSessionTicketKey
	var invalidByte hex.InvalidByteError
	if err := key.FromString("zz"); !errors.As(err, &invalidByte) {
		t.Errorf("FromString(\"zz\") = %v, want an error wrapping hex.InvalidByteError", err)
	}
}
