package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

//********** ProtocolVersion

type TLSProtocolVersion uint16

// String returns the name of the protocol version. The zero value, which means that the
// default of Go is used, is returned as an empty string.
func (pv TLSProtocolVersion) String() string {
	switch pv {
	case 0:
		return ""
	case tls.VersionSSL30: //nolint:staticcheck // not supported by Go anymore, but still accepted in configuration files
		return "SSLv3"
	case tls.VersionTLS10:
		return "TLSv1"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	}
	return "unknown tls protocol"
}

// FromString parses the name of a protocol version. An empty string results in the zero
// value, which means that the default of Go is used.
func (pv *TLSProtocolVersion) FromString(str string) (err error) {
	switch strings.ToUpper(str) {
	case "":
		*pv = 0
	case "SSLV3":
		*pv = tls.VersionSSL30 //nolint:staticcheck // not supported by Go anymore, but still accepted in configuration files
	case "TLSV1":
		*pv = tls.VersionTLS10
	case "TLSV1.1":
		*pv = tls.VersionTLS11
	case "TLSV1.2":
		*pv = tls.VersionTLS12
	case "TLSV1.3":
		*pv = tls.VersionTLS13
	default:
		return fmt.Errorf("invalid tls protocol version: '%s'", str)
	}
	return
}

func (pv TLSProtocolVersion) MarshalText() (data []byte, err error) {
	data = []byte(pv.String())
	return
}

func (pv *TLSProtocolVersion) UnmarshalText(data []byte) (err error) {
	return pv.FromString(string(data))
}

//********** CipherSuite

type TLSCipherSuite uint16

func (cs TLSCipherSuite) String() string {
	switch uint16(cs) {
	// TLS 1.0 - 1.2 cipher suites.
	case tls.TLS_RSA_WITH_RC4_128_SHA:
		return "RSA_WITH_RC4_128_SHA"
	case tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		return "RSA_WITH_3DES_EDE_CBC_SHA"
	case tls.TLS_RSA_WITH_AES_128_CBC_SHA:
		return "RSA_WITH_AES_128_CBC_SHA"
	case tls.TLS_RSA_WITH_AES_256_CBC_SHA:
		return "RSA_WITH_AES_256_CBC_SHA"
	case tls.TLS_RSA_WITH_AES_128_CBC_SHA256:
		return "RSA_WITH_AES_128_CBC_SHA256"
	case tls.TLS_RSA_WITH_AES_128_GCM_SHA256:
		return "RSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_RSA_WITH_AES_256_GCM_SHA384:
		return "RSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA:
		return "ECDHE_ECDSA_WITH_RC4_128_SHA"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
		return "ECDHE_ECDSA_WITH_AES_128_CBC_SHA"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
		return "ECDHE_ECDSA_WITH_AES_256_CBC_SHA"
	case tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA:
		return "ECDHE_RSA_WITH_RC4_128_SHA"
	case tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:
		return "ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
	case tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:
		return "ECDHE_RSA_WITH_AES_128_CBC_SHA"
	case tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:
		return "ECDHE_RSA_WITH_AES_256_CBC_SHA"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
		return "ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
	case tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
		return "ECDHE_RSA_WITH_AES_128_CBC_SHA256"
	case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		return "ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		return "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		return "ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		return "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		return "ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	case tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		return "ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	// TLS 1.3 cipher suites.
	case tls.TLS_AES_128_GCM_SHA256:
		return "TLS_AES_128_GCM_SHA256"
	case tls.TLS_AES_256_GCM_SHA384:
		return "TLS_AES_256_GCM_SHA384"
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return "TLS_CHACHA20_POLY1305_SHA256"
	}
	return "unknown tls cipher suite"
}

func (cs *TLSCipherSuite) FromString(str string) (err error) {
	switch strings.ReplaceAll(strings.ToUpper(str), "-", "_") {
	// TLS 1.0 - 1.2 cipher suites.
	case "RSA_WITH_RC4_128_SHA":
		*cs = TLSCipherSuite(tls.TLS_RSA_WITH_RC4_128_SHA)
	case "RSA_WITH_3DES_EDE_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA)
	case "RSA_WITH_AES_128_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_RSA_WITH_AES_128_CBC_SHA)
	case "RSA_WITH_AES_256_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_RSA_WITH_AES_256_CBC_SHA)
	case "RSA_WITH_AES_128_CBC_SHA256":
		*cs = TLSCipherSuite(tls.TLS_RSA_WITH_AES_128_CBC_SHA256)
	case "RSA_WITH_AES_128_GCM_SHA256":
		*cs = TLSCipherSuite(tls.TLS_RSA_WITH_AES_128_GCM_SHA256)
	case "RSA_WITH_AES_256_GCM_SHA384":
		*cs = TLSCipherSuite(tls.TLS_RSA_WITH_AES_256_GCM_SHA384)
	case "ECDHE_ECDSA_WITH_RC4_128_SHA":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA)
	case "ECDHE_ECDSA_WITH_AES_128_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA)
	case "ECDHE_ECDSA_WITH_AES_256_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)
	case "ECDHE_RSA_WITH_RC4_128_SHA":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA)
	case "ECDHE_RSA_WITH_3DES_EDE_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA)
	case "ECDHE_RSA_WITH_AES_128_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
	case "ECDHE_RSA_WITH_AES_256_CBC_SHA":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA)
	case "ECDHE_ECDSA_WITH_AES_128_CBC_SHA256":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256)
	case "ECDHE_RSA_WITH_AES_128_CBC_SHA256":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
	case "ECDHE_RSA_WITH_AES_128_GCM_SHA256":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
	case "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
	case "ECDHE_RSA_WITH_AES_256_GCM_SHA384":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
	case "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
	case "ECDHE_RSA_WITH_CHACHA20_POLY1305":
		fallthrough
	case "ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
	case "ECDHE_ECDSA_WITH_CHACHA20_POLY1305":
		fallthrough
	case "ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256":
		*cs = TLSCipherSuite(tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
	// TLS 1.3 cipher suites.
	case "TLS_AES_128_GCM_SHA256":
		*cs = TLSCipherSuite(tls.TLS_AES_128_GCM_SHA256)
	case "TLS_AES_256_GCM_SHA384":
		*cs = TLSCipherSuite(tls.TLS_AES_256_GCM_SHA384)
	case "TLS_CHACHA20_POLY1305_SHA256":
		*cs = TLSCipherSuite(tls.TLS_CHACHA20_POLY1305_SHA256)
	default:
		return fmt.Errorf("invalid tls cipher suite: '%s'", str)
	}
	return
}

func (cs TLSCipherSuite) MarshalText() (data []byte, err error) {
	data = []byte(cs.String())
	return
}

func (cs *TLSCipherSuite) UnmarshalText(data []byte) (err error) {
	return cs.FromString(string(data))
}

//********** TLSCurve

type TLSCurve tls.CurveID

func (c TLSCurve) String() string {
	switch tls.CurveID(c) {
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	case tls.X25519:
		return "x25519"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.MLKEM1024:
		return "MLKEM1024"
	}
	return "unknown tls ecdh curve"
}

func (c *TLSCurve) FromString(str string) (err error) {
	switch strings.ToLower(str) {
	case "prime256v1":
		fallthrough
	case "secp256r1":
		*c = TLSCurve(tls.CurveP256)
	case "prime384v1":
		fallthrough
	case "secp384r1":
		*c = TLSCurve(tls.CurveP384)
	case "prime521v1":
		fallthrough
	case "secp521r1":
		*c = TLSCurve(tls.CurveP521)
	case "x25519":
		*c = TLSCurve(tls.X25519)
	case "x25519mlkem768":
		*c = TLSCurve(tls.X25519MLKEM768)
	case "secp256r1mlkem768":
		*c = TLSCurve(tls.SecP256r1MLKEM768)
	case "secp384r1mlkem1024":
		*c = TLSCurve(tls.SecP384r1MLKEM1024)
	case "mlkem1024":
		*c = TLSCurve(tls.MLKEM1024)
	default:
		return fmt.Errorf("invalid tls ecdh curve: '%s'", str)
	}
	return
}

func (c TLSCurve) MarshalText() (data []byte, err error) {
	data = []byte(c.String())
	return
}

func (c *TLSCurve) UnmarshalText(data []byte) (err error) {
	return c.FromString(string(data))
}

//********** TLSSessionTicketKey

type TLSSessionTicketKey [32]byte

func (stk TLSSessionTicketKey) String() string {
	return hex.EncodeToString([]byte(stk[:]))
}

func (stk *TLSSessionTicketKey) FromString(str string) error {
	key, err := hex.DecodeString(str)
	if err != nil {
		return fmt.Errorf("invalid tls session ticket key: %w", err)
	}
	if len(key) != len(stk) {
		return fmt.Errorf("invalid tls session ticket key length: got %d bytes, expected %d bytes", len(key), len(stk))
	}
	copy(stk[:], key)
	return nil
}

func (stk TLSSessionTicketKey) MarshalText() (data []byte, err error) {
	data = []byte(stk.String())
	return
}

func (stk *TLSSessionTicketKey) UnmarshalText(data []byte) (err error) {
	return stk.FromString(string(data))
}

//********** TLSClientAuthType

type TLSClientAuthType int

func (t TLSClientAuthType) String() string {
	switch tls.ClientAuthType(t) {
	case tls.NoClientCert:
		return "no-client-cert"
	case tls.RequestClientCert:
		return "request-client-cert"
	case tls.RequireAnyClientCert:
		return "require-any-client-cert"
	case tls.VerifyClientCertIfGiven:
		return "verify-client-cert-if-given"
	case tls.RequireAndVerifyClientCert:
		return "require-and-verify-client-cert"
	}
	return "unknown client-cert policy"
}

func (t *TLSClientAuthType) FromString(str string) (err error) {
	switch strings.ToLower(str) {
	case "no-client-cert":
		*t = TLSClientAuthType(tls.NoClientCert)
	case "request-client-cert":
		*t = TLSClientAuthType(tls.RequestClientCert)
	case "require-any-client-cert":
		*t = TLSClientAuthType(tls.RequireAnyClientCert)
	case "verify-client-cert-if-given":
		*t = TLSClientAuthType(tls.VerifyClientCertIfGiven)
	case "require-and-verify-client-cert":
		*t = TLSClientAuthType(tls.RequireAndVerifyClientCert)
	default:
		return fmt.Errorf("invalid client-cert policy: '%s'", str)
	}
	return
}

func (t TLSClientAuthType) MarshalText() (data []byte, err error) {
	data = []byte(t.String())
	return
}

func (t *TLSClientAuthType) UnmarshalText(data []byte) (err error) {
	return t.FromString(string(data))
}

//********** TLSConfig

type TLSConfig struct {
	CertFile                 string              `json:"certificate" yaml:"certificate" toml:"certificate"`
	CertData                 string              `json:"certificate-data" yaml:"certificate-data" toml:"certificate-data"`
	KeyFile                  string              `json:"certificate-key" yaml:"certificate-key" toml:"certificate-key"`
	KeyData                  string              `json:"certificate-key-data" yaml:"certificate-key-data" toml:"certificate-key-data"`
	MinVersion               TLSProtocolVersion  `json:"min-protocol-version" yaml:"min-protocol-version" toml:"min-protocol-version"`
	MaxVersion               TLSProtocolVersion  `json:"max-protocol-version" yaml:"max-protocol-version" toml:"max-protocol-version"`
	CipherSuites             []TLSCipherSuite    `json:"ciphers" yaml:"ciphers" toml:"ciphers"`
	PreferServerCipherSuites bool                `json:"prefer-server-ciphers" yaml:"prefer-server-ciphers" toml:"prefer-server-ciphers"` // ignored by Go since go 1.18, kept so existing configuration files can still be read
	CurvePreferences         []TLSCurve          `json:"ecdh-curves" yaml:"ecdh-curves" toml:"ecdh-curves"`
	SessionTickets           bool                `json:"session-tickets" yaml:"session-tickets" toml:"session-tickets"`
	SessionTicketKey         TLSSessionTicketKey `json:"session-ticket-key" yaml:"session-ticket-key" toml:"session-ticket-key"`
	InsecureSkipVerify       bool                `json:"insecure-skip-verify" yaml:"insecure-skip-verify" toml:"insecure-skip-verify"`
	CACertificatesFile       []string            `json:"ca-certificates" yaml:"ca-certificates" toml:"ca-certificates"`
	CACertificatesData       string              `json:"ca-certificates-data" yaml:"ca-certificates-data" toml:"ca-certificates-data"`
	ServerName               string              `json:"server-name" yaml:"server-name" toml:"server-name"`
	ClientAuth               TLSClientAuthType   `json:"client-auth" yaml:"client-auth" toml:"client-auth"`
}

// loadCertificate loads the certificate and its key. Each of them can either be read from a file
// or be given directly, in any combination. It returns nil if neither of them is configured and an
// error if only one of them is.
func (t TLSConfig) loadCertificate() (*tls.Certificate, error) {
	hasCert := t.CertFile != "" || t.CertData != ""
	hasKey := t.KeyFile != "" || t.KeyData != ""
	switch {
	case !hasCert && !hasKey:
		return nil, nil
	case !hasKey:
		return nil, fmt.Errorf("certificate-key or certificate-key-data must be set if certificate or certificate-data is")
	case !hasCert:
		return nil, fmt.Errorf("certificate or certificate-data must be set if certificate-key or certificate-key-data is")
	}

	certPEM, keyPEM := []byte(t.CertData), []byte(t.KeyData)
	var err error
	if t.CertFile != "" {
		if certPEM, err = os.ReadFile(t.CertFile); err != nil {
			return nil, fmt.Errorf("failed to read certificate: %w", err)
		}
	}
	if t.KeyFile != "" {
		if keyPEM, err = os.ReadFile(t.KeyFile); err != nil {
			return nil, fmt.Errorf("failed to read certificate-key: %w", err)
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to load certificate and key: %w", err)
	}
	return &cert, nil
}

func (t TLSConfig) ToGoTLSConfig() (*tls.Config, error) {
	if t.CertFile != "" && t.CertData != "" {
		return nil, fmt.Errorf("certificate and certificate-data are mutually exclusive")
	}
	if t.KeyFile != "" && t.KeyData != "" {
		return nil, fmt.Errorf("certificate-key and certificate-key-data are mutually exclusive")
	}

	cfg := &tls.Config{}
	cert, err := t.loadCertificate()
	if err != nil {
		return nil, err
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}

	cfg.MinVersion = uint16(t.MinVersion)
	cfg.MaxVersion = uint16(t.MaxVersion)
	if t.MaxVersion != 0 && t.MaxVersion < tls.VersionTLS13 {
		for _, cert := range cfg.Certificates {
			if cert.Leaf != nil && cert.Leaf.PublicKeyAlgorithm == x509.MLDSA {
				return nil, fmt.Errorf("ML-DSA certificates can only be used with TLSv1.3, but max-protocol-version is %s", t.MaxVersion)
			}
		}
	}
	for _, cs := range t.CipherSuites {
		cfg.CipherSuites = append(cfg.CipherSuites, uint16(cs))
	}
	for _, cp := range t.CurvePreferences {
		cfg.CurvePreferences = append(cfg.CurvePreferences, tls.CurveID(cp))
	}
	cfg.SessionTicketsDisabled = !t.SessionTickets
	if t.SessionTicketKey != (TLSSessionTicketKey{}) {
		// without a key Go generates random keys and rotates them
		cfg.SetSessionTicketKeys([][32]byte{[32]byte(t.SessionTicketKey)})
	}
	cfg.InsecureSkipVerify = t.InsecureSkipVerify
	if len(t.CACertificatesFile) > 0 {
		cfg.RootCAs = x509.NewCertPool()
	}
	for _, cert := range t.CACertificatesFile {
		pemData, err := os.ReadFile(cert)
		if err != nil {
			return nil, fmt.Errorf("failed to load ca-certificate: %w", err)
		}

		ok := cfg.RootCAs.AppendCertsFromPEM(pemData)
		if !ok {
			return nil, fmt.Errorf("no ca-certificates found in file '%s'", cert)
		}
	}
	if t.CACertificatesData != "" {
		if cfg.RootCAs == nil {
			cfg.RootCAs = x509.NewCertPool()
		}
		if ok := cfg.RootCAs.AppendCertsFromPEM([]byte(t.CACertificatesData)); !ok {
			return nil, fmt.Errorf("no certificates found in ca-certificates-data")
		}
	}
	cfg.ServerName = t.ServerName
	cfg.ClientAuth = tls.ClientAuthType(t.ClientAuth)
	cfg.ClientCAs = cfg.RootCAs

	return cfg, nil
}
