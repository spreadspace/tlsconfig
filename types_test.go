package tlsconfig

import (
	"crypto/tls"
	"strings"
	"testing"
)

// textType is implemented by all types of this package which are used in configuration files.
type textType interface {
	String() string
	MarshalText() ([]byte, error)
}

// checkRoundTrip checks that what String() and MarshalText() return for v is accepted by
// UnmarshalText() of a fresh value and results in the same value.
func checkRoundTrip[T comparable, P interface {
	*T
	UnmarshalText([]byte) error
}](t *testing.T, v T) {
	t.Helper()
	tv, ok := any(v).(textType)
	if !ok {
		t.Fatalf("%T does not implement String() and MarshalText()", v)
	}
	text, err := tv.MarshalText()
	if err != nil {
		t.Errorf("MarshalText(%v): %v", v, err)
		return
	}
	if string(text) != tv.String() {
		t.Errorf("MarshalText(%v) = %q, but String() = %q", v, text, tv.String())
	}
	var got T
	if err := P(&got).UnmarshalText(text); err != nil {
		t.Errorf("UnmarshalText(%q): %v", text, err)
	} else if got != v {
		t.Errorf("UnmarshalText(%q) = %v, want %v", text, got, v)
	}
}

func TestTLSProtocolVersion(t *testing.T) {
	for _, tc := range []struct {
		version uint16
		names   []string
	}{
		{tls.VersionSSL30, []string{"SSLv3", "sslv3"}}, //nolint:staticcheck // SSLv3 is still accepted in configuration files
		{tls.VersionTLS10, []string{"TLSv1", "tlsv1"}},
		{tls.VersionTLS11, []string{"TLSv1.1", "tlsv1.1"}},
		{tls.VersionTLS12, []string{"TLSv1.2", "TLSV1.2", "tlsv1.2"}},
		{tls.VersionTLS13, []string{"TLSv1.3", "tlsv1.3"}},
	} {
		for _, name := range tc.names {
			var pv TLSProtocolVersion
			if err := pv.FromString(name); err != nil {
				t.Errorf("FromString(%q): %v", name, err)
			} else if uint16(pv) != tc.version {
				t.Errorf("FromString(%q) = %#04x, want %#04x", name, uint16(pv), tc.version)
			}
		}
		checkRoundTrip(t, TLSProtocolVersion(tc.version))
	}

	// the zero value means that the default of Go is used, it is represented by an empty string
	var pv TLSProtocolVersion = tls.VersionTLS12
	if err := pv.FromString(""); err != nil {
		t.Errorf("FromString(\"\"): %v", err)
	} else if pv != 0 {
		t.Errorf("FromString(\"\") = %#04x, want 0", uint16(pv))
	}
	if s := TLSProtocolVersion(0).String(); s != "" {
		t.Errorf("String() of 0 = %q, want \"\"", s)
	}
	checkRoundTrip(t, TLSProtocolVersion(0))

	for _, name := range []string{"TLSv1.0", "TLSv1.4", "TLS1.2", "SSLv2", "TLSv1.2 ", " "} {
		var pv TLSProtocolVersion
		if err := pv.FromString(name); err == nil {
			t.Errorf("FromString(%q) = %v, want error", name, pv)
		}
	}
}

func TestTLSCipherSuite(t *testing.T) {
	// every cipher suite Go knows about must be supported
	var all []*tls.CipherSuite
	all = append(all, tls.CipherSuites()...)
	all = append(all, tls.InsecureCipherSuites()...)
	for _, suite := range all {
		cs := TLSCipherSuite(suite.ID)
		if strings.HasPrefix(cs.String(), "unknown") {
			t.Errorf("cipher suite %s is not supported", suite.Name)
			continue
		}
		// the names are the ones of Go without the leading TLS_, except for the TLSv1.3-only suites
		want := strings.TrimPrefix(suite.Name, "TLS_")
		if len(suite.SupportedVersions) == 1 && suite.SupportedVersions[0] == tls.VersionTLS13 {
			want = suite.Name
		}
		if cs.String() != want {
			t.Errorf("String() of %s = %q, want %q", suite.Name, cs.String(), want)
		}
		checkRoundTrip(t, cs)
	}

	for _, tc := range []struct {
		name string
		id   uint16
	}{
		{"ecdhe_rsa_with_aes_128_gcm_sha256", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		{"ECDHE-RSA-WITH-AES-128-GCM-SHA256", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		{"ECDHE_RSA_WITH_CHACHA20_POLY1305", tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		{"ECDHE_ECDSA_WITH_CHACHA20_POLY1305", tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256},
		{"tls-aes-256-gcm-sha384", tls.TLS_AES_256_GCM_SHA384},
	} {
		var cs TLSCipherSuite
		if err := cs.FromString(tc.name); err != nil {
			t.Errorf("FromString(%q): %v", tc.name, err)
		} else if uint16(cs) != tc.id {
			t.Errorf("FromString(%q) = %v, want %v", tc.name, cs, TLSCipherSuite(tc.id))
		}
	}

	for _, name := range []string{"", "AES_128_GCM_SHA256", "ECDHE_RSA_WITH_AES_128_GCM", "RSA_WITH_NULL_SHA"} {
		var cs TLSCipherSuite
		if err := cs.FromString(name); err == nil {
			t.Errorf("FromString(%q) = %v, want error", name, cs)
		}
	}
}

func TestTLSClientAuthType(t *testing.T) {
	for _, tc := range []struct {
		auth tls.ClientAuthType
		name string
	}{
		{tls.NoClientCert, "no-client-cert"},
		{tls.RequestClientCert, "request-client-cert"},
		{tls.RequireAnyClientCert, "require-any-client-cert"},
		{tls.VerifyClientCertIfGiven, "verify-client-cert-if-given"},
		{tls.RequireAndVerifyClientCert, "require-and-verify-client-cert"},
	} {
		for _, name := range []string{tc.name, strings.ToUpper(tc.name)} {
			var a TLSClientAuthType
			if err := a.FromString(name); err != nil {
				t.Errorf("FromString(%q): %v", name, err)
			} else if tls.ClientAuthType(a) != tc.auth {
				t.Errorf("FromString(%q) = %v, want %v", name, tls.ClientAuthType(a), tc.auth)
			}
		}
		if got := TLSClientAuthType(tc.auth).String(); got != tc.name {
			t.Errorf("String() of %v = %q, want %q", tc.auth, got, tc.name)
		}
		checkRoundTrip(t, TLSClientAuthType(tc.auth))
	}

	for _, name := range []string{"", "none", "require", "require_and_verify_client_cert"} {
		var a TLSClientAuthType
		if err := a.FromString(name); err == nil {
			t.Errorf("FromString(%q) = %v, want error", name, a)
		}
	}
}

func TestTLSSessionTicketKey(t *testing.T) {
	const keyHex = "b947e39f50e20351bdd81046e20fff7948d359a3aec391719d60645c5972cc77"

	for _, str := range []string{keyHex, strings.ToUpper(keyHex)} {
		var key TLSSessionTicketKey
		if err := key.FromString(str); err != nil {
			t.Errorf("FromString(%q): %v", str, err)
			continue
		}
		if key[0] != 0xb9 || key[31] != 0x77 {
			t.Errorf("FromString(%q) = %v, decoded wrongly", str, key)
		}
		if key.String() != keyHex {
			t.Errorf("String() = %q, want %q", key.String(), keyHex)
		}
		checkRoundTrip(t, key)
	}
	checkRoundTrip(t, TLSSessionTicketKey{})

	for _, str := range []string{
		"",
		keyHex[:62],         // 31 bytes
		keyHex + "00",       // 33 bytes
		keyHex[:63],         // odd number of digits
		"x" + keyHex[1:],    // not hex
		keyHex[:60] + " 77", // whitespace
	} {
		var key TLSSessionTicketKey
		if err := key.FromString(str); err == nil {
			t.Errorf("FromString(%q) = %v, want error", str, key)
		}
	}
}
