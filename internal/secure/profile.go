package secure

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
)

// The cryptographic profile. Every pinned algorithm lives in this file so a
// future change touches one place. The values are the CNSA 2.0 choices:
// ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384.
const (
	// profileTLSVersion is the only TLS version accepted.
	profileTLSVersion = tls.VersionTLS13

	// profileKeyExchange is the only key exchange group offered or accepted:
	// pure ML-KEM-1024 (FIPS 203).
	profileKeyExchange = tls.MLKEM1024

	// profileCipherSuite is the only cipher suite accepted. It also fixes the
	// handshake hash and key derivation to SHA-384. crypto/tls has no setting
	// for TLS 1.3 cipher suites, so tls13pin.go enforces this one.
	profileCipherSuite = tls.TLS_AES_256_GCM_SHA384

	// profileCertSignature is the only signature algorithm accepted on a
	// peer's certificate.
	profileCertSignature = x509.MLDSA87

	// FingerprintLen is the length of a fingerprint: a SHA-384 digest in
	// unpadded base64url.
	FingerprintLen = 64
)

// profileSignature returns the only identity key parameter set accepted:
// ML-DSA-87 (FIPS 204).
func profileSignature() mldsa.Parameters {
	return mldsa.MLDSA87()
}

// checkProfile fails unless the negotiated session matches the profile
// exactly. It runs as tls.Config.VerifyConnection on both peers, so a
// mismatch aborts the handshake before any stream exists. It is also what
// makes the cipher suite pin safe: if a Go release ever changes the internals
// the pin relies on, connections fail here instead of quietly using a weaker
// suite.
func checkProfile(cs tls.ConnectionState) error {
	if cs.Version != profileTLSVersion {
		return fmt.Errorf("session uses %s, only %s is allowed", tls.VersionName(cs.Version), tls.VersionName(profileTLSVersion))
	}
	if cs.CurveID != profileKeyExchange {
		return fmt.Errorf("session uses key exchange %s, only %s is allowed", cs.CurveID, profileKeyExchange)
	}
	if cs.CipherSuite != profileCipherSuite {
		return fmt.Errorf("session uses cipher suite %s, only %s is allowed", tls.CipherSuiteName(cs.CipherSuite), tls.CipherSuiteName(profileCipherSuite))
	}
	if cs.DidResume {
		return fmt.Errorf("session was resumed, which is not allowed")
	}
	return nil
}

// DescribeSession renders the negotiated parameters of an established
// session for the log.
func DescribeSession(cs tls.ConnectionState) string {
	return fmt.Sprintf("%s, key exchange %s, cipher %s, identity %s",
		tls.VersionName(cs.Version), cs.CurveID, tls.CipherSuiteName(cs.CipherSuite), profileSignature())
}

// CheckPeerKey validates a -peer-key flag value before any network I/O.
func CheckPeerKey(fp string) error {
	if len(fp) != FingerprintLen {
		return fmt.Errorf("-peer-key must be a %d-character fingerprint, got %d characters", FingerprintLen, len(fp))
	}
	return nil
}
