// Package secure provides the identity and transport layer shared by the
// rokey serve and connect commands: ML-DSA-87 identity keys, SPKI
// fingerprints, mutual TLS 1.3 configs that pin the peer's fingerprint and
// the cryptographic profile, and QUIC listen/dial with optional UDP hole
// punching.
//
// Adapted from github.com/josephcopenhaver/bareshare (MIT, see LICENSE in
// this directory).
package secure

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// AppName names the key directory (~/.<AppName>) and the ALPN protocol.
const AppName = "rokey"

// keyPEMType is the PEM block type of a stored identity key: PKCS #8.
const keyPEMType = "PRIVATE KEY"

// KeyDir returns the directory holding the persistent key pair.
func KeyDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "."+AppName)
}

// KeyPath returns the path of the persistent key pair.
func KeyPath() string {
	return filepath.Join(KeyDir(), "key.pem")
}

// generateKey creates a new ML-DSA-87 identity key in memory.
func generateKey() (*mldsa.PrivateKey, error) {
	key, err := mldsa.GenerateKey(profileSignature())
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", profileSignature(), err)
	}
	return key, nil
}

// GenerateEphemeralKey creates a new identity key in memory without
// persisting it.
func GenerateEphemeralKey() (*mldsa.PrivateKey, error) {
	return generateKey()
}

// parseKey decodes a PEM-encoded PKCS #8 identity key and checks that it is
// the profile's parameter set.
func parseKey(data []byte) (*mldsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM")
	}
	if block.Type != keyPEMType {
		return nil, fmt.Errorf("unexpected PEM block type %q, want %q", block.Type, keyPEMType)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, want %s", parsed, profileSignature())
	}
	if got := key.PublicKey().Parameters(); got != profileSignature() {
		return nil, fmt.Errorf("key is %s, want %s", got, profileSignature())
	}
	return key, nil
}

// marshalKey encodes an identity key as PEM-wrapped PKCS #8.
func marshalKey(key *mldsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: der}), nil
}

// storeKey writes an identity key to KeyPath, readable only by the owner.
func storeKey(key *mldsa.PrivateKey) error {
	dir := KeyDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := secureKeyDir(dir); err != nil {
		return err
	}
	pemData, err := marshalKey(key)
	if err != nil {
		return err
	}
	return writeKeyFile(KeyPath(), pemData)
}

// LoadKeyFromFile loads an identity key from the given PEM file.
func LoadKeyFromFile(path string) (*mldsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}
	key, err := parseKey(data)
	if err != nil {
		return nil, fmt.Errorf("key file %s cannot be used: %w; it must hold an %s private key in PKCS #8 PEM form", path, err, profileSignature())
	}
	return key, nil
}

// LoadOrCreateKey loads the persistent identity key from KeyPath, generating
// a new one if it doesn't exist.
//
// A new key is created only when no key file exists. A file that cannot be
// read or parsed is never replaced here: the user's peers may hold its
// fingerprint, so replacing it has to be a deliberate step (rotate-key).
func LoadOrCreateKey() (*mldsa.PrivateKey, error) {
	path := KeyPath()

	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		key, err := parseKey(data)
		if err != nil {
			return nil, fmt.Errorf("key file %s cannot be used: %w; run `%s rotate-key` to replace it, then share the new fingerprint with your peers", path, err, AppName)
		}
		fmt.Fprintf(os.Stderr, "Used existing %s key pair in %s\n", profileSignature(), path)
		return key, nil
	case !errors.Is(err, fs.ErrNotExist):
		// The file is there but cannot be read. Creating a key now would
		// overwrite it, so stop instead.
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}

	key, err := generateKey()
	if err != nil {
		return nil, err
	}
	if err := storeKey(key); err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "Generated new %s key pair in %s\n", profileSignature(), path)
	return key, nil
}

// RotateKey generates a new identity key, replacing the existing one. It
// returns the new key and the old fingerprint (empty if there was no prior
// key or it could not be read; the latter also prints a warning).
func RotateKey() (newKey *mldsa.PrivateKey, oldFP string, err error) {
	path := KeyPath()

	// Load the existing key to capture the old fingerprint. Replacing the
	// file is the point of this command, so an unusable file does not stop
	// it, but the user is told that something unrecognised is being
	// discarded and why.
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		old, err := parseKey(data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: replacing %s, which could not be read as a key (%v); its fingerprint is unknown\n", path, err)
		} else {
			oldFP = Fingerprint(old.PublicKey())
		}
	case !errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(os.Stderr, "Warning: replacing %s, which could not be read (%v); its fingerprint is unknown\n", path, err)
	}

	key, err := generateKey()
	if err != nil {
		return nil, "", err
	}
	if err := storeKey(key); err != nil {
		return nil, "", err
	}
	return key, oldFP, nil
}

// LoadKey resolves the -key-file flag convention shared by both commands:
//
//	""      generate an ephemeral key for this process only
//	"."     use (or create) the persistent key at KeyPath
//	<path>  load the key at that path
func LoadKey(keyFile string) (*mldsa.PrivateKey, error) {
	switch keyFile {
	case "":
		key, err := GenerateEphemeralKey()
		if err != nil {
			return nil, err
		}
		fmt.Fprintln(os.Stderr, "Using ephemeral key pair (this process only)")
		return key, nil
	case ".":
		return LoadOrCreateKey()
	default:
		return LoadKeyFromFile(keyFile)
	}
}

// Fingerprint returns the SHA-384 digest of the SPKI-encoded public key in
// unpadded base64url (the URL-safe alphabet, no "=" padding).
func Fingerprint(pub *mldsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(fmt.Errorf("marshal public key: %w", err))
	}
	hash := sha512.Sum384(der)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// makeTLSCert creates an ephemeral self-signed certificate from the identity
// key.
func makeTLSCert(key *mldsa.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, nil
}

// verifyPeerFingerprint checks that the peer's certificate carries an
// identity key of the profile's parameter set, is self-signed with it, and
// matches the expected fingerprint.
func verifyPeerFingerprint(rawCerts [][]byte, expectedFP string) error {
	if len(rawCerts) == 0 {
		return fmt.Errorf("peer presented no certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("parse peer certificate: %w", err)
	}

	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("peer key is %s, only %s is allowed", cert.PublicKeyAlgorithm, profileSignature())
	}
	if got := pub.Parameters(); got != profileSignature() {
		return fmt.Errorf("peer key is %s, only %s is allowed", got, profileSignature())
	}
	if cert.SignatureAlgorithm != profileCertSignature {
		return fmt.Errorf("peer certificate is signed with %s, only %s is allowed", cert.SignatureAlgorithm, profileCertSignature)
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return fmt.Errorf("peer certificate is not signed by its own key: %w", err)
	}

	// Compare in constant time so the time a rejection takes says nothing
	// about how many leading characters matched. The detailed error below
	// stays local: crypto/tls sends the peer only a bad_certificate alert
	// and quic-go puts no reason phrase on that close.
	if fp := Fingerprint(pub); subtle.ConstantTimeCompare([]byte(fp), []byte(expectedFP)) != 1 {
		return fmt.Errorf("peer fingerprint MISMATCH\n  expected: %s\n  got:      %s", expectedFP, fp)
	}
	return nil
}
