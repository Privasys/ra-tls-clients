package ratls

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// Privasys fleet trust anchors.
//
// Every enclave enrolled on the Privasys platform serves an RA-TLS leaf
// certificate issued by the Privasys Intermediate CA of its environment
// (production or development), which is staged into the enclave at
// approval time. Requiring the presented chain to reach a production anchor
// (or, with Options.AcceptDevelopmentFleet, a development one) confines
// acceptance to enclaves Privasys provisioned: a genuine
// TEE elsewhere running the same measured image, or one whose attestation
// key has leaked, cannot present a leaf that chains here. The quote checks
// (measurements, OIDs, report_data binding) are unchanged; the
// chain check is a fleet-membership check layered on top of them.
//
// Hostname verification is deliberately not part of the chain check:
// RA-TLS peers are commonly dialled by IP, and the identity a relying party
// cares about is the quote and the app identity in the certificate, not the
// DNS name.

//go:embed anchors/privasys-intermediate-ca.pem
var privasysIntermediateCAPEM []byte

// privasysIntermediateCADevPEM holds every development intermediate CA in use.
// Several may follow each other in the file while one replaces another; they
// are told apart by key, never by name.
//
//go:embed anchors/privasys-intermediate-ca-dev.pem
var privasysIntermediateCADevPEM []byte

// ErrTestPlatform is returned by Connect when the server belongs to the
// Privasys test platform and the client accepts production only.
var ErrTestPlatform = errors.New("RA-TLS: this server is on the Privasys test platform, and this client accepts production only. To accept the test platform, set AcceptDevelopmentFleet.")

// PrivasysTrustAnchors returns the embedded Privasys production intermediate
// CA: the default anchors of a connection. The test platform's machines do not
// chain to it; see PrivasysDevelopmentTrustAnchors.
func PrivasysTrustAnchors() (*x509.CertPool, error) {
	return embeddedAnchors(privasysIntermediateCAPEM)
}

// PrivasysDevelopmentTrustAnchors returns the embedded intermediate CAs of the
// Privasys test platform, and only those. Connect accepts them, in addition to
// production, with Options.AcceptDevelopmentFleet.
func PrivasysDevelopmentTrustAnchors() (*x509.CertPool, error) {
	return embeddedAnchors(privasysIntermediateCADevPEM)
}

func embeddedAnchors(pems ...[]byte) (*x509.CertPool, error) {
	pool, n, err := anchorPool(bytes.Join(pems, []byte("\n")))
	if err != nil || n == 0 {
		return nil, fmt.Errorf("embedded Privasys trust anchor is not a valid PEM certificate")
	}
	return pool, nil
}

// connectAnchors returns the anchors of a connection. testPlatform is the
// development set when the connection does not accept it, only so that a
// refusal can say so (explainTestPlatform); it never makes a chain acceptable.
func connectAnchors(opts *Options) (anchors, testPlatform *x509.CertPool, err error) {
	if opts.AcceptDevelopmentFleet {
		if opts.CACertPath != "" {
			return nil, nil, errors.New("ratls: AcceptDevelopmentFleet cannot be combined with CACertPath, which replaces the Privasys anchors")
		}
		if opts.Trust == TrustPublic {
			return nil, nil, errors.New("ratls: AcceptDevelopmentFleet cannot be combined with Trust=public, which accepts no Privasys anchor")
		}
		anchors, err = embeddedAnchors(privasysIntermediateCAPEM, privasysIntermediateCADevPEM)
		return anchors, nil, err
	}
	if opts.CACertPath != "" {
		anchors, err = trustAnchorsFromFile(opts.CACertPath)
		return anchors, nil, err
	}
	if anchors, err = PrivasysTrustAnchors(); err != nil {
		return nil, nil, err
	}
	testPlatform, err = PrivasysDevelopmentTrustAnchors()
	return anchors, testPlatform, err
}

// explainTestPlatform wraps a chain check so that a chain it refused is
// reported as ErrTestPlatform when it reaches the test platform's anchors.
// The chain stays refused either way.
func explainTestPlatform(check func([][]byte, [][]*x509.Certificate) error, testPlatform *x509.CertPool) func([][]byte, [][]*x509.Certificate) error {
	if testPlatform == nil {
		return check
	}
	return func(rawCerts [][]byte, verified [][]*x509.Certificate) error {
		err := check(rawCerts, verified)
		if err != nil && verifyFleetChain(testPlatform)(rawCerts, nil) == nil {
			return ErrTestPlatform
		}
		return err
	}
}

// trustAnchorsFromFile loads every certificate in a PEM file as a trust
// anchor (a root or an intermediate CA).
func trustAnchorsFromFile(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	pool, n, err := anchorPool(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if n == 0 {
		return nil, fmt.Errorf("no PEM certificate in CA cert file %s", path)
	}
	return pool, nil
}

// anchorPool returns every certificate of a PEM bundle as an anchor, and how
// many there are. A certificate that does not parse is an error.
func anchorPool(rest []byte) (*x509.CertPool, int, error) {
	pool := x509.NewCertPool()
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, err
		}
		pool.AddCert(cert)
		n++
	}
	return pool, n, nil
}

// verifyFleetChain returns a VerifyPeerCertificate callback that requires
// the presented certificate chain to reach one of the trust anchors,
// without hostname verification. It is used with InsecureSkipVerify=true,
// which only disables the standard library's own verification so that this
// callback can perform the chain check instead.
func verifyFleetChain(anchors *x509.CertPool) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("RA-TLS: server presented no certificate")
		}
		certs := make([]*x509.Certificate, 0, len(rawCerts))
		for i, raw := range rawCerts {
			c, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("RA-TLS: parse peer certificate %d: %w", i, err)
			}
			certs = append(certs, c)
		}
		intermediates := x509.NewCertPool()
		for _, c := range certs[1:] {
			intermediates.AddCert(c)
		}
		_, err := certs[0].Verify(x509.VerifyOptions{
			Roots:         anchors,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			return fmt.Errorf("RA-TLS: certificate chain does not reach a trusted Privasys fleet anchor: %w", err)
		}
		return nil
	}
}
