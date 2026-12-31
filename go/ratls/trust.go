package ratls

import (
	"crypto/x509"
	"errors"
	"fmt"
)

// TrustSelection chooses which anchors the server chain must reach.
//
// An attested connection (deterministic or challenge mode) must chain to the
// Privasys fleet anchors, or to the certificates in Options.CACertPath: the
// evidence proves the key, the chain proves the key was minted for a member of
// the fleet, and a valid public-PKI certificate for the same name (the
// gateway's terminate path, or any CA) must not be able to stand in. A
// connection that asks for no evidence (AttestationNone) is an ordinary TLS
// connection: it must verify against the public PKI for the name it was opened
// for, as the identity provider does. It never accepts a fleet certificate:
// the fleet check ignores the host name, so without evidence any enclave could
// answer for any other (ErrFleetWithoutEvidence).
type TrustSelection int

const (
	// TrustAuto (the zero value): fleet anchors for attested modes, the system
	// roots with hostname verification for AttestationNone.
	TrustAuto TrustSelection = iota
	// TrustFleet asks for the fleet anchors (or CACertPath). It is refused
	// together with AttestationNone.
	TrustFleet
	// TrustPublic forces the system roots with hostname verification. It is
	// refused together with an attested mode.
	TrustPublic
)

func (t TrustSelection) String() string {
	switch t {
	case TrustFleet:
		return "fleet"
	case TrustPublic:
		return "public"
	default:
		return "auto"
	}
}

// ErrFleetWithoutEvidence is returned by Connect with AttestationNone when the
// server presents a Privasys fleet certificate.
var ErrFleetWithoutEvidence = errors.New("RA-TLS: this server is a Privasys enclave, and a connection without evidence cannot tell which one; use AttestationChallenge or AttestationDeterministic")

// resolveTrust reports whether the server chain is checked against the public
// PKI, for a connection without evidence, or against the fleet anchors (or the
// CACertPath certificates, which replace them), for an attested one. Never both.
func resolveTrust(opts *Options) (public bool, err error) {
	if opts.Attestation != AttestationNone {
		if opts.Trust == TrustPublic {
			return false, errors.New("ratls: Trust=public is only valid with Attestation=none (an attested connection must chain to the fleet)")
		}
		return false, nil
	}
	switch {
	case opts.Trust == TrustFleet:
		return false, errors.New("ratls: Trust=fleet needs an attested mode: without evidence a fleet certificate does not say which enclave answered")
	case opts.CACertPath != "":
		return false, errors.New("ratls: CACertPath needs an attested mode: a connection without evidence is checked against the public PKI")
	case opts.AcceptDevelopmentFleet:
		return false, errors.New("ratls: AcceptDevelopmentFleet needs an attested mode: a connection without evidence is checked against the public PKI")
	}
	return true, nil
}

// serverChainCheck returns the VerifyPeerCertificate callback of a connection.
func serverChainCheck(opts *Options, serverName string) (func(rawCerts [][]byte, _ [][]*x509.Certificate) error, error) {
	public, err := resolveTrust(opts)
	if err != nil {
		return nil, err
	}
	if !public {
		anchors, testPlatform, err := connectAnchors(opts)
		if err != nil {
			return nil, err
		}
		return explainTestPlatform(verifyFleetChain(anchors), testPlatform), nil
	}
	fleet, err := embeddedAnchors(privasysIntermediateCAPEM, privasysIntermediateCADevPEM)
	if err != nil {
		return nil, err
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		err := verifyPublicChain(rawCerts, serverName)
		// Only names the refusal; a fleet chain is refused either way.
		if err != nil && verifyFleetChain(fleet)(rawCerts, nil) == nil {
			return ErrFleetWithoutEvidence
		}
		return err
	}, nil
}

// publicRoots replaces the system roots in tests; nil means the system's.
var publicRoots *x509.CertPool

// verifyPublicChain verifies the presented chain against the system roots
// with hostname verification, as the standard library would.
func verifyPublicChain(rawCerts [][]byte, serverName string) error {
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
		Roots:         publicRoots,
		Intermediates: intermediates,
		DNSName:       serverName,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("RA-TLS: certificate chain does not verify against the public PKI for %q: %w", serverName, err)
	}
	return nil
}
