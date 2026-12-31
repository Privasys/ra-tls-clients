package ratls

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
)

func TestResolveTrust(t *testing.T) {
	cases := []struct {
		name    string
		opts    Options
		public  bool
		wantErr string
	}{
		{"auto attested", Options{}, false, ""},
		{"fleet attested", Options{Trust: TrustFleet}, false, ""},
		{"attested with CA", Options{CACertPath: "x.pem"}, false, ""},
		{"attested, test platform", Options{AcceptDevelopmentFleet: true}, false, ""},
		{"public attested", Options{Trust: TrustPublic}, false, "Trust=public"},
		{"auto none", Options{Attestation: AttestationNone}, true, ""},
		{"public none", Options{Attestation: AttestationNone, Trust: TrustPublic}, true, ""},
		{"fleet none", Options{Attestation: AttestationNone, Trust: TrustFleet}, false, "Trust=fleet"},
		{"none with CA", Options{Attestation: AttestationNone, CACertPath: "x.pem"}, false, "CACertPath"},
		{"none, test platform", Options{Attestation: AttestationNone, AcceptDevelopmentFleet: true}, false, "AcceptDevelopmentFleet"},
	}
	for _, c := range cases {
		public, err := resolveTrust(&c.opts)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v", c.name, err)
			}
			continue
		}
		if err != nil || public != c.public {
			t.Errorf("%s: public=%v err=%v", c.name, public, err)
		}
	}
}

// Without evidence a fleet certificate is refused, of either platform and
// even for the name it carries: any enclave could answer for any other.
func TestNoneRefusesAFleetCertificate(t *testing.T) {
	other, _ := testCA(t, "Other CA")
	for _, trust := range []TrustSelection{TrustAuto, TrustPublic} {
		for _, dev := range []bool{false, true} {
			srv := startReattestServer(t)
			if dev {
				useAnchors(t, pemOf(other), serverCA(t, srv))
			} else {
				useAnchors(t, serverCA(t, srv), pemOf(other))
			}
			cli, err := Connect("127.0.0.1", srv.port, &Options{ServerName: "enclave.test", Attestation: AttestationNone, Trust: trust})
			if err == nil {
				cli.Close()
				t.Fatalf("trust=%v dev=%v: a fleet certificate was accepted without evidence", trust, dev)
			}
			if !errors.Is(err, ErrFleetWithoutEvidence) {
				t.Fatalf("trust=%v dev=%v: %v", trust, dev, err)
			}
		}
	}
}

// Without evidence the public PKI decides, host name included.
func TestNoneChecksThePublicPKIAndTheName(t *testing.T) {
	ca, key := testCA(t, "Public CA")
	leaf := testLeaf(t, ca, key) // for enclave.example.invalid
	publicRoots = x509.NewCertPool()
	publicRoots.AddCert(ca)
	t.Cleanup(func() { publicRoots = nil })
	for name, wantOK := range map[string]bool{"enclave.example.invalid": true, "other.example.invalid": false} {
		check, err := serverChainCheck(&Options{Attestation: AttestationNone}, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := check([][]byte{leaf, ca.Raw}, nil); (err == nil) != wantOK || errors.Is(err, ErrFleetWithoutEvidence) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An attested connection does not accept that public certificate.
	check, err := serverChainCheck(&Options{}, "enclave.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if err := check([][]byte{leaf, ca.Raw}, nil); err == nil || !strings.Contains(err.Error(), "fleet anchor") {
		t.Fatalf("a public certificate on an attested connection: %v", err)
	}
}
