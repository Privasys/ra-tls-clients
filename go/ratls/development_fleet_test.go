package ratls

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
)

// The embedded certificates, by SHA-256 fingerprint: production alone in the
// default set, the test platform's alone in the other.
func TestEmbeddedAnchorsByFingerprint(t *testing.T) {
	for _, c := range []struct {
		name string
		pem  []byte
		want []string
	}{
		{"production", privasysIntermediateCAPEM, []string{"d716dee7cf4b779c2cc8d4ee3496f40edb4ace1bc114dc304f6152333fb372a4"}},
		{"development", privasysIntermediateCADevPEM, []string{"cd86514f1aeade29d1121f44bcf21650c6a9a9d1e203606f69865b1e2149009b"}},
	} {
		var got []string
		for rest := c.pem; ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if !cert.IsCA {
				t.Fatalf("%s: %q is not a CA certificate", c.name, cert.Subject)
			}
			h := sha256.Sum256(b.Bytes)
			got = append(got, hex.EncodeToString(h[:]))
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s anchors are %v, want %v", c.name, got, c.want)
		}
	}
	prod, err := PrivasysTrustAnchors()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := PrivasysDevelopmentTrustAnchors()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		pool *x509.CertPool
		pem  []byte
	}{{"PrivasysTrustAnchors", prod, privasysIntermediateCAPEM}, {"PrivasysDevelopmentTrustAnchors", dev, privasysIntermediateCADevPEM}} {
		want := x509.NewCertPool()
		if !want.AppendCertsFromPEM(c.pem) || !c.pool.Equal(want) {
			t.Errorf("%s does not hold exactly its own set", c.name)
		}
	}
}

func pemOf(cas ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, ca := range cas {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	}
	return out.Bytes()
}

// useAnchors replaces the embedded sets for one test.
func useAnchors(t *testing.T, production, development []byte) {
	t.Helper()
	p, d := privasysIntermediateCAPEM, privasysIntermediateCADevPEM
	privasysIntermediateCAPEM, privasysIntermediateCADevPEM = production, development
	t.Cleanup(func() { privasysIntermediateCAPEM, privasysIntermediateCADevPEM = p, d })
}

// serverCA is the CA that signs the test server's certificate.
func serverCA(t *testing.T, srv *reattestServer) []byte {
	t.Helper()
	b, err := os.ReadFile(srv.caPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Whole connections, against a server of each platform.
func TestConnectAcceptsProductionOnlyByDefault(t *testing.T) {
	other, _ := testCA(t, "Other CA")
	for _, c := range []struct {
		name          string
		serverIsDev   bool
		accept        bool
		trust         TrustSelection
		wantConnected bool
	}{
		{"production, default", false, false, TrustAuto, true},
		{"production, test platform accepted", false, true, TrustAuto, true},
		{"test platform, default", true, false, TrustAuto, false},
		{"test platform, fleet", true, false, TrustFleet, false},
		{"test platform, accepted", true, true, TrustAuto, true},
		{"test platform, accepted, fleet", true, true, TrustFleet, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := startReattestServer(t)
			if c.serverIsDev {
				useAnchors(t, pemOf(other), serverCA(t, srv))
			} else {
				useAnchors(t, serverCA(t, srv), pemOf(other))
			}
			cli, err := Connect("127.0.0.1", srv.port, &Options{
				ServerName: "enclave.test", Attestation: AttestationDeterministic,
				AcceptDevelopmentFleet: c.accept, Trust: c.trust,
			})
			if !c.wantConnected {
				if err == nil {
					cli.Close()
					t.Fatal("connected to the test platform without the option")
				}
				if !errors.Is(err, ErrTestPlatform) {
					t.Fatalf("the error does not name the test platform: %v", err)
				}
				srv.mu.Lock()
				defer srv.mu.Unlock()
				if len(srv.paths) != 0 {
					t.Fatalf("something was sent to the refused server: %v", srv.paths)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()
			if cli.TestPlatformAccepted() != c.accept || cli.InspectCert().TestPlatformAccepted != c.accept {
				t.Fatalf("TestPlatformAccepted is not %v", c.accept)
			}
		})
	}
}

// A chain that reaches neither platform keeps the ordinary error, option or not.
func TestForeignChainIsNotCalledTestPlatform(t *testing.T) {
	prod, _ := testCA(t, "Production CA")
	dev, _ := testCA(t, "Development CA")
	useAnchors(t, pemOf(prod), pemOf(dev))
	srv := startReattestServer(t)
	for _, accept := range []bool{false, true} {
		_, err := Connect("127.0.0.1", srv.port, &Options{
			ServerName: "enclave.test", Attestation: AttestationDeterministic, AcceptDevelopmentFleet: accept,
		})
		if err == nil || errors.Is(err, ErrTestPlatform) || !strings.Contains(err.Error(), "does not reach a trusted Privasys fleet anchor") {
			t.Fatalf("accept=%v: %v", accept, err)
		}
	}
}

// With its own CA file the caller has replaced the Privasys anchors, so a
// server of the test platform is just a foreign chain.
func TestOwnCADoesNotAcceptTheTestPlatform(t *testing.T) {
	srv := startReattestServer(t)
	prod, _ := testCA(t, "Production CA")
	own, _ := testCA(t, "Own CA")
	useAnchors(t, pemOf(prod), serverCA(t, srv))
	path := t.TempDir() + "/own.pem"
	if err := os.WriteFile(path, pemOf(own), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Connect("127.0.0.1", srv.port, &Options{CACertPath: path, Attestation: AttestationDeterministic})
	if err == nil || errors.Is(err, ErrTestPlatform) {
		t.Fatalf("unexpected result: %v", err)
	}
}

// The combinations that make no sense are refused before anything is dialled.
func TestAcceptDevelopmentFleetCombinations(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialled := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
			dialled <- struct{}{}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	for name, o := range map[string]*Options{
		"CACertPath":  {AcceptDevelopmentFleet: true, CACertPath: "ca.pem"},
		"TrustPublic": {AcceptDevelopmentFleet: true, Attestation: AttestationNone, Trust: TrustPublic},
	} {
		if _, err := Connect("127.0.0.1", port, o); err == nil || !strings.Contains(err.Error(), "AcceptDevelopmentFleet cannot be combined") {
			t.Errorf("%s: %v", name, err)
		}
	}
	select {
	case <-dialled:
		t.Error("a refused combination was dialled")
	default:
	}
}

// The environment does not switch the option on.
func TestEnvironmentDoesNotAcceptTheTestPlatform(t *testing.T) {
	for _, k := range []string{"ACCEPT_DEVELOPMENT_FLEET", "PRIVASYS_ACCEPT_DEVELOPMENT_FLEET", "RATLS_ACCEPT_DEVELOPMENT_FLEET"} {
		t.Setenv(k, "true")
	}
	srv := startReattestServer(t)
	prod, _ := testCA(t, "Production CA")
	useAnchors(t, pemOf(prod), serverCA(t, srv))
	if _, err := Connect("127.0.0.1", srv.port, &Options{Attestation: AttestationDeterministic}); !errors.Is(err, ErrTestPlatform) {
		t.Fatalf("unexpected result: %v", err)
	}
}

// While one development CA replaces another, both are accepted, although they
// carry the same name; without the option neither is.
func TestTwoDevelopmentCAsWithTheSameName(t *testing.T) {
	prod, _ := testCA(t, "Production CA")
	old, oldKey := testCA(t, "Development CA")
	renewed, renewedKey := testCA(t, "Development CA")
	useAnchors(t, pemOf(prod), pemOf(old, renewed))
	oldLeaf, renewedLeaf := testLeaf(t, old, oldKey), testLeaf(t, renewed, renewedKey)

	for _, accept := range []bool{false, true} {
		opts := &Options{AcceptDevelopmentFleet: accept}
		anchors, testPlatform, err := connectAnchors(opts)
		if err != nil {
			t.Fatal(err)
		}
		check := explainTestPlatform(verifyServerChain(anchors, true, false, ""), testPlatform)
		for name, chain := range map[string][][]byte{"old": {oldLeaf, old.Raw}, "renewed": {renewedLeaf, renewed.Raw}, "renewed, leaf only": {renewedLeaf}} {
			if err := check(chain, nil); (err == nil) != accept || (!accept && !errors.Is(err, ErrTestPlatform)) {
				t.Errorf("accept=%v, %s: %v", accept, name, err)
			}
		}
	}
}

// The option widens the chain check only: a development image stays refused
// by a policy that does not allow it.
func TestAcceptDevelopmentFleetDoesNotAllowDebugImages(t *testing.T) {
	leaf := testCert(t, []pkix.Extension{{Id: mustOID(OidImageProfile), Value: []byte("dev")}})
	ev := &Evidence{Mode: AttestationChallenge, TEE: "tdx", Context: make([]byte, ContextLen), Hctx: make([]byte, HctxLen)}
	rd, err := ExpectedReportData(spkiOf(t, leaf), ev)
	if err != nil {
		t.Fatal(err)
	}
	ev.Quote = tdxQuoteWith(rd)
	c := &Client{mode: ev.Mode, peerCerts: []*x509.Certificate{leaf}, evidence: ev, testPlatformAccepted: true}
	policy := &VerificationPolicy{TEE: TeeTypeTDX, QuoteVerification: confirming(t)}
	if _, err := c.VerifyCertificate(policy); err == nil {
		t.Fatal("a development image was accepted without AllowDebugImages")
	}
	policy.AllowDebugImages = true
	info, err := c.VerifyCertificate(policy)
	if err != nil {
		t.Fatal(err)
	}
	if !info.TestPlatformAccepted {
		t.Fatal("the result does not say that the test platform is accepted")
	}
}
