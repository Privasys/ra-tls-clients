// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// tunnelPeer is a self-signed leaf with a deterministic-mode quote bound to
// it, as the manager would hand it over.
func tunnelPeer(t *testing.T) (leafDER []byte, quoteTime string, quote []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "peer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	quoteTime = time.Now().UTC().Format(QuoteTimeLayout)
	rd, err := ExpectedReportData(leaf.RawSubjectPublicKeyInfo, &Evidence{Mode: AttestationDeterministic, QuoteTimeRaw: quoteTime})
	if err != nil {
		t.Fatal(err)
	}
	return leafDER, quoteTime, tdxQuoteWith(rd)
}

// fakeManager answers the egress routes as a runtime does.
type fakeManager struct {
	t          *testing.T
	leaf       []byte
	quoteTime  string
	quote      []byte
	gotHeaders http.Header
	keyless    bool // serves egress-header-identity
	legacyHits []string
	// frameMode, frameContext and staleQuote shape the frame for the
	// checks a tunnel client makes on it.
	frameMode    string
	frameContext []byte
	staleQuote   bool
}

func (m *fakeManager) handler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/egress-connect":
		m.gotHeaders = r.Header.Clone()
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"error":"invalid container token"}`, http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Privasys-Egress-Target") == "refuse.example:443" {
			http.Error(w, `{"error":"egress: the target could not be reached or did not attest"}`, http.StatusBadGateway)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			m.t.Error(err)
			return
		}
		b := base64.RawURLEncoding.EncodeToString
		mode := m.frameMode
		if mode == "" {
			mode = r.Header.Get("X-Privasys-Egress-Attestation")
		}
		qt := m.quoteTime
		if m.staleQuote {
			qt = time.Now().Add(-48 * time.Hour).UTC().Format(QuoteTimeLayout)
		}
		ev := map[string]any{"mode": mode, "tee": "tdx", "quote": b(m.quote), "quote_time": qt}
		if c := r.Header.Get("X-Privasys-Egress-Context"); c != "" {
			ev["context"] = c
			ev["hctx"] = b(make([]byte, HctxLen))
		}
		if m.frameContext != nil {
			ev["context"] = b(m.frameContext)
			ev["hctx"] = b(make([]byte, HctxLen))
		}
		peer, _ := json.Marshal(map[string]any{"v": 1, "leaf": b(m.leaf), "evidence": ev})
		frame := make([]byte, 4)
		binary.BigEndian.PutUint32(frame, uint32(len(peer)))
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n", egressUpgrade)
		brw.Write(append(frame, peer...))
		brw.Flush()
		// The far end: answer one HTTP request with its path.
		go func() {
			defer conn.Close()
			req, err := http.ReadRequest(brw.Reader)
			if err != nil {
				return
			}
			body := `{"path":"` + req.URL.Path + `"}`
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}()
	case "/api/v1/egress-header-identity":
		if !m.keyless {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"v": ProtocolVersion, "cert_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.leaf})),
			"tee": "tdx", "quote": base64.RawURLEncoding.EncodeToString([]byte("QUOTE")), "quote_time": m.quoteTime,
		})
	case "/api/v1/egress-identity", "/api/v1/egress-evidence":
		m.legacyHits = append(m.legacyHits, r.URL.Path)
		http.Error(w, "legacy", http.StatusTeapot)
	default:
		http.NotFound(w, r)
	}
}

func startFakeManager(t *testing.T, keyless bool) (*fakeManager, *httptest.Server) {
	t.Helper()
	leaf, qt, quote := tunnelPeer(t)
	m := &fakeManager{t: t, leaf: leaf, quoteTime: qt, quote: quote, keyless: keyless}
	srv := httptest.NewServer(http.HandlerFunc(m.handler))
	t.Cleanup(srv.Close)
	return m, srv
}

// Connect returns a Client over the manager's tunnel that verifies and
// carries requests like one from ratls.Connect.
func TestManagerTunnelConnect(t *testing.T) {
	m, srv := startFakeManager(t, true)
	id := NewEgressIdentity(srv.URL, "tok")
	cli, err := id.Connect("2001:db8::7", 8443, &Options{ServerName: "vault.example", Attestation: AttestationDeterministic})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if got := m.gotHeaders.Get("X-Privasys-Egress-Target"); got != "[2001:db8::7]:8443" {
		t.Errorf("target header %q", got)
	}
	if m.gotHeaders.Get("X-Privasys-Egress-Server-Name") != "vault.example" || m.gotHeaders.Get("X-Privasys-Egress-Attestation") != "deterministic" {
		t.Errorf("headers %v", m.gotHeaders)
	}
	if !cli.ManagerTunnel() || cli.Conn() != nil || cli.NetConn() == nil {
		t.Error("a tunnel client holds no TLS connection and exposes its net.Conn")
	}
	if !bytes.Equal(cli.PeerCertificatesDER()[0], m.leaf) {
		t.Error("peer leaf")
	}
	if _, err := cli.VerifyCertificate(&VerificationPolicy{TEE: TeeTypeTDX, QuoteVerification: confirming(t)}); err != nil {
		t.Fatalf("the evidence the manager handed over does not verify: %v", err)
	}
	if err := cli.Reattest(); err == nil {
		t.Error("a tunnel cannot be re-attested from the container")
	}
	resp, err := cli.HTTPDo("GET", "/v1/keys", "vault.example", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), `"/v1/keys"`) {
		t.Fatalf("through the tunnel: %s", b)
	}

	// A tampered quote no longer verifies.
	m.quote = tdxQuoteWith(make([]byte, 64))
	cli2, err := id.Connect("vault.example", 8443, &Options{Attestation: AttestationDeterministic})
	if err != nil {
		t.Fatal(err)
	}
	defer cli2.Close()
	if _, err := cli2.VerifyCertificate(&VerificationPolicy{TEE: TeeTypeTDX, QuoteVerification: confirming(t)}); err == nil {
		t.Fatal("evidence not bound to the peer's key verified")
	}
}

func TestManagerTunnelRefusals(t *testing.T) {
	_, srv := startFakeManager(t, true)
	if _, err := NewEgressIdentity(srv.URL, "tok").Connect("refuse.example", 443, nil); err == nil || !strings.Contains(err.Error(), "502") {
		t.Errorf("a refused target: %v", err)
	}
	if _, err := NewEgressIdentity(srv.URL, "bad").Connect("vault.example", 443, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a bad token: %v", err)
	}
	if _, err := NewEgressIdentity(srv.URL, "tok").Connect("vault.example", 443, &Options{Attestation: AttestationNone}); err == nil {
		t.Error("an unattested tunnel was asked for")
	}
	if _, err := NewEgressIdentity("https://x", "tok").Connect("vault.example", 443, nil); err == nil {
		t.Error("a non-http manager URL was used")
	}
}

// HeaderEvidence uses the key-free route, and the old flow only when the
// runtime lacks it.
func TestHeaderEvidenceKeylessFirst(t *testing.T) {
	m, srv := startFakeManager(t, true)
	cert, quote, err := NewEgressIdentity(srv.URL, "tok").HeaderEvidence(make([]byte, ContextLen))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert, m.leaf) || string(quote) != "QUOTE" || len(m.legacyHits) != 0 {
		t.Fatalf("keyless: cert %v quote %q legacy %v", bytes.Equal(cert, m.leaf), quote, m.legacyHits)
	}

	old, srvOld := startFakeManager(t, false)
	if _, _, err := NewEgressIdentity(srvOld.URL, "tok").HeaderEvidence(make([]byte, ContextLen)); err == nil {
		t.Fatal("the legacy stub answers 418, so the fallback must fail here")
	}
	if len(old.legacyHits) == 0 || old.legacyHits[0] != "/api/v1/egress-identity" {
		t.Fatalf("an older runtime did not get the legacy flow: %v", old.legacyHits)
	}
}

// The tunnel forwards the caller's context and checks the frame answers its
// request: the mode asked for, that context, a fresh quote.
func TestManagerTunnelChecksTheFrame(t *testing.T) {
	m, srv := startFakeManager(t, true)
	id := NewEgressIdentity(srv.URL+"/", "tok")
	ctx := bytes.Repeat([]byte{5}, ContextLen)
	cli, err := id.Connect("vault.example", 443, &Options{Attestation: AttestationChallenge, Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	cli.Close()
	if got := m.gotHeaders.Get("X-Privasys-Egress-Context"); got != base64.RawURLEncoding.EncodeToString(ctx) {
		t.Errorf("context header %q", got)
	}

	m.frameMode = "deterministic"
	if _, err := id.Connect("vault.example", 443, &Options{Attestation: AttestationChallenge}); err == nil {
		t.Error("a deterministic frame answered a challenge request")
	}
	m.frameMode = ""
	m.frameContext = bytes.Repeat([]byte{6}, ContextLen)
	if _, err := id.Connect("vault.example", 443, &Options{Attestation: AttestationChallenge, Context: ctx}); err == nil {
		t.Error("evidence bound to another context was accepted")
	}
	m.frameContext = nil
	m.staleQuote = true
	if _, err := id.Connect("vault.example", 443, &Options{Attestation: AttestationDeterministic}); err == nil {
		t.Error("a stale quote was accepted")
	}
	if _, err := id.Connect("vault.example", 443, &Options{Attestation: AttestationChallenge, Context: []byte{1}}); err == nil {
		t.Error("a short context was sent")
	}
}

var _ = bufio.NewReader

// A runtime without the tunnel answers 404: Connect says so with a sentinel
// a caller can fall back on, and nothing else does.
func TestManagerTunnelMissingIsASentinel(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	_, err := NewEgressIdentity(srv.URL, "tok").Connect("vault.example", 443, nil)
	if !errors.Is(err, ErrNoManagerTunnel) {
		t.Fatalf("404: %v", err)
	}
	_, refused := startFakeManager(t, true)
	_, err = NewEgressIdentity(refused.URL, "tok").Connect("refuse.example", 443, nil)
	if err == nil || errors.Is(err, ErrNoManagerTunnel) {
		t.Fatalf("a refusal must not read as a missing tunnel: %v", err)
	}
}

// ConnectCompat uses the tunnel when there is one and the old flow only on a
// runtime without it.
func TestConnectCompatFallsBackOnlyWithoutATunnel(t *testing.T) {
	m, srv := startFakeManager(t, true)
	cli, err := NewEgressIdentity(srv.URL, "tok").ConnectCompat("vault.example", 443, &Options{Attestation: AttestationDeterministic})
	if err != nil {
		t.Fatal(err)
	}
	cli.Close()
	if !cli.ManagerTunnel() || m.legacyHits != nil {
		t.Error("a runtime with the tunnel must get the tunnel")
	}
	// A refusal is not a missing tunnel: no fallback.
	if _, err := NewEgressIdentity(srv.URL, "tok").ConnectCompat("refuse.example", 443, nil); err == nil || len(m.legacyHits) != 0 {
		t.Errorf("a refusal fell back: %v %v", err, m.legacyHits)
	}
	// No tunnel: the old flow (its identity fetch is the first manager call).
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/egress-connect" {
			http.NotFound(w, r)
			return
		}
		m.legacyHits = append(m.legacyHits, r.URL.Path)
		http.Error(w, "legacy", http.StatusTeapot)
	}))
	defer old.Close()
	if _, err := NewEgressIdentity(old.URL, "tok").ConnectCompat("127.0.0.1", 1, &Options{Timeout: time.Second}); err == nil {
		t.Fatal("expected the old flow to fail against nothing")
	}
}
