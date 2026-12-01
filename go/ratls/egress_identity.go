// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Mutual RA-TLS from inside an enclave-os-virtual container.
//
// Use Connect (egress_tunnel.go) and HeaderEvidence: the manager keeps the
// identity's private key and connects or quotes for the container. The
// key-handing flow below (GetClientCertificate with ClientEvidence) is
// deprecated: the evidence binds the key, not the certificate's app id and
// code hash, so a container holding its key could claim another app's.
// Runtimes stop handing the key out once every caller has moved.
//
// The deprecated flow. A container never mints its own identity and cannot
// produce a TDX quote. The measured manager does both:
//
//   - POST /api/v1/egress-identity returns the container's client certificate
//     (leaf key, chain, app-id and code-digest OIDs, no evidence). The
//     certificate is cached here for its validity; it carries no per-session
//     value in v2.
//   - POST /api/v1/egress-evidence returns a quote whose report_data commits to
//     the certificate's key, the callee's client_context and this connection's
//     exporter value, computed by the container (only the two TLS ends can).
//     The manager checks that the key belongs to a certificate it issued to
//     this container before quoting.
//
// Usage:
//
//	id := ratls.NewEgressIdentity(mgrURL, token)
//	client, err := ratls.Connect(host, port, &ratls.Options{
//	    ServerName:           calleeHostname,
//	    GetClientCertificate: id.GetClientCertificate,
//	    ClientEvidence:       id.ClientEvidence,
//	})

// EgressIdentity holds a container's manager-minted client certificate and
// produces its client evidence on demand.
type EgressIdentity struct {
	managerURL string
	token      string
	http       *http.Client

	mu       sync.Mutex
	cert     *tls.Certificate
	notAfter time.Time
}

// NewEgressIdentity returns an identity backed by the in-container manager at
// managerURL (PRIVASYS_MANAGER_URL) authenticated with the per-container
// bearer containerToken (PRIVASYS_CONTAINER_TOKEN).
func NewEgressIdentity(managerURL, containerToken string) *EgressIdentity {
	return &EgressIdentity{
		managerURL: strings.TrimRight(managerURL, "/"),
		token:      containerToken,
		http:       &http.Client{Timeout: 5 * time.Second},
	}
}

// GetClientCertificate is the tls.Config callback: it returns the cached
// certificate or fetches a new one from the manager.
//
// Deprecated: the container should not hold its identity key. Use Connect.
func (e *EgressIdentity) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cert != nil && time.Now().Add(time.Minute).Before(e.notAfter) {
		return e.cert, nil
	}
	cert, err := e.fetchCertificate()
	if err != nil {
		return nil, err
	}
	leaf, err := parseLeaf(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("ratls: egress identity: %w", err)
	}
	e.cert, e.notAfter = cert, leaf.NotAfter
	return cert, nil
}

func (e *EgressIdentity) fetchCertificate() (*tls.Certificate, error) {
	raw, err := e.post("/api/v1/egress-identity", map[string]any{"v": ProtocolVersion})
	if err != nil {
		return nil, err
	}
	var out struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("ratls: parse egress-identity response: %w", err)
	}
	cert, err := tls.X509KeyPair([]byte(out.CertPEM), []byte(out.KeyPEM))
	if err != nil {
		return nil, fmt.Errorf("ratls: assemble egress client certificate: %w", err)
	}
	return &cert, nil
}

// ClientEvidence is the ClientEvidenceSource: it asks the manager for a quote
// over the report_data this connection needs.
//
// Deprecated: use Connect, which leaves the key with the manager.
func (e *EgressIdentity) ClientEvidence(req ClientEvidenceRequest) (*ClientEvidence, error) {
	spkiHash := sha256.Sum256(req.SPKIDER)
	raw, err := e.post("/api/v1/egress-evidence", map[string]any{
		"v":           ProtocolVersion,
		"spki_sha256": base64.RawURLEncoding.EncodeToString(spkiHash[:]),
		"context":     base64.RawURLEncoding.EncodeToString(req.Context),
		"hctx":        base64.RawURLEncoding.EncodeToString(req.Hctx),
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		TEE         string  `json:"tee"`
		Quote       string  `json:"quote"`
		GPUEvidence *string `json:"gpu_evidence"`
		QuoteTime   string  `json:"quote_time"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("ratls: parse egress-evidence response: %w", err)
	}
	ce := &ClientEvidence{TEE: out.TEE, QuoteTime: out.QuoteTime}
	if ce.Quote, err = b64Decode(out.Quote); err != nil {
		return nil, fmt.Errorf("ratls: egress-evidence quote is not base64url")
	}
	if out.GPUEvidence != nil && *out.GPUEvidence != "" {
		if ce.GPUEvidence, err = b64Decode(*out.GPUEvidence); err != nil {
			return nil, fmt.Errorf("ratls: egress-evidence gpu_evidence is not base64url")
		}
	}
	return ce, nil
}

func (e *EgressIdentity) post(path string, body any) ([]byte, error) {
	payload, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, e.managerURL+path, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("ratls: build %s request: %w", path, err)
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ratls: call %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ratls: %s returned %d: %s", path, resp.StatusCode, string(raw))
	}
	return raw, nil
}

// HeaderEvidence returns the identity certificate (DER) and a quote proving it
// for one out-of-band control-plane call: report_data commits to the identity
// key, the caller-chosen 32-byte challenge and HeaderIdentityHctx. The control
// plane verifies the quote, recomputes report_data and reads the app id from
// the certificate.
//
// It asks the manager's key-free route (POST /api/v1/egress-header-identity),
// which returns the certificate and the quote without the key. A runtime
// without that route answers 404 and the deprecated two-call flow is used.
func (e *EgressIdentity) HeaderEvidence(challenge []byte) (certDER []byte, quote []byte, err error) {
	if len(challenge) != ContextLen {
		return nil, nil, fmt.Errorf("ratls: header identity challenge must be %d bytes", ContextLen)
	}
	certDER, quote, err = e.headerEvidenceKeyless(challenge)
	if err == nil || !errors.Is(err, errNoKeylessRoute) {
		return certDER, quote, err
	}
	return e.headerEvidenceLegacy(challenge)
}

// errNoKeylessRoute marks a runtime that predates the key-free routes.
var errNoKeylessRoute = errors.New("ratls: the runtime has no key-free header identity route")

func (e *EgressIdentity) headerEvidenceKeyless(challenge []byte) ([]byte, []byte, error) {
	payload, _ := json.Marshal(map[string]any{
		"v":         ProtocolVersion,
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
	})
	req, err := http.NewRequest(http.MethodPost, e.managerURL+"/api/v1/egress-header-identity", bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("ratls: call egress-header-identity: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return nil, nil, errNoKeylessRoute
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("ratls: egress-header-identity returned %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		CertPEM string `json:"cert_pem"`
		Quote   string `json:"quote"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, nil, fmt.Errorf("ratls: parse egress-header-identity response: %w", err)
	}
	blk, _ := pem.Decode([]byte(out.CertPEM))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, nil, errors.New("ratls: egress-header-identity returned no certificate")
	}
	quote, err := b64Decode(out.Quote)
	if err != nil || len(quote) == 0 {
		return nil, nil, errors.New("ratls: egress-header-identity quote is not base64url")
	}
	return blk.Bytes, quote, nil
}

// headerEvidenceLegacy is the deprecated flow: fetch the key-bearing identity,
// then a quote for its key.
func (e *EgressIdentity) headerEvidenceLegacy(challenge []byte) (certDER []byte, quote []byte, err error) {
	cert, err := e.GetClientCertificate(nil)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := parseLeaf(cert.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("ratls: identity leaf: %w", err)
	}
	spki, err := spkiDEROf(leaf)
	if err != nil {
		return nil, nil, err
	}
	ce, err := e.ClientEvidence(ClientEvidenceRequest{
		SPKIDER:    spki,
		Context:    challenge,
		Hctx:       HeaderIdentityHctx[:],
		ReportData: ClientReportData(spki, challenge, HeaderIdentityHctx[:], nil),
	})
	if err != nil {
		return nil, nil, err
	}
	return cert.Certificate[0], ce.Quote, nil
}
