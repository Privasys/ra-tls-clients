// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// A container on Enclave OS Virtual never holds the private key of its
// RA-TLS client identity: its manager keeps it, because the evidence binds the
// key and not the certificate's app id and code hash, so whoever holds the
// key could claim another app's. The manager makes the container's mutual
// RA-TLS connections instead (EgressIdentity.Connect) and answers its
// out-of-band header evidence without the key (EgressIdentity.HeaderEvidence).
//
// Connect returns a *Client like ratls.Connect does: VerifyCertificate,
// Request, HTTPDo, SendData and NetConn work as before. The difference is who
// holds the TLS connection: the manager, which also attested the peer and
// bound its evidence to that connection. The client verifies the peer's leaf
// and evidence itself (VerifyCertificate), as it always did.

// egressUpgrade is the Upgrade token of a manager egress tunnel.
const egressUpgrade = "privasys-egress/1"

// ErrNoManagerTunnel is Connect's error on a runtime that predates the
// manager tunnel (before Enclave OS Virtual tdx-v0.2.157). A caller that must
// also run there may fall back to the deprecated flow on exactly this error;
// any other error is a real failure and must not fall back.
var ErrNoManagerTunnel = errors.New("ratls: this runtime has no manager tunnel (egress-connect); it needs Enclave OS Virtual tdx-v0.2.157 or later")

// maxEgressPeerFrame bounds the peer frame the manager sends after the 101.
const maxEgressPeerFrame = 1 << 20

// egressPeerWire is the manager's first frame on a tunnel: the peer's leaf
// and chain (DER, base64url) and its evidence on that connection.
type egressPeerWire struct {
	V        int      `json:"v"`
	Leaf     string   `json:"leaf"`
	Chain    []string `json:"chain,omitempty"`
	Evidence struct {
		Mode                   string `json:"mode"`
		TEE                    string `json:"tee"`
		Quote                  string `json:"quote"`
		GPUEvidence            string `json:"gpu_evidence,omitempty"`
		QuoteTime              string `json:"quote_time,omitempty"`
		Context                string `json:"context,omitempty"`
		Hctx                   string `json:"hctx,omitempty"`
		ClientEvidenceRequired bool   `json:"client_evidence_required,omitempty"`
		ClientContext          string `json:"client_context,omitempty"`
	} `json:"evidence"`
}

// Connect asks the container's manager to open a mutual RA-TLS connection to
// host:port with this container's identity, and returns it as a Client over a
// plaintext tunnel through the manager. Options keeps its meaning, except
// that the manager's trust anchors apply (CACertPath, AcceptDevelopmentFleet,
// Trust and the client certificate fields are ignored) and AttestationNone is refused: a tunnel is
// always attested. Context, when set, is the challenge the manager binds the
// evidence to, as on a direct connection. Re-attestation is not available on
// a tunnel; open a new one.
func (e *EgressIdentity) Connect(host string, port int, opts *Options) (*Client, error) {
	if opts == nil {
		opts = &Options{}
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	var mode string
	switch opts.Attestation {
	case AttestationChallenge:
		mode = "challenge"
	case AttestationDeterministic:
		mode = "deterministic"
	default:
		return nil, errors.New("ratls: a manager tunnel is always attested (challenge or deterministic)")
	}
	if err := opts.KeyExchange.validate(); err != nil {
		return nil, err
	}
	if opts.KeyExchange == KeyExchangeRequireHybrid {
		return nil, errors.New("ratls: a manager tunnel cannot require the hybrid key exchange yet: the manager makes the TLS connection and does not report its group")
	}
	if len(opts.Context) != 0 && len(opts.Context) != ContextLen {
		return nil, fmt.Errorf("ratls: Options.Context must be %d bytes", ContextLen)
	}
	framing := "http"
	if opts.Framing == FramingRaw {
		framing = "raw"
	}
	mu, err := url.Parse(e.managerURL)
	if err != nil || mu.Scheme != "http" || mu.Host == "" {
		return nil, fmt.Errorf("ratls: manager URL %q is not http://host:port", e.managerURL)
	}
	managerAddr := mu.Host
	if mu.Port() == "" {
		managerAddr = net.JoinHostPort(mu.Hostname(), "80")
	}
	conn, err := net.DialTimeout("tcp", managerAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("ratls: reach the manager: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	fail := func(err error) (*Client, error) {
		conn.Close()
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, e.managerURL+"/api/v1/egress-connect", nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", egressUpgrade)
	req.Header.Set("X-Privasys-Egress-Target", net.JoinHostPort(host, strconv.Itoa(port)))
	if opts.ServerName != "" {
		req.Header.Set("X-Privasys-Egress-Server-Name", opts.ServerName)
	}
	req.Header.Set("X-Privasys-Egress-Attestation", mode)
	if len(opts.Context) == ContextLen {
		req.Header.Set("X-Privasys-Egress-Context", base64.RawURLEncoding.EncodeToString(opts.Context))
	}
	req.Header.Set("X-Privasys-Egress-Framing", framing)
	if err := req.Write(conn); err != nil {
		return fail(fmt.Errorf("ratls: ask the manager for a tunnel: %w", err))
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fail(fmt.Errorf("ratls: manager tunnel answer: %w", err))
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			return fail(ErrNoManagerTunnel)
		}
		return fail(fmt.Errorf("ratls: manager tunnel to %s:%d refused (%d): %s", host, port, resp.StatusCode, strings.TrimSpace(string(body))))
	}

	var n [4]byte
	if _, err := io.ReadFull(br, n[:]); err != nil {
		return fail(fmt.Errorf("ratls: manager tunnel peer frame: %w", err))
	}
	size := binary.BigEndian.Uint32(n[:])
	if size == 0 || size > maxEgressPeerFrame {
		return fail(fmt.Errorf("ratls: manager tunnel peer frame of %d bytes", size))
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(br, raw); err != nil {
		return fail(fmt.Errorf("ratls: manager tunnel peer frame: %w", err))
	}
	peerCerts, ev, err := decodeEgressPeer(raw)
	if err != nil {
		return fail(err)
	}
	// The frame answers this request: the mode asked for, the challenge
	// given, and a fresh quote, as a direct connection checks them.
	if ev.Mode != opts.Attestation {
		return fail(fmt.Errorf("ratls: manager tunnel evidence is %s, %s was asked for", ev.Mode, opts.Attestation))
	}
	if len(opts.Context) == ContextLen && !bytes.Equal(ev.Context, opts.Context) {
		return fail(errors.New("ratls: manager tunnel evidence is not bound to the context given"))
	}
	if ev.QuoteTime, err = CheckQuoteTime(ev.QuoteTimeRaw, time.Now().UTC()); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &Client{
		nc:         &bufferedConn{Conn: conn, r: br},
		peerCerts:  peerCerts,
		mode:       opts.Attestation,
		framing:    opts.Framing,
		hostHeader: opts.ServerName,
		evidence:   ev,
		context:    ev.Context,
	}, nil
}

func decodeEgressPeer(raw []byte) ([]*x509.Certificate, *Evidence, error) {
	var w egressPeerWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, nil, fmt.Errorf("ratls: manager tunnel peer frame: %w", err)
	}
	if w.V != 1 {
		return nil, nil, fmt.Errorf("ratls: manager tunnel peer frame version %d", w.V)
	}
	der := func(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
	leafDER, err := der(w.Leaf)
	if err != nil {
		return nil, nil, errors.New("ratls: manager tunnel peer leaf is not base64url")
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, nil, fmt.Errorf("ratls: manager tunnel peer leaf: %w", err)
	}
	certs := []*x509.Certificate{leaf}
	for _, c := range w.Chain {
		b, err := der(c)
		if err != nil {
			return nil, nil, errors.New("ratls: manager tunnel peer chain is not base64url")
		}
		cert, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, nil, fmt.Errorf("ratls: manager tunnel peer chain: %w", err)
		}
		certs = append(certs, cert)
	}
	ew := w.Evidence
	ev := &Evidence{TEE: ew.TEE, QuoteTimeRaw: ew.QuoteTime, ClientEvidenceRequired: ew.ClientEvidenceRequired}
	switch ew.Mode {
	case "challenge":
		ev.Mode = AttestationChallenge
	case "deterministic":
		ev.Mode = AttestationDeterministic
	default:
		return nil, nil, fmt.Errorf("ratls: manager tunnel evidence mode %q", ew.Mode)
	}
	for _, f := range []struct {
		in  string
		out *[]byte
	}{{ew.Quote, &ev.Quote}, {ew.GPUEvidence, &ev.GPUEvidence}, {ew.Context, &ev.Context}, {ew.Hctx, &ev.Hctx}, {ew.ClientContext, &ev.ClientContext}} {
		if f.in == "" {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(f.in)
		if err != nil {
			return nil, nil, errors.New("ratls: manager tunnel evidence is not base64url")
		}
		*f.out = b
	}
	if len(ev.Quote) == 0 {
		return nil, nil, errors.New("ratls: manager tunnel evidence carries no quote")
	}
	if ew.QuoteTime != "" {
		t, err := time.Parse(QuoteTimeLayout, ew.QuoteTime)
		if err != nil {
			return nil, nil, fmt.Errorf("ratls: manager tunnel quote_time: %w", err)
		}
		ev.QuoteTime = t
	}
	return certs, ev, nil
}

// bufferedConn reads what the manager sent after the peer frame from the
// reader that already holds it.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// ConnectCompat is Connect on a runtime with the manager tunnel, and the
// deprecated key-holding flow on a runtime without one (before Enclave OS
// Virtual tdx-v0.2.157), so a caller can deploy before its host rolls. It
// falls back on ErrNoManagerTunnel only; any other error is returned. It goes
// once every host has rolled and the runtimes stop handing the key out.
func (e *EgressIdentity) ConnectCompat(host string, port int, opts *Options) (*Client, error) {
	cli, err := e.Connect(host, port, opts)
	if !errors.Is(err, ErrNoManagerTunnel) {
		return cli, err
	}
	var o Options
	if opts != nil {
		o = *opts
	}
	o.GetClientCertificate = e.GetClientCertificate
	o.ClientEvidence = e.ClientEvidence
	return Connect(host, port, &o)
}
