// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

// This module's go line (1.22) leaves the hybrid group off by default; a
// program whose go line is 1.24 or later has it on. The test turns it on, and
// runs only where the client reports the group (Go 1.25 and later).

//go:build go1.25

//go:debug tlsmlkem=1

package ratls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// The negotiated key-exchange group is reported; a client and a server that
// both offer the hybrid post-quantum group agree on it.
func TestKeyExchangeGroupIsReported(t *testing.T) {
	srv := startReattestServer(t)
	c, err := Connect("127.0.0.1", srv.port, &Options{
		CACertPath: srv.caPath, ServerName: "enclave.test", Attestation: AttestationDeterministic,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if got := c.KeyExchangeGroup(); got != HybridKeyExchangeGroup {
		t.Fatalf("key exchange group %q", got)
	}
	if (&Client{}).KeyExchangeGroup() != "" {
		t.Fatal("a client with no TLS connection reported a group")
	}
}

// RequireHybrid connects to a server that has the hybrid group.
func TestRequireHybridAcceptsTheHybridGroup(t *testing.T) {
	srv := startReattestServer(t)
	c, err := Connect("127.0.0.1", srv.port, &Options{
		CACertPath: srv.caPath, ServerName: "enclave.test", Attestation: AttestationDeterministic,
		KeyExchange: KeyExchangeRequireHybrid,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if got := c.KeyExchangeGroup(); got != HybridKeyExchangeGroup {
		t.Fatalf("key exchange group %q", got)
	}
}

// classicalServer accepts TLS 1.3 with X25519 only and counts the
// connections it is offered.
func classicalServer(t *testing.T) (port int, accepts *atomic.Int32) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "classical.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	accepts = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() {
				defer c.Close()
				tc := tls.Server(c, cfg)
				tc.SetDeadline(time.Now().Add(5 * time.Second))
				tc.Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, accepts
}

// A server without the hybrid group fails RequireHybrid with
// ErrClassicalKeyExchange, after exactly one dial: the error is terminal and
// nothing in the library dials again with a weaker offer.
func TestRequireHybridRefusesAClassicalServerOnce(t *testing.T) {
	port, accepts := classicalServer(t)
	_, err := Connect("127.0.0.1", port, &Options{
		ServerName: "classical.test", Attestation: AttestationDeterministic,
		KeyExchange: KeyExchangeRequireHybrid,
	})
	if !errors.Is(err, ErrClassicalKeyExchange) {
		t.Fatalf("want ErrClassicalKeyExchange, got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := accepts.Load(); n != 1 {
		t.Fatalf("the server was dialled %d times, want 1", n)
	}
}

// The check after the handshake refuses anything but the hybrid group, even
// if the offer were somehow ignored.
func TestRequireHybridCheckRefusesAClassicalGroup(t *testing.T) {
	err := KeyExchangeRequireHybrid.check(tls.ConnectionState{CurveID: tls.X25519})
	if !errors.Is(err, ErrClassicalKeyExchange) {
		t.Fatalf("want ErrClassicalKeyExchange, got %v", err)
	}
	if KeyExchangeRequireHybrid.check(tls.ConnectionState{CurveID: tls.X25519MLKEM768}) != nil {
		t.Fatal("the hybrid group was refused")
	}
	if KeyExchangePrefer.check(tls.ConnectionState{CurveID: tls.X25519}) != nil {
		t.Fatal("Prefer refused a classical group")
	}
}

// An unknown value is refused before anything is dialled, never read as
// Prefer.
func TestUnknownKeyExchangeIsRefused(t *testing.T) {
	port, accepts := classicalServer(t)
	_, err := Connect("127.0.0.1", port, &Options{KeyExchange: KeyExchange(7)})
	if err == nil || errors.Is(err, ErrClassicalKeyExchange) {
		t.Fatalf("want a configuration error, got %v", err)
	}
	if n := accepts.Load(); n != 0 {
		t.Fatalf("the server was dialled %d times, want 0", n)
	}
}

// A manager tunnel cannot check the group, so it refuses RequireHybrid
// before asking the manager anything.
func TestManagerTunnelRefusesRequireHybrid(t *testing.T) {
	var calls atomic.Int32
	mgr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mgr.Close()
	e := &EgressIdentity{managerURL: mgr.URL, token: "t", http: mgr.Client()}
	for _, connect := range []func(string, int, *Options) (*Client, error){e.Connect, e.ConnectCompat} {
		_, err := connect("127.0.0.1", 1, &Options{
			Attestation: AttestationDeterministic, KeyExchange: KeyExchangeRequireHybrid,
		})
		if err == nil {
			t.Fatal("a manager tunnel accepted RequireHybrid")
		}
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("the manager was called %d times, want 0", n)
	}
}
