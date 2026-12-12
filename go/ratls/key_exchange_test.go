// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

// This module's go line (1.22) leaves the hybrid group off by default; a
// program whose go line is 1.24 or later has it on. The test turns it on, and
// runs only where the client reports the group (Go 1.25 and later).

//go:build go1.25
//go:debug tlsmlkem=1

package ratls

import "testing"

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
	if got := c.KeyExchangeGroup(); got != "X25519MLKEM768" {
		t.Fatalf("key exchange group %q", got)
	}
	if (&Client{}).KeyExchangeGroup() != "" {
		t.Fatal("a client with no TLS connection reported a group")
	}
}
