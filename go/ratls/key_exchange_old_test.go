// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//go:build !go1.25

package ratls

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// Before Go 1.25 the negotiated group cannot be read, so RequireHybrid is
// refused before anything is dialled, with the reason.
func TestRequireHybridNeedsGo125(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			c.Close()
		}
	}()
	_, err = Connect("127.0.0.1", ln.Addr().(*net.TCPAddr).Port, &Options{
		Attestation: AttestationDeterministic, KeyExchange: KeyExchangeRequireHybrid,
	})
	if err == nil || !strings.Contains(err.Error(), "Go 1.25") {
		t.Fatalf("want a Go 1.25 refusal, got %v", err)
	}
	if n := accepts.Load(); n != 0 {
		t.Fatalf("dialled %d times, want 0", n)
	}
}
