// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import (
	"errors"
	"fmt"
)

// KeyExchange says which TLS key exchange a connection accepts.
type KeyExchange int

const (
	// KeyExchangePrefer is the default: the hybrid post-quantum group
	// (X25519MLKEM768) is offered when the Go toolchain and the program's go
	// line offer it (Go 1.24 or later), and a classical group is accepted.
	// KeyExchangeGroup reports which one was negotiated.
	KeyExchangePrefer KeyExchange = iota
	// KeyExchangeRequireHybrid offers X25519MLKEM768 alone and checks after
	// the handshake that it was negotiated. A server without it fails with
	// ErrClassicalKeyExchange. It needs Go 1.25 or later; an older build
	// refuses before anything is dialled.
	KeyExchangeRequireHybrid
)

// String returns "prefer" or "require_hybrid".
func (k KeyExchange) String() string {
	switch k {
	case KeyExchangePrefer:
		return "prefer"
	case KeyExchangeRequireHybrid:
		return "require_hybrid"
	}
	return fmt.Sprintf("KeyExchange(%d)", int(k))
}

// HybridKeyExchangeGroup is the name of the hybrid post-quantum TLS group,
// as KeyExchangeGroup reports it.
const HybridKeyExchangeGroup = "X25519MLKEM768"

// ErrClassicalKeyExchange is returned when KeyExchangeRequireHybrid is set
// and the connection did not negotiate the hybrid post-quantum group. It is
// terminal: a caller never answers it by dialling again with
// KeyExchangePrefer, as that is the downgrade the requirement exists to stop.
var ErrClassicalKeyExchange = errors.New("ratls: the connection did not negotiate the hybrid post-quantum key exchange (X25519MLKEM768)")

// validate refuses a value this version does not know, so a policy from a
// newer caller is never read as Prefer.
func (k KeyExchange) validate() error {
	switch k {
	case KeyExchangePrefer, KeyExchangeRequireHybrid:
		return nil
	}
	return fmt.Errorf("ratls: unknown Options.KeyExchange %d", int(k))
}
