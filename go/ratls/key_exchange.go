// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//go:build go1.25

package ratls

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
)

// KeyExchangeGroup returns the name of the negotiated TLS key-exchange group,
// e.g. "X25519MLKEM768" (the hybrid post-quantum group) or "X25519". Empty
// on a manager tunnel, which holds no TLS connection of its own, and when
// built with a Go older than 1.25, which does not report it.
func (c *Client) KeyExchangeGroup() string {
	if c.conn == nil {
		return ""
	}
	return c.conn.ConnectionState().CurveID.String()
}

// configure sets the groups the client offers: X25519MLKEM768 alone when the
// hybrid group is required, the toolchain's defaults otherwise.
func (k KeyExchange) configure(cfg *tls.Config) error {
	if err := k.validate(); err != nil {
		return err
	}
	if k == KeyExchangeRequireHybrid {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return nil
}

// check runs after the handshake: a connection that requires the hybrid
// group and negotiated anything else is refused.
func (k KeyExchange) check(cs tls.ConnectionState) error {
	if k == KeyExchangeRequireHybrid && cs.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("%w: negotiated %s", ErrClassicalKeyExchange, cs.CurveID)
	}
	return nil
}

// dialError names the likely cause when a handshake that offered the hybrid
// group alone is refused by the server: with one group offered, a
// handshake_failure alert means the server has no group in common.
func (k KeyExchange) dialError(err error) error {
	var op *net.OpError
	if k == KeyExchangeRequireHybrid && errors.As(err, &op) && op.Op == "remote error" &&
		op.Err != nil && op.Err.Error() == "tls: handshake failure" {
		return fmt.Errorf("%w: the server refused a handshake that offered only X25519MLKEM768 (%v)", ErrClassicalKeyExchange, err)
	}
	return fmt.Errorf("TLS connect: %w", err)
}
