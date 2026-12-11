// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//go:build go1.25

package ratls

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
