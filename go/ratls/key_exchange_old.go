// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//go:build !go1.25

package ratls

// KeyExchangeGroup is empty: Go before 1.25 does not report the negotiated
// key-exchange group.
func (c *Client) KeyExchangeGroup() string { return "" }
