// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//go:build !go1.25

package ratls

import (
	"crypto/tls"
	"fmt"
	"runtime"
)

// KeyExchangeGroup is empty: Go before 1.25 does not report the negotiated
// key-exchange group.
func (c *Client) KeyExchangeGroup() string { return "" }

// configure refuses KeyExchangeRequireHybrid: this toolchain cannot report
// the negotiated group, so the requirement could not be checked.
func (k KeyExchange) configure(*tls.Config) error {
	if err := k.validate(); err != nil {
		return err
	}
	if k == KeyExchangeRequireHybrid {
		return fmt.Errorf("ratls: KeyExchangeRequireHybrid needs Go 1.25 or later, which reports the negotiated key-exchange group; this program is built with %s", runtime.Version())
	}
	return nil
}

func (k KeyExchange) check(tls.ConnectionState) error { return nil }

func (k KeyExchange) dialError(err error) error { return fmt.Errorf("TLS connect: %w", err) }
