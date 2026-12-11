// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//go:build !ratls_mock

package ratls

// mockVerdicts is never reached in a normal build: nothing can set mock.
func mockVerdicts() []ServerVerdict {
	panic("ratls: mock quote verification in a build without the ratls_mock tag")
}
