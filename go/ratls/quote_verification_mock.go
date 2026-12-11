// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//go:build ratls_mock

package ratls

// MockQuoteVerification accepts any quote without asking a server. It exists
// only in a build with the ratls_mock tag, for tests against mock enclaves;
// a normal build does not have it.
func MockQuoteVerification() QuoteVerification { return QuoteVerification{mock: true} }

func mockVerdicts() []ServerVerdict {
	return []ServerVerdict{{URL: "mock", Result: &QuoteVerificationResult{Status: QvsOk}}}
}
