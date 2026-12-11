// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import "bytes"

// KeyExportability is what a workload certificate says about who may export
// the workload's key (OID 6.2, Workload Key Exportable).
type KeyExportability int

const (
	// KeyExportabilityUnknown: the certificate does not say. The extension is
	// absent, repeated, or not exactly one of the two DER BOOLEAN encodings
	// (older container runtimes published a UTF-8 storage list at 6.2). Never
	// read it as "not exportable".
	KeyExportabilityUnknown KeyExportability = iota
	// KeyNotExportable: no person can export the key; only the app's own
	// enclave reads it.
	KeyNotExportable
	// KeyExportable: the key's owner and holders of the app's export role can
	// export it, each with a bound passkey approval.
	KeyExportable
)

func (k KeyExportability) String() string {
	switch k {
	case KeyExportable:
		return "exportable"
	case KeyNotExportable:
		return "not exportable"
	default:
		return "unknown"
	}
}

var (
	derTrue  = []byte{0x01, 0x01, 0xff}
	derFalse = []byte{0x01, 0x01, 0x00}
)

// WorkloadKeyExportable reads OID 6.2 strictly: DER BOOLEAN 01 01 FF or
// 01 01 00, and nothing else.
func WorkloadKeyExportable(exts []OidExtension) KeyExportability {
	var found []byte
	seen := 0
	for _, ext := range exts {
		if ext.OID == OidWorkloadKeyExportable {
			found = ext.Value
			seen++
		}
	}
	if seen != 1 {
		return KeyExportabilityUnknown
	}
	switch {
	case bytes.Equal(found, derTrue):
		return KeyExportable
	case bytes.Equal(found, derFalse):
		return KeyNotExportable
	default:
		return KeyExportabilityUnknown
	}
}
