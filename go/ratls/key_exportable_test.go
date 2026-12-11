// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import "testing"

func TestWorkloadKeyExportable(t *testing.T) {
	ext := func(v []byte) OidExtension { return OidExtension{OID: OidWorkloadKeyExportable, Value: v} }
	cases := []struct {
		name string
		exts []OidExtension
		want KeyExportability
	}{
		{"older runtime's storage list at 6.2", []OidExtension{ext([]byte("volume,holder-folders"))}, KeyExportabilityUnknown},
		{"absent", []OidExtension{{OID: OidWorkloadKeySource, Value: []byte("vault:x")}}, KeyExportabilityUnknown},
		{"DER true", []OidExtension{ext([]byte{0x01, 0x01, 0xff})}, KeyExportable},
		{"DER false", []OidExtension{ext([]byte{0x01, 0x01, 0x00})}, KeyNotExportable},
		{"BER true (not DER)", []OidExtension{ext([]byte{0x01, 0x01, 0x01})}, KeyExportabilityUnknown},
		{"trailing byte", []OidExtension{ext([]byte{0x01, 0x01, 0xff, 0x00})}, KeyExportabilityUnknown},
		{"repeated", []OidExtension{ext([]byte{0x01, 0x01, 0xff}), ext([]byte{0x01, 0x01, 0x00})}, KeyExportabilityUnknown},
	}
	for _, c := range cases {
		if got := WorkloadKeyExportable(c.exts); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}
