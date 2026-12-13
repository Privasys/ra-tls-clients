package ratls

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"testing"
)

// sgxQuoteWith returns a minimal SGX DCAP v3 quote carrying reportData.
func sgxQuoteWith(reportData []byte) []byte {
	raw := make([]byte, 1024)
	raw[0] = 3
	copy(raw[SGXQuoteReportDataOff:SGXQuoteReportDataEnd], reportData)
	return raw
}

// The DEBUG bit is read where each format keeps it, and only that bit counts.
func TestRefuseDebugReadsEachFormat(t *testing.T) {
	rawReport := func() []byte { r := make([]byte, SGXReportSize); r[0] = 1; return r }
	tdx := func() []byte { return tdxQuoteWith(nil) }
	set := func(b []byte, off int, v byte) []byte { b[off] = v; return b }

	accepted := []struct {
		tee TeeType
		raw []byte
	}{
		{TeeTypeSGX, sgxQuoteWith(nil)},
		{TeeTypeSGX, set(sgxQuoteWith(nil), SGXQuoteAttributesFlagsOff, 0x01)}, // INIT
		{TeeTypeSGX, rawReport()},
		{TeeTypeSGX, set(rawReport(), SGXReportAttributesFlagsOff, 0x01)},
		{TeeTypeTDX, tdx()},
		{TeeTypeTDX, set(tdx(), TDXQuoteTDAttributesOff, 0x02)},
		{TeeTypeSEVSNP, bytes.Repeat([]byte{0xff}, 16)},
	}
	for i, c := range accepted {
		if err := refuseDebug(c.tee, c.raw); err != nil {
			t.Errorf("accepted case %d: %v", i, err)
		}
	}
	refused := []struct {
		tee TeeType
		raw []byte
	}{
		{TeeTypeSGX, set(sgxQuoteWith(nil), SGXQuoteAttributesFlagsOff, 0x03)},
		{TeeTypeSGX, set(rawReport(), SGXReportAttributesFlagsOff, 0x02)},
		{TeeTypeTDX, set(tdx(), TDXQuoteTDAttributesOff, 0x01)},
		{TeeTypeSGX, []byte{3, 0, 0, 0, 0, 0}},
		{TeeTypeTDX, bytes.Repeat([]byte{4}, 100)},
	}
	for i, c := range refused {
		if err := refuseDebug(c.tee, c.raw); err == nil {
			t.Errorf("refused case %d was accepted", i)
		}
	}
}

// A connection to a debug enclave or TD is refused before any attestation
// server is asked; the same evidence without the bit verifies.
func TestVerifyEvidenceRefusesDebugBeforeAnyServer(t *testing.T) {
	cases := []struct {
		tee   string
		pol   TeeType
		quote func([]byte) []byte
		off   int
		bit   byte
	}{
		{"sgx", TeeTypeSGX, sgxQuoteWith, SGXQuoteAttributesFlagsOff, 0x02},
		{"tdx", TeeTypeTDX, tdxQuoteWith, TDXQuoteTDAttributesOff, 0x01},
	}
	for _, c := range cases {
		cert := testCert(t, []pkix.Extension{{Id: mustOID(OidImageProfile), Value: []byte("production")}})
		ev := &Evidence{Mode: AttestationChallenge, TEE: c.tee, Context: bytes.Repeat([]byte{7}, ContextLen),
			Hctx: bytes.Repeat([]byte{9}, HctxLen), QuoteTimeRaw: "2026-09-04T10:15Z"}
		rd, err := ExpectedReportData(spkiOf(t, cert), ev)
		if err != nil {
			t.Fatal(err)
		}
		ev.Quote = c.quote(rd)
		s := newServer(t, nil)
		pol := &VerificationPolicy{TEE: c.pol, QuoteVerification: QuoteVerification{Base: []AttestationServer{{URL: s.URL}}}}

		if _, err := VerifyEvidence(cert, ev, pol); err != nil {
			t.Fatalf("%s without DEBUG must verify: %v", c.tee, err)
		}
		if n := atomic.LoadInt32(&s.hits); n != 1 {
			t.Fatalf("%s: %d server calls, want 1", c.tee, n)
		}

		dbg := *ev
		dbg.Quote = append([]byte(nil), ev.Quote...)
		dbg.Quote[c.off] |= c.bit
		_, err = VerifyEvidence(cert, &dbg, pol)
		if err == nil || !strings.Contains(err.Error(), "debug") {
			t.Fatalf("%s with DEBUG: got %v", c.tee, err)
		}
		if n := atomic.LoadInt32(&s.hits); n != 1 {
			t.Fatalf("%s with DEBUG: a server was asked (%d calls)", c.tee, n)
		}
	}
}

// A dependency peer with the pinned measurement, launched in debug mode, is refused.
func TestMatchDependencyRefusesDebug(t *testing.T) {
	entry := DependencyEntry{AppID: "B", Measurements: []DepMeasurement{{SGX: hex.EncodeToString(mre(0xB2))}}}
	peer := sgxPeer(mre(0xB2), nil)
	if err := MatchDependency(peer, TeeTypeSGX, entry); err != nil {
		t.Fatalf("pinned peer must match: %v", err)
	}
	peer.Quote.Raw[SGXReportAttributesFlagsOff] |= 0x02
	err := MatchDependency(peer, TeeTypeSGX, entry)
	if err == nil || !strings.Contains(err.Error(), "debug SGX enclave") {
		t.Fatalf("debug peer: got %v", err)
	}
}
