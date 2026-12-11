// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// confirming is a QuoteVerification whose one base server confirms every quote.
func confirming(t *testing.T) QuoteVerification {
	t.Helper()
	srv, _ := fakeAttestationServer(t, nil)
	t.Cleanup(srv.Close)
	return QuoteVerification{Base: []AttestationServer{{URL: srv.URL}}}
}

// server is a test attestation server: it counts requests, keeps the last
// Authorization header, and answers with answer (nil: OK).
type server struct {
	*httptest.Server
	hits int32
	auth atomic.Value
}

func newServer(t *testing.T, answer func(w http.ResponseWriter)) *server {
	t.Helper()
	s := &server{}
	s.auth.Store("")
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.hits, 1)
		s.auth.Store(r.Header.Get("Authorization"))
		if answer != nil {
			answer(w)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK"})
	}))
	t.Cleanup(s.Close)
	return s
}

// verifyWith runs a full VerifyEvidence on a synthetic TDX quote.
func verifyWith(t *testing.T, qv QuoteVerification) (CertInfo, error) {
	t.Helper()
	cert := testCert(t, []pkix.Extension{{Id: mustOID(OidImageProfile), Value: []byte("production")}})
	ev := &Evidence{Mode: AttestationChallenge, TEE: "tdx", Context: bytes.Repeat([]byte{7}, ContextLen),
		Hctx: bytes.Repeat([]byte{9}, HctxLen), QuoteTimeRaw: "2026-09-04T10:15Z"}
	rd, _ := ExpectedReportData(spkiOf(t, cert), ev)
	ev.Quote = tdxQuoteWith(rd)
	return VerifyEvidence(cert, ev, &VerificationPolicy{TEE: TeeTypeTDX, QuoteVerification: qv})
}

func TestNoServerIsRefused(t *testing.T) {
	if _, err := verifyWith(t, QuoteVerification{}); err == nil || !strings.Contains(err.Error(), "no attestation server") {
		t.Fatalf("got %v", err)
	}
	// Extras alone are not enough: the base is never empty.
	s := newServer(t, nil)
	if _, err := verifyWith(t, QuoteVerification{Extra: []AttestationServer{{URL: s.URL}}}); err == nil {
		t.Fatal("extras without a base verified")
	}
	if s.hits != 0 {
		t.Fatal("a server was asked for a refused policy")
	}
}

func TestEveryServerIsAskedAndMustConfirm(t *testing.T) {
	a, b, c := newServer(t, nil), newServer(t, nil), newServer(t, nil)
	qv := QuoteVerification{Base: []AttestationServer{{URL: a.URL}}, Extra: []AttestationServer{{URL: b.URL}, {URL: c.URL}}}
	info, err := verifyWith(t, qv)
	if err != nil {
		t.Fatal(err)
	}
	if a.hits != 1 || b.hits != 1 || c.hits != 1 || len(info.QuoteVerifications) != 3 {
		t.Fatalf("asked %d %d %d, verdicts %d", a.hits, b.hits, c.hits, len(info.QuoteVerifications))
	}
	for name, answer := range map[string]func(http.ResponseWriter){
		"an error":        func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
		"a refusal":       func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"status":"Revoked"}`)) },
		"no JSON":         func(w http.ResponseWriter) { _, _ = w.Write([]byte(`not json`)) },
		"a redirect":      func(w http.ResponseWriter) { w.Header().Set("Location", a.URL); w.WriteHeader(http.StatusFound) },
		"an unauthorised": func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) },
	} {
		bad := newServer(t, answer)
		qv := QuoteVerification{Base: []AttestationServer{{URL: a.URL}}, Extra: []AttestationServer{{URL: bad.URL}}}
		if _, err := verifyWith(t, qv); err == nil {
			t.Errorf("%s from one server verified", name)
		}
	}
	unreachable := QuoteVerification{Base: []AttestationServer{{URL: a.URL}, {URL: "http://127.0.0.1:1/verify"}}}
	if _, err := verifyWith(t, unreachable); err == nil {
		t.Error("an unreachable server verified")
	}
}

func TestATimeoutRefuses(t *testing.T) {
	slow := newServer(t, func(w http.ResponseWriter) {
		time.Sleep(1500 * time.Millisecond)
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	})
	qv := QuoteVerification{Base: []AttestationServer{{URL: slow.URL, TimeoutSecs: 1}}}
	if _, err := verifyWith(t, qv); err == nil {
		t.Fatal("a server that did not answer in time verified")
	}
}

func TestTheTokenGoesOnlyToItsServer(t *testing.T) {
	base, extra := newServer(t, nil), newServer(t, nil)
	qv := QuoteVerification{Base: []AttestationServer{{URL: base.URL, Token: StaticToken("secret")}}}
	qv.AddExtra(AttestationServer{URL: extra.URL})
	if _, err := verifyWith(t, qv); err != nil {
		t.Fatal(err)
	}
	if base.auth.Load() != "Bearer secret" || extra.auth.Load() != "" {
		t.Fatalf("base %q, extra %q", base.auth.Load(), extra.auth.Load())
	}
	failing := QuoteVerification{Base: []AttestationServer{{URL: base.URL, Token: tokenFunc(func() (string, error) { return "", errors.New("no token") })}}}
	if _, err := verifyWith(t, failing); err == nil {
		t.Fatal("a server whose token could not be had verified")
	}
	empty := QuoteVerification{Base: []AttestationServer{{URL: base.URL, Token: StaticToken("")}}}
	if _, err := verifyWith(t, empty); err == nil {
		t.Fatal("an empty token was accepted")
	}
}

type tokenFunc func() (string, error)

func (f tokenFunc) Token(context.Context) (string, error) { return f() }

func TestAnAddedCopyOfABaseServerIsAskedOnceWithTheBaseToken(t *testing.T) {
	base := newServer(t, nil)
	qv := QuoteVerification{Base: []AttestationServer{{URL: base.URL + "/verify", Token: StaticToken("t")}}}
	up := strings.Replace(base.URL, "http://127.0.0.1", "HTTP://127.0.0.1", 1)
	qv.AddExtra(AttestationServer{URL: up + "/verify/"})
	if len(qv.Extra) != 0 {
		t.Fatalf("a copy of a base server was added: %+v", qv.Extra)
	}
	// Even listed twice by hand, it is asked once, as the base entry.
	qv.Extra = []AttestationServer{{URL: up + "/verify/"}}
	if _, err := verifyWith(t, qv); err != nil {
		t.Fatal(err)
	}
	if base.hits != 1 || base.auth.Load() != "Bearer t" {
		t.Fatalf("hits %d auth %q", base.hits, base.auth.Load())
	}
}

func TestServerURLsAreChecked(t *testing.T) {
	for _, u := range []string{"http://as.privasys.org/verify", "ftp://x/verify", "https://user@as.privasys.org/verify", "https://as.privasys.org/verify#x", "as.privasys.org"} {
		if _, err := verifyWith(t, QuoteVerification{Base: []AttestationServer{{URL: u}}}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for in, want := range map[string]string{
		"https://AS.Privasys.org:443/verify/": "https://as.privasys.org/verify",
		"http://localhost:8080/v":             "http://localhost:8080/v",
		"http://[::1]/v":                      "http://[::1]/v",
	} {
		if got, err := checkServerURL(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

func TestAClientThatSkipsTLSChecksIsRefused(t *testing.T) {
	s := newServer(t, nil)
	insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if _, err := verifyWith(t, QuoteVerification{Base: []AttestationServer{{URL: s.URL, HTTPClient: insecure}}}); err == nil {
		t.Fatal("an insecure client was used")
	}
}

func TestServersMustAgreeOnThePlatform(t *testing.T) {
	answer := func(id string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK", "platform": map[string]string{"platformInstanceId": id}})
		}
	}
	a, b := newServer(t, answer(strings.Repeat("a", 32))), newServer(t, answer(strings.Repeat("b", 32)))
	qv := QuoteVerification{Base: []AttestationServer{{URL: a.URL}}, Extra: []AttestationServer{{URL: b.URL}}}
	if _, err := verifyWith(t, qv); err == nil {
		t.Fatal("servers reporting different platforms verified")
	}
}

func TestAConnectionWithoutEvidenceIsRefused(t *testing.T) {
	c := &Client{mode: AttestationNone, peerCerts: nil}
	c.peerCerts = append(c.peerCerts, testCert(t, nil))
	if _, err := c.VerifyCertificate(&VerificationPolicy{TEE: TeeTypeTDX, QuoteVerification: confirming(t)}); err == nil {
		t.Fatal("an AttestationNone connection verified")
	}
}

func TestDeploymentBase(t *testing.T) {
	for _, v := range []string{"", " , ", ","} {
		t.Setenv(EnvAttestationServers, v)
		got, err := DeploymentBase(StaticToken("t"))
		if err != nil || len(got) != 1 || got[0].URL != PrivasysAttestationServer || got[0].Token == nil {
			t.Errorf("%q: %+v %v", v, got, err)
		}
	}
	t.Setenv(EnvAttestationServers, "https://as.example.org/verify, https://as2.example.org/verify")
	got, err := DeploymentBase(StaticToken("t"))
	if err != nil || len(got) != 2 || got[0].Token != nil {
		t.Errorf("operator list: %+v %v", got, err)
	}
	t.Setenv(EnvAttestationServers, "http://as.example.org/verify")
	if _, err := DeploymentBase(nil); err == nil {
		t.Error("a plain-http operator server was accepted")
	}
}

// A token source that hangs is cut off at the server's deadline.
func TestAHangingTokenIsCutOff(t *testing.T) {
	s := newServer(t, nil)
	hang := tokenCtx(func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() })
	start := time.Now()
	_, err := verifyWith(t, QuoteVerification{Base: []AttestationServer{{URL: s.URL, Token: hang, TimeoutSecs: 1}}})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
}

type tokenCtx func(context.Context) (string, error)

func (f tokenCtx) Token(ctx context.Context) (string, error) { return f(ctx) }
