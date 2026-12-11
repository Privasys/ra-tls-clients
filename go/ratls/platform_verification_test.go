// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeIdentity struct{ calls int32 }

func (f *fakeIdentity) HeaderEvidence(ch []byte) ([]byte, []byte, error) {
	atomic.AddInt32(&f.calls, 1)
	return []byte("leaf"), append([]byte("quote:"), ch...), nil
}

// controlPlane answers the token route with answer(n) for the n-th call.
type controlPlane struct {
	*httptest.Server
	calls int32
}

func newControlPlane(t *testing.T, answer func(n int32, w http.ResponseWriter, r *http.Request)) *controlPlane {
	t.Helper()
	c := &controlPlane{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != attestationTokenPath {
			http.NotFound(w, r)
			return
		}
		n := atomic.AddInt32(&c.calls, 1)
		answer(n, w, r)
	}))
	t.Cleanup(c.Close)
	return c
}

func tokenAnswer(tok, server string, ttl time.Duration) func(int32, http.ResponseWriter, *http.Request) {
	return func(_ int32, w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_at": time.Now().Add(ttl).Unix(), "attestation_server": server})
	}
}

func TestPlatformVerificationNeedsThePlatform(t *testing.T) {
	t.Setenv(EnvControlPlaneURL, "")
	if _, err := PlatformVerification(context.Background()); err == nil || !strings.Contains(err.Error(), "not on the Privasys platform") {
		t.Fatalf("no control plane: %v", err)
	}
	t.Setenv(EnvControlPlaneURL, "https://api.example")
	t.Setenv("PRIVASYS_MANAGER_URL", "")
	t.Setenv("PRIVASYS_CONTAINER_TOKEN", "")
	if _, err := PlatformVerification(context.Background()); err == nil || !strings.Contains(err.Error(), "no manager") {
		t.Fatalf("no manager: %v", err)
	}
	for _, bad := range []string{"http://api.example", "ftp://x", "https://u@api.example", "api.example"} {
		if _, err := newPlatformToken(bad, &fakeIdentity{}, nil); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestPlatformVerificationBaseAndExtra(t *testing.T) {
	t.Setenv(EnvAttestationServers, "")
	for server, extras := range map[string]int{
		"":                                   0,
		PrivasysAttestationServer:            0,
		"https://as.privasys.org":            0, // another spelling of Privasys's
		"https://AS.privasys.org:443/other/": 0,
		"https://as.other.example/verify":    1,
	} {
		cp := newControlPlane(t, tokenAnswer("tok", server, 15*time.Minute))
		qv, err := platformVerification(context.Background(), cp.URL, &fakeIdentity{}, nil)
		if err != nil {
			t.Fatalf("%q: %v", server, err)
		}
		if len(qv.Base) != 1 || qv.Base[0].URL != PrivasysAttestationServer || len(qv.Extra) != extras {
			t.Fatalf("%q: base %+v extra %+v", server, qv.Base, qv.Extra)
		}
		if tok, _ := qv.Base[0].Token.Token(context.Background()); tok != "tok" {
			t.Errorf("%q: base token %q", server, tok)
		}
		for _, e := range qv.Extra {
			if e.Token != nil {
				t.Errorf("%q: an added server got a token", server)
			}
		}
	}
	cp := newControlPlane(t, tokenAnswer("tok", "http://as.other.example/verify", 15*time.Minute))
	if _, err := platformVerification(context.Background(), cp.URL, &fakeIdentity{}, nil); err == nil {
		t.Error("a plain-http attestation server from the control plane was added")
	}
}

func TestAPrivateDeploymentKeepsItsOwnBase(t *testing.T) {
	t.Setenv(EnvAttestationServers, "https://as.corp.example/verify")
	cp := newControlPlane(t, tokenAnswer("tok", "https://as.corp.example", 15*time.Minute))
	qv, err := platformVerification(context.Background(), cp.URL, &fakeIdentity{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(qv.Base) != 1 || qv.Base[0].URL != "https://as.corp.example/verify" || qv.Base[0].Token != nil || len(qv.Extra) != 0 {
		t.Fatalf("base %+v extra %+v", qv.Base, qv.Extra)
	}
}

func TestTheTokenRequestCarriesTheAppIdentity(t *testing.T) {
	var got http.Header
	cp := newControlPlane(t, func(n int32, w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		tokenAnswer("tok", "", 15*time.Minute)(n, w, r)
	})
	src, _ := newPlatformToken(cp.URL+"/", &fakeIdentity{}, nil)
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	ch, err := base64.StdEncoding.DecodeString(got.Get("X-Privasys-App-Challenge"))
	if err != nil || len(ch) != ContextLen {
		t.Fatalf("challenge %q", got.Get("X-Privasys-App-Challenge"))
	}
	if at := int64(binary.BigEndian.Uint64(ch[:8])); time.Since(time.Unix(at, 0)) > time.Minute {
		t.Errorf("challenge time %d", at)
	}
	ev, _ := base64.StdEncoding.DecodeString(got.Get("X-Privasys-App-Evidence"))
	id, _ := base64.StdEncoding.DecodeString(got.Get("X-Privasys-App-Identity"))
	if string(id) != "leaf" || !strings.HasSuffix(string(ev), string(ch)) {
		t.Errorf("identity %q evidence %q", id, ev)
	}
	if got.Get("Authorization") != "" {
		t.Error("the token request carried a bearer")
	}
}

func TestATokenThatCannotBeHadRefuses(t *testing.T) {
	for name, answer := range map[string]func(int32, http.ResponseWriter, *http.Request){
		"401":       func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
		"503":       func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"no token":  tokenAnswer("", "", 15*time.Minute),
		"expired":   tokenAnswer("tok", "", -time.Minute),
		"too short": tokenAnswer("tok", "", 30*time.Second),
		"redirect": func(_ int32, w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		},
		"not json": func(_ int32, w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) },
	} {
		cp := newControlPlane(t, answer)
		if _, err := platformVerification(context.Background(), cp.URL, &fakeIdentity{}, nil); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func TestTheTokenIsCachedAndRenewed(t *testing.T) {
	cp := newControlPlane(t, tokenAnswer("tok", "", 15*time.Minute))
	src, _ := newPlatformToken(cp.URL, &fakeIdentity{}, nil)
	for i := 0; i < 3; i++ {
		if _, err := src.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if cp.calls != 1 {
		t.Fatalf("fetched %d times", cp.calls)
	}
	src.Invalidate()
	_, _ = src.Token(context.Background())
	src.mu.Lock()
	src.expires = time.Now().Add(30 * time.Second) // within a minute of expiry
	src.mu.Unlock()
	_, _ = src.Token(context.Background())
	if cp.calls != 3 {
		t.Fatalf("fetched %d times, want 3", cp.calls)
	}
}

// A 401 from a base server drops the bearer and asks once more with a new one;
// a second 401 refuses.
func TestA401FetchesOnceMoreThenRefuses(t *testing.T) {
	cp := newControlPlane(t, func(n int32, w http.ResponseWriter, r *http.Request) {
		tokenAnswer("tok"+string(rune('0'+n)), "", 15*time.Minute)(n, w, r)
	})
	src, _ := newPlatformToken(cp.URL, &fakeIdentity{}, nil)
	var asked []string
	as := newServer(t, nil)
	as.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer tok2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	})
	qv := QuoteVerification{Base: []AttestationServer{{URL: as.URL, Token: src}}}
	if _, err := verifyWith(t, qv); err != nil {
		t.Fatalf("after one refetch: %v (asked %v)", err, asked)
	}
	if len(asked) != 2 || cp.calls != 2 {
		t.Fatalf("asked %v, fetched %d", asked, cp.calls)
	}
	// The server now refuses every bearer: one refetch, then a refusal.
	as.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	if _, err := verifyWith(t, qv); err == nil {
		t.Fatal("a server refusing every bearer verified")
	}
	if cp.calls != 3 {
		t.Fatalf("fetched %d times, want 3", cp.calls)
	}
}
