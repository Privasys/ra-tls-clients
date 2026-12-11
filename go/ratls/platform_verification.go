// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

// PlatformVerification: the quote verification of a workload running on the
// Privasys platform, with the attestation-server bearer fetched and renewed by
// the library itself.
//
// The workload proves who it is to the control plane with its app identity
// (EgressIdentity.HeaderEvidence: the identity leaf and a quote over a fresh
// challenge), on GET <control plane>/api/v1/attestation/token. The answer is
// a bearer scoped to the attestation server only, its expiry, and the
// platform's attestation server URL.
//
//   - The base is DeploymentBase: Privasys's servers, which get the bearer,
//     unless the operator of a private deployment set PRIVASYS_ATTESTATION_SERVERS.
//   - The control plane's attestation_server is only ever ADDED, without the
//     bearer, and dropped when it has the origin of a base server: a wrong or
//     misspelt answer can at most cause a refusal, never a weaker check.
//   - The identity evidence goes to the control plane only, never to an
//     attestation server; the bearer goes to Privasys's servers only.
//   - The bearer is cached per process and never used within a minute of its
//     expiry. A 401 from a base server drops it; the call fetches once more,
//     then refuses.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// EnvControlPlaneURL is the control plane a platform workload asks for its
// attestation-server bearer. The runtime sets it (with no trailing slash) and
// overwrites any value an app puts in its own image or config; empty means
// the workload is not on the platform.
const EnvControlPlaneURL = "PRIVASYS_CONTROL_PLANE_URL"

// attestationTokenPath is the control plane's mint-only route.
const attestationTokenPath = "/api/v1/attestation/token"

// tokenEarly is how long before its expiry a bearer stops being used.
const tokenEarly = time.Minute

// headerIdentity makes the app-identity headers' identity leaf and quote for
// a challenge (EgressIdentity.HeaderEvidence); an interface for tests.
type headerIdentity interface {
	HeaderEvidence(challenge []byte) (certDER []byte, quote []byte, err error)
}

// PlatformVerification is the QuoteVerification of a workload on the
// Privasys platform. It reads PRIVASYS_CONTROL_PLANE_URL, PRIVASYS_MANAGER_URL
// and PRIVASYS_CONTAINER_TOKEN (all set by the runtime), fetches a first
// bearer to check that it works, and refuses off the platform.
func PlatformVerification(ctx context.Context) (QuoteVerification, error) {
	cp := strings.TrimSpace(os.Getenv(EnvControlPlaneURL))
	if cp == "" {
		return QuoteVerification{}, fmt.Errorf("ratls: %s is not set: this workload is not on the Privasys platform, so it has no attestation-server token", EnvControlPlaneURL)
	}
	mgr, tok := os.Getenv("PRIVASYS_MANAGER_URL"), os.Getenv("PRIVASYS_CONTAINER_TOKEN")
	if mgr == "" || tok == "" {
		return QuoteVerification{}, errors.New("ratls: no manager (PRIVASYS_MANAGER_URL, PRIVASYS_CONTAINER_TOKEN): this workload cannot prove its identity to the control plane")
	}
	return platformVerification(ctx, cp, NewEgressIdentity(mgr, tok), nil)
}

func platformVerification(ctx context.Context, controlPlane string, id headerIdentity, hc *http.Client) (QuoteVerification, error) {
	src, err := newPlatformToken(controlPlane, id, hc)
	if err != nil {
		return QuoteVerification{}, err
	}
	if _, err := src.Token(ctx); err != nil {
		return QuoteVerification{}, err
	}
	base, err := DeploymentBase(src)
	if err != nil {
		return QuoteVerification{}, err
	}
	qv := QuoteVerification{Base: base}
	if s := src.server(); s != "" {
		same := false
		for _, b := range base {
			if sameOrigin(s, b.URL) {
				same = true
			}
		}
		if !same {
			if _, err := checkServerURL(s); err != nil {
				return QuoteVerification{}, fmt.Errorf("ratls: the control plane's attestation server: %w", err)
			}
			qv.AddExtra(AttestationServer{URL: s})
		}
	}
	return qv, nil
}

// platformToken is the cached, renewed bearer.
type platformToken struct {
	url string
	id  headerIdentity
	hc  *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
	attSrv  string
}

func newPlatformToken(controlPlane string, id headerIdentity, hc *http.Client) (*platformToken, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(controlPlane), "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!(strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "http") && isLoopback(strings.ToLower(u.Hostname()))) {
		return nil, fmt.Errorf("ratls: %s must be an https URL, not %q", EnvControlPlaneURL, controlPlane)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	} else {
		c := *hc
		hc = &c
	}
	hc.CheckRedirect = noRedirects
	if err := checkHTTPClient(hc); err != nil {
		return nil, fmt.Errorf("ratls: control plane: %w", err)
	}
	return &platformToken{url: u.String() + attestationTokenPath, id: id, hc: hc}, nil
}

// Token returns a bearer that is not within a minute of its expiry, fetching
// one when needed.
func (p *platformToken) Token(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.token != "" && time.Now().Add(tokenEarly).Before(p.expires) {
		return p.token, nil
	}
	p.token = ""
	tok, exp, srv, err := p.fetch(ctx)
	if err != nil {
		return "", err
	}
	p.token, p.expires, p.attSrv = tok, exp, srv
	return tok, nil
}

// Invalidate drops the cached bearer (after a 401 from its server).
func (p *platformToken) Invalidate() {
	p.mu.Lock()
	p.token = ""
	p.mu.Unlock()
}

func (p *platformToken) server() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attSrv
}

func (p *platformToken) fetch(ctx context.Context) (string, time.Time, string, error) {
	challenge := make([]byte, ContextLen)
	binary.BigEndian.PutUint64(challenge[:8], uint64(time.Now().Unix()))
	if _, err := rand.Read(challenge[8:]); err != nil {
		return "", time.Time{}, "", err
	}
	der, quote, err := p.id.HeaderEvidence(challenge)
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("ratls: the app identity for the attestation token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return "", time.Time{}, "", err
	}
	req.Header.Set("X-Privasys-App-Identity", base64.StdEncoding.EncodeToString(der))
	req.Header.Set("X-Privasys-App-Challenge", base64.StdEncoding.EncodeToString(challenge))
	req.Header.Set("X-Privasys-App-Evidence", base64.StdEncoding.EncodeToString(quote))
	resp, err := p.hc.Do(req)
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("ratls: attestation token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("ratls: attestation token: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, "", fmt.Errorf("ratls: attestation token: the control plane answered HTTP %d: %s", resp.StatusCode, verifierExcerpt(body))
	}
	var out struct {
		Token             string `json:"token"`
		ExpiresAt         int64  `json:"expires_at"`
		AttestationServer string `json:"attestation_server"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", time.Time{}, "", fmt.Errorf("ratls: attestation token: the answer does not parse: %w", err)
	}
	exp := time.Unix(out.ExpiresAt, 0)
	if out.Token == "" || !time.Now().Add(tokenEarly).Before(exp) {
		return "", time.Time{}, "", errors.New("ratls: attestation token: the control plane gave no token, or one that has expired")
	}
	return out.Token, exp, out.AttestationServer, nil
}

// sameOrigin reports whether a and b have the same scheme, host and port.
func sameOrigin(a, b string) bool {
	ua, ea := url.Parse(strings.TrimSpace(a))
	ub, eb := url.Parse(strings.TrimSpace(b))
	if ea != nil || eb != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "http") {
			return "80"
		}
		return "443"
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Hostname(), ub.Hostname()) && port(ua) == port(ub)
}
