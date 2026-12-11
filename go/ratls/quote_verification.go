// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package ratls

// Quote verification by attestation servers (v1.0.0).
//
// The rules, the same in every language of this library:
//   - every server in Base and Extra is asked, with no stop after the first and
//     no sampling;
//   - every one of them must confirm the quote: a server that cannot be
//     reached, times out, answers an error or a non-success status, or answers
//     something that does not parse, refuses the connection;
//   - Base is never empty: there is no way to verify with no server, except
//     MockQuoteVerification in a build with the ratls_mock tag;
//   - only the attestation servers verify a quote: local checks of the
//     measurement and report_data come first, but never stand in for them.
//
// Base is the deployment's list. On the public Privasys platform it is
// Privasys's servers (PrivasysServers, DeploymentBase, PlatformVerification);
// a private deployment's operator may replace it (DeploymentBase). Extra is
// what the caller adds, and can never remove a base server.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// PrivasysAttestationServer is Privasys's attestation server, built in.
const PrivasysAttestationServer = "https://as.privasys.org/verify"

// EnvAttestationServers names the base attestation servers of a private
// deployment: comma-separated https URLs. It is OPERATOR-OWNED: the runtime
// sets it from the deployment's configuration and overwrites any value an app
// puts in its own image or config. An app must never set it. Empty, or
// unset, means Privasys's servers.
const EnvAttestationServers = "PRIVASYS_ATTESTATION_SERVERS"

// TokenSource gives the bearer token for one attestation server.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is a TokenSource that always gives the same token.
type StaticToken string

// Token returns the token.
func (t StaticToken) Token(context.Context) (string, error) { return string(t), nil }

// AttestationServer is one server that must confirm the quote.
type AttestationServer struct {
	// URL is the server's verify endpoint: https, or http on a loopback
	// address only.
	URL string
	// Token, when set, gives the bearer sent to this server and no other.
	Token TokenSource
	// HTTPClient, when set, sends the request. Redirects are never followed
	// and a client that skips TLS certificate checks is refused.
	HTTPClient *http.Client
	// TimeoutSecs bounds the request (default 10). A server that does not
	// answer in time refuses the connection.
	TimeoutSecs int
}

// QuoteVerification says which attestation servers verify a quote, and how
// their answers are judged.
type QuoteVerification struct {
	// Base is the deployment's list, never empty.
	Base []AttestationServer
	// Extra is the caller's additions. A URL already in Base is asked once,
	// as the base entry.
	Extra []AttestationServer
	// AcceptedStatuses lists statuses accepted in addition to "OK", from
	// every server.
	AcceptedStatuses []QuoteVerificationStatus
	// EnforceTCBStatus checks every server's reported Intel TCB status
	// against the secure floor plus AcceptableTCBStatuses.
	EnforceTCBStatus      bool
	AcceptableTCBStatuses []TCBStatus

	mock bool // MockQuoteVerification, in a ratls_mock build only
}

// PrivasysServers is Privasys's built-in list, with tok as the bearer for
// each (nil: none).
func PrivasysServers(tok TokenSource) []AttestationServer {
	return []AttestationServer{{URL: PrivasysAttestationServer, Token: tok}}
}

// DeploymentBase is this deployment's base list: the operator's
// PRIVASYS_ATTESTATION_SERVERS when it names any server, otherwise
// Privasys's servers. tok is the bearer for Privasys's servers; a private
// deployment's servers get none here (add a TokenSource to the entries
// yourself if they need one).
func DeploymentBase(tok TokenSource) ([]AttestationServer, error) {
	var out []AttestationServer
	for _, u := range strings.Split(os.Getenv(EnvAttestationServers), ",") {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		if _, err := checkServerURL(u); err != nil {
			return nil, fmt.Errorf("ratls: %s: %w", EnvAttestationServers, err)
		}
		out = append(out, AttestationServer{URL: u})
	}
	if len(out) == 0 {
		return PrivasysServers(tok), nil
	}
	return out, nil
}

// AddExtra adds s unless its URL is already listed (compared normalised).
func (q *QuoteVerification) AddExtra(s AttestationServer) {
	key, err := checkServerURL(s.URL)
	if err == nil {
		for _, have := range append(append([]AttestationServer{}, q.Base...), q.Extra...) {
			if k, _ := checkServerURL(have.URL); k == key {
				return
			}
		}
	}
	q.Extra = append(q.Extra, s)
}

// checkServerURL validates an attestation server URL and returns its
// normalised form: scheme and host lower-case, a default port and a trailing
// slash dropped.
func checkServerURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("attestation server %q is not a valid URL", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	switch {
	case scheme == "https":
	case scheme == "http" && isLoopback(host):
	default:
		return "", fmt.Errorf("attestation server %q must be https (http only on a loopback address)", raw)
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	n := scheme + "://" + host + path
	if u.RawQuery != "" {
		n += "?" + u.RawQuery
	}
	return n, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// servers is the list to ask: Base then Extra, each normalised URL once (the
// first entry wins, so a base entry keeps its token).
func (q *QuoteVerification) servers() ([]AttestationServer, error) {
	if len(q.Base) == 0 {
		return nil, errors.New("ratls: no attestation server: the quote cannot be verified, so the connection is refused")
	}
	seen := map[string]bool{}
	var out []AttestationServer
	for _, s := range append(append([]AttestationServer{}, q.Base...), q.Extra...) {
		key, err := checkServerURL(s.URL)
		if err != nil {
			return nil, fmt.Errorf("ratls: %w", err)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if err := checkHTTPClient(s.HTTPClient); err != nil {
			return nil, fmt.Errorf("ratls: attestation server %s: %w", s.URL, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// checkHTTPClient refuses a client that does not check the server's TLS
// certificate.
func checkHTTPClient(c *http.Client) error {
	if c == nil || c.Transport == nil {
		return nil
	}
	if t, ok := c.Transport.(*http.Transport); ok && t.TLSClientConfig != nil && t.TLSClientConfig.InsecureSkipVerify {
		return errors.New("its HTTP client skips TLS certificate checks")
	}
	return nil
}

// call is one server's request settings, with the judging policy.
func (q *QuoteVerification) call(ctx context.Context, s AttestationServer) (*serverCall, error) {
	c := &serverCall{
		Endpoint:              s.URL,
		AcceptedStatuses:      q.AcceptedStatuses,
		EnforceTCBStatus:      q.EnforceTCBStatus,
		AcceptableTCBStatuses: q.AcceptableTCBStatuses,
		TimeoutSecs:           s.TimeoutSecs,
		HTTPClient:            s.HTTPClient,
		ctx:                   ctx,
	}
	if s.Token != nil {
		tok, err := s.Token.Token(ctx)
		if err != nil {
			return nil, fmt.Errorf("the token for %s: %w", s.URL, err)
		}
		if tok == "" {
			return nil, fmt.Errorf("no token for %s", s.URL)
		}
		c.Token = tok
	}
	return c, nil
}

// ServerVerdict is one attestation server's confirmation.
type ServerVerdict struct {
	URL    string
	Result *QuoteVerificationResult
	GPU    *GPUAttestationResult
}

// verifyAll asks every server and requires each to confirm. It returns the
// verdicts in list order.
func (q *QuoteVerification) verifyAll(ev *Evidence, allowedPlatforms []string) ([]ServerVerdict, error) {
	if q.mock {
		return mockVerdicts(), nil
	}
	list, err := q.servers()
	if err != nil {
		return nil, err
	}
	verdicts := make([]ServerVerdict, len(list))
	errs := make([]error, len(list))
	var wg sync.WaitGroup
	for i, s := range list {
		wg.Add(1)
		go func(i int, s AttestationServer) {
			defer wg.Done()
			verdicts[i].URL = s.URL
			ctx, cancel := context.WithTimeout(context.Background(), s.timeout())
			defer cancel()
			verdicts[i].Result, verdicts[i].GPU, errs[i] = q.ask(ctx, s, ev, allowedPlatforms)
			// A bearer the server no longer takes is dropped and fetched once
			// more, within the same deadline; a second refusal stands.
			var se *serverStatusError
			if inv, ok := s.Token.(interface{ Invalidate() }); ok && errors.As(errs[i], &se) && se.code == http.StatusUnauthorized {
				inv.Invalidate()
				verdicts[i].Result, verdicts[i].GPU, errs[i] = q.ask(ctx, s, ev, allowedPlatforms)
			}
		}(i, s)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("attestation server %s: %w", list[i].URL, err)
		}
	}
	// The servers must agree on the platform they verified.
	want := ""
	for _, v := range verdicts {
		id := v.Result.PlatformID()
		if id == "" {
			continue
		}
		if want == "" {
			want = id
		} else if id != want {
			return nil, fmt.Errorf("the attestation servers report different platforms (%s, %s)", want, id)
		}
	}
	return verdicts, nil
}

// ask is one server's verdict.
func (q *QuoteVerification) ask(ctx context.Context, s AttestationServer, ev *Evidence, allowedPlatforms []string) (*QuoteVerificationResult, *GPUAttestationResult, error) {
	c, err := q.call(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	if len(ev.GPUEvidence) > 0 {
		return verifyTDXGPU(ev.Quote, ev.GPUEvidence, c, allowedPlatforms, ev.TEE)
	}
	r, err := verifyQuote(ev.Quote, c, allowedPlatforms, ev.TEE)
	return r, nil, err
}

// serverStatusError is a non-success HTTP answer from an attestation server.
type serverStatusError struct {
	what string
	code int
	body string
}

func (e *serverStatusError) Error() string {
	return fmt.Sprintf("%s: server returned HTTP %d: %s", e.what, e.code, e.body)
}

// noRedirects stops a request at the first redirect, which then fails as a
// non-success answer.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// timeout is one server's deadline, covering its token fetch and its request.
func (s AttestationServer) timeout() time.Duration {
	if s.TimeoutSecs > 0 {
		return time.Duration(s.TimeoutSecs) * time.Second
	}
	if s.HTTPClient != nil && s.HTTPClient.Timeout > 0 {
		return s.HTTPClient.Timeout
	}
	return 10 * time.Second
}

// context returns the call's context, or a background one when none was set
// (a direct call in tests).
func (c *serverCall) context() context.Context {
	if c.ctx != nil {
		return c.ctx
	}
	return context.Background()
}
