// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Quote verification by attestation servers (v1).
//!
//! The rules, the same in every language of this library:
//! - every server in `base` and `extra` is asked, with no stop after the first
//!   and no sampling;
//! - every one of them must confirm the quote: a server that cannot be
//!   reached, times out, answers an error, a redirect or a non-success
//!   status, or answers something that does not parse, refuses;
//! - `base` is never empty: there is no way to verify with no server, except
//!   [`mock_quote_verification`] in a build with the `ratls_mock` feature;
//! - only the attestation servers verify a quote: the local checks of the
//!   measurement and `report_data` come first, but never stand in for them.
//!
//! `base` is the deployment's list: Privasys's servers on the public platform
//! ([`privasys_servers`], [`deployment_base`]); a private deployment's
//! operator may replace it. `extra` is what the caller adds, and can never
//! remove a base server.

use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use super::{
    parse_https_endpoint, verify_quote_with, QuoteVerificationConfig, QuoteVerificationResult,
    QuoteVerificationStatus, VerifyError, VerifyErrorKind,
};

/// Privasys's attestation server, built in.
pub const PRIVASYS_ATTESTATION_SERVER: &str = "https://as.privasys.org/verify";

/// Names the base attestation servers of a private deployment: comma-separated
/// https URLs. OPERATOR-OWNED: the runtime sets it from the deployment's
/// configuration and overwrites any value an app puts in its own image or
/// config. An app must never set it. Empty, or unset, means Privasys's servers.
pub const ENV_ATTESTATION_SERVERS: &str = "PRIVASYS_ATTESTATION_SERVERS";

/// Default per-server deadline, covering the token and the request.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Gives the bearer token for one attestation server.
///
/// `token()` runs on a thread of its own and is waited for only until the
/// server's deadline: a source that hangs is refused at the deadline, but
/// its thread keeps running until `token()` returns. Make it return.
pub trait TokenSource: Send + Sync + std::fmt::Debug {
    /// The token to send now.
    fn token(&self) -> Result<String, String>;
    /// Drop a cached token the server refused (HTTP 401). The verifier then
    /// asks once more, and a second refusal stands. A static token keeps
    /// the default, which does nothing, so it is never retried.
    fn invalidate(&self) {}
    /// Whether invalidate does anything (a token that can be fetched anew).
    fn renewable(&self) -> bool {
        false
    }
}

/// A token that never changes.
#[derive(Debug, Clone)]
pub struct StaticToken(pub String);

impl TokenSource for StaticToken {
    fn token(&self) -> Result<String, String> {
        Ok(self.0.clone())
    }
}

/// One server that must confirm the quote.
#[derive(Debug, Clone, Default)]
pub struct AttestationServer {
    /// The server's verify endpoint: an https URL.
    pub url: String,
    /// The bearer sent to this server and no other; `None` sends none.
    pub token: Option<Arc<dyn TokenSource>>,
    /// The deadline in seconds, covering the token and the request (default
    /// 10). A server that does not answer in time refuses the connection.
    pub timeout_secs: u64,
}

impl AttestationServer {
    /// A server with no token and the default deadline.
    pub fn new(url: impl Into<String>) -> Self {
        AttestationServer {
            url: url.into(),
            token: None,
            timeout_secs: 0,
        }
    }

    fn deadline(&self) -> Duration {
        if self.timeout_secs > 0 {
            Duration::from_secs(self.timeout_secs)
        } else {
            DEFAULT_TIMEOUT
        }
    }
}

/// Which attestation servers verify a quote, and how their answers are judged.
#[derive(Debug, Clone, Default)]
pub struct QuoteVerification {
    /// The deployment's list, never empty.
    pub base: Vec<AttestationServer>,
    /// The caller's additions. A URL already listed is asked once, as the
    /// first entry (so a base entry keeps its token).
    pub extra: Vec<AttestationServer>,
    /// Statuses accepted in addition to `Ok`, from every server.
    pub accepted_statuses: Vec<QuoteVerificationStatus>,
    /// Check every server's reported Intel TCB status against the secure
    /// floor plus `acceptable_tcb_statuses`.
    pub enforce_tcb_status: bool,
    pub acceptable_tcb_statuses: Vec<String>,
    mock: bool,
}

impl QuoteVerification {
    /// A verification by `base`, with no extras and the default judging.
    pub fn new(base: Vec<AttestationServer>) -> Self {
        QuoteVerification {
            base,
            ..Default::default()
        }
    }

    /// Add `s` unless its URL is already listed (compared normalised).
    pub fn add_extra(&mut self, s: AttestationServer) {
        if let Ok(key) = normalise(&s.url) {
            if self
                .base
                .iter()
                .chain(self.extra.iter())
                .any(|h| normalise(&h.url).as_deref() == Ok(key.as_str()))
            {
                return;
            }
        }
        self.extra.push(s);
    }

    /// Whether this is the mock (a `ratls_mock` build only).
    pub(crate) fn is_mock(&self) -> bool {
        self.mock
    }

    /// The list to ask: base then extra, each normalised URL once.
    fn servers(&self) -> Result<Vec<&AttestationServer>, VerifyError> {
        if self.base.is_empty() {
            return Err(no_server());
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for s in self.base.iter().chain(self.extra.iter()) {
            let key =
                normalise(&s.url).map_err(|e| VerifyError::new(VerifyErrorKind::Config, e))?;
            if seen.insert(key) {
                out.push(s);
            }
        }
        Ok(out)
    }
}

/// The refusal of a policy with no attestation server.
pub(crate) fn no_server() -> VerifyError {
    VerifyError::new(
        VerifyErrorKind::Config,
        "no attestation server: the quote cannot be verified, so the connection is refused",
    )
}

/// Privasys's built-in list, with `token` as the bearer of each.
pub fn privasys_servers(token: Option<Arc<dyn TokenSource>>) -> Vec<AttestationServer> {
    vec![AttestationServer {
        url: PRIVASYS_ATTESTATION_SERVER.to_string(),
        token,
        timeout_secs: 0,
    }]
}

/// This deployment's base list: the operator's `PRIVASYS_ATTESTATION_SERVERS`
/// when it names any server, otherwise Privasys's servers with `token`. A
/// private deployment's servers get no token here.
pub fn deployment_base(
    token: Option<Arc<dyn TokenSource>>,
) -> Result<Vec<AttestationServer>, String> {
    deployment_base_from(
        &std::env::var(ENV_ATTESTATION_SERVERS).unwrap_or_default(),
        token,
    )
}

fn deployment_base_from(
    value: &str,
    token: Option<Arc<dyn TokenSource>>,
) -> Result<Vec<AttestationServer>, String> {
    let mut out = Vec::new();
    for u in value.split(',').map(str::trim).filter(|u| !u.is_empty()) {
        normalise(u).map_err(|e| format!("{ENV_ATTESTATION_SERVERS}: {e}"))?;
        out.push(AttestationServer::new(u));
    }
    if out.is_empty() {
        return Ok(privasys_servers(token));
    }
    Ok(out)
}

/// The mock: accepts any quote without asking a server. Only in a build with
/// the `ratls_mock` feature, for tests against mock enclaves.
#[cfg(feature = "ratls_mock")]
pub fn mock_quote_verification() -> QuoteVerification {
    QuoteVerification {
        mock: true,
        ..Default::default()
    }
}

/// An attestation server URL, checked and normalised: https only, host
/// lower-case, the default port and a trailing slash dropped.
pub(crate) fn normalise(url: &str) -> Result<String, String> {
    let url = url.trim();
    let (host, port, path) = parse_https_endpoint(url)?;
    if url.contains('#') {
        return Err(format!(
            "the attestation server endpoint must be an https URL: {url:?}"
        ));
    }
    let host = host.to_ascii_lowercase();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let authority = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };
    let (p, q) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path.as_str(), None),
    };
    let mut n = format!("https://{authority}{}", p.trim_end_matches('/'));
    if let Some(q) = q {
        n.push('?');
        n.push_str(q);
    }
    Ok(n)
}

/// One server's confirmation.
#[derive(Debug, Clone)]
pub struct ServerVerdict {
    pub url: String,
    pub result: QuoteVerificationResult,
}

/// Ask every server and require each to confirm; the verdicts in list order.
pub(crate) fn verify_all(
    qv: &QuoteVerification,
    quote: &[u8],
    gpu_evidence: Option<&[u8]>,
    allowed_platforms: &[String],
    tee: &str,
    roots: &rustls::RootCertStore,
) -> Result<Vec<ServerVerdict>, VerifyError> {
    if qv.mock {
        return Ok(mock_verdicts());
    }
    let list = qv.servers()?;
    let results: Vec<Result<QuoteVerificationResult, VerifyError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = list
            .iter()
            .map(|s| {
                let s: &AttestationServer = s;
                scope.spawn(move || {
                    ask_with_retry(qv, s, quote, gpu_evidence, allowed_platforms, tee, roots)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(VerifyError::new(
                        VerifyErrorKind::AsUnreachable,
                        "the attestation server check panicked",
                    ))
                })
            })
            .collect()
    });
    let mut verdicts = Vec::with_capacity(list.len());
    for (s, r) in list.iter().zip(results) {
        match r {
            Ok(result) => verdicts.push(ServerVerdict {
                url: s.url.clone(),
                result,
            }),
            Err(e) => {
                return Err(VerifyError::new(
                    e.kind,
                    format!("attestation server {}: {}", s.url, e.message),
                ))
            }
        }
    }
    // The servers must agree on the platform they verified.
    let mut want = "";
    for v in &verdicts {
        let id = v.result.platform_id();
        if id.is_empty() {
            continue;
        }
        if want.is_empty() {
            want = id;
        } else if id != want {
            return Err(VerifyError::new(
                VerifyErrorKind::AsRejected,
                format!("the attestation servers report different platforms ({want}, {id})"),
            ));
        }
    }
    Ok(verdicts)
}

#[cfg(feature = "ratls_mock")]
fn mock_verdicts() -> Vec<ServerVerdict> {
    vec![ServerVerdict {
        url: "mock".into(),
        result: QuoteVerificationResult {
            status: QuoteVerificationStatus::Ok,
            tcb_date: None,
            advisory_ids: Vec::new(),
            tcb_status: None,
            platform_instance_id: String::new(),
            ppid: String::new(),
            fmspc: String::new(),
            chip_id: String::new(),
            platform_from_quote: false,
            gpu: None,
        },
    }]
}

#[cfg(not(feature = "ratls_mock"))]
fn mock_verdicts() -> Vec<ServerVerdict> {
    unreachable!("mock quote verification in a build without the ratls_mock feature")
}

/// One server's verdict; a 401 with a renewable token drops it and asks once
/// more, within the same deadline.
fn ask_with_retry(
    qv: &QuoteVerification,
    s: &AttestationServer,
    quote: &[u8],
    gpu: Option<&[u8]>,
    allowed: &[String],
    tee: &str,
    roots: &rustls::RootCertStore,
) -> Result<QuoteVerificationResult, VerifyError> {
    let until = Instant::now() + s.deadline();
    let first = ask(qv, s, quote, gpu, allowed, tee, roots, until);
    match (&first, &s.token) {
        (Err(e), Some(tok)) if e.http_status() == Some(401) && tok.renewable() => {
            tok.invalidate();
            ask(qv, s, quote, gpu, allowed, tee, roots, until)
        }
        _ => first,
    }
}

#[allow(clippy::too_many_arguments)]
fn ask(
    qv: &QuoteVerification,
    s: &AttestationServer,
    quote: &[u8],
    gpu: Option<&[u8]>,
    allowed: &[String],
    tee: &str,
    roots: &rustls::RootCertStore,
    until: Instant,
) -> Result<QuoteVerificationResult, VerifyError> {
    let token = match &s.token {
        None => None,
        Some(src) => {
            let t = token_within(src.clone(), until)?;
            if t.is_empty() {
                return Err(VerifyError::new(
                    VerifyErrorKind::Config,
                    format!("no token for {}", s.url),
                ));
            }
            Some(t)
        }
    };
    let left = until
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            VerifyError::new(
                VerifyErrorKind::AsUnreachable,
                format!("{}: no answer within the deadline", s.url),
            )
        })?;
    let config = QuoteVerificationConfig {
        endpoint: s.url.clone(),
        token,
        accepted_statuses: qv.accepted_statuses.clone(),
        enforce_tcb_status: qv.enforce_tcb_status,
        acceptable_tcb_statuses: qv.acceptable_tcb_statuses.clone(),
        timeout: left,
    };
    verify_quote_with(quote, gpu, &config, allowed, tee, roots.clone())
}

/// The token from `src`, or a refusal when it does not come by `until`.
fn token_within(src: Arc<dyn TokenSource>, until: Instant) -> Result<String, VerifyError> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(src.token());
    });
    let left = until.saturating_duration_since(Instant::now());
    match rx.recv_timeout(left) {
        Ok(Ok(t)) => Ok(t),
        Ok(Err(e)) => Err(VerifyError::new(
            VerifyErrorKind::Config,
            format!("the attestation server token: {e}"),
        )),
        Err(_) => Err(VerifyError::new(
            VerifyErrorKind::AsUnreachable,
            "the attestation server token did not come within the deadline",
        )),
    }
}

#[cfg(test)]
pub(crate) fn deployment_base_for_test(
    value: &str,
    token: Option<Arc<dyn TokenSource>>,
) -> Result<Vec<AttestationServer>, String> {
    deployment_base_from(value, token)
}
