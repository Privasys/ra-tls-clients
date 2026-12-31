// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! C FFI bindings for the RA-TLS client library.
//!
//! Designed for consumption by iOS (Swift) and Android (Kotlin/JNI) native
//! modules in the Privasys Wallet mobile app.
//!
//! # Memory model
//!
//! All returned strings are heap-allocated C strings (`malloc`/`strdup`).
//! The caller must free them with `ratls_free_string()`.
//!
//! # Thread safety
//!
//! Each function is independent and thread-safe. No global state is shared.
//!
//! # Error handling
//!
//! Functions return a JSON-encoded result string. On error, the JSON
//! contains `{ "error": "message" }`. On success, it contains the
//! attestation data.

mod aead;
mod crypto;
mod keys;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::Arc;

use ratls_client::{
    privasys_servers, AttestationMode, AttestationServer, CertInfo, QuoteVerification,
    QuoteVerificationStatus, StaticToken, TeeType, TokenSource, VerificationPolicy,
};

// ---------------------------------------------------------------------------
//  JSON result types (serialized back to the caller)
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct AttestationResult {
    valid: bool,
    /// The negotiated TLS key-exchange group, e.g. "X25519MLKEM768" (the
    /// hybrid post-quantum group) or "X25519".
    #[serde(skip_serializing_if = "Option::is_none")]
    key_exchange_group: Option<String>,
    tee_type: Option<String>,
    mrenclave: Option<String>,
    mrsigner: Option<String>,
    mrtd: Option<String>,
    // TDX runtime measurement registers 1 and 2. Together with MRTD these are
    // the platform-runtime fingerprint the session-relay enc_pub is pinned to
    // (management-service hashes MRTD|RTMR1|RTMR2), so the wallet persists +
    // diffs them to detect a platform upgrade that rotates a sealed session
    // even when MRTD is unchanged. Absent for non-TDX quotes.
    #[serde(skip_serializing_if = "Option::is_none")]
    rtmr1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtmr2: Option<String>,

    // ---- Platform / VM-wide OIDs (.65230.1.x, .65230.2.x) -----------
    config_merkle_root: Option<String>,
    combined_workloads_hash: Option<String>,
    dek_origin: Option<String>,
    attestation_servers_hash: Option<String>,

    // ---- Per-workload OIDs (.65230.3.x) -----------------------------
    workload_config_merkle_root: Option<String>,
    workload_code_hash: Option<String>,
    workload_image_ref: Option<String>,
    workload_key_source: Option<String>,

    quote_verification_status: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    advisory_ids: Vec<String>,
    /// RA-TLS v2 attestation mode of the connection: "challenge",
    /// "deterministic" or "none" (certificate extensions only).
    attestation: String,
    /// The connection was opened with `accept_development_fleet`: what the
    /// caller accepted, not where the server is. Omitted when it was not.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    test_platform_accepted: bool,
    /// quote_time of the evidence (minute precision), when attested.
    #[serde(skip_serializing_if = "Option::is_none")]
    quote_time: Option<String>,
    /// The evidence family of the attested connection ("sgx", "tdx",
    /// "tdx-gpu"), where `tee_type` names only the CPU TEE.
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_family: Option<String>,
    /// The attestation server's GPU verdict, for tdx-gpu evidence verified
    /// through it.
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu: Option<GpuResult>,
    cert_subject: String,
    cert_not_before: String,
    cert_not_after: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    custom_oids: Vec<OidEntry>,
}

/// The GPU verdict as the wallet reads it (ratls_client::GpuAttestationResult).
#[derive(serde::Serialize)]
struct GpuResult {
    verified: bool,
    measurements_verified: bool,
    status: String,
    message: String,
    error: String,
    gpu_uuid: String,
    driver: String,
    vbios: String,
    cc_environment: String,
}

#[derive(serde::Serialize)]
struct OidEntry {
    oid: String,
    label: String,
    value_hex: String,
}

#[derive(serde::Serialize)]
struct ErrorResult {
    error: String,
    /// Stable failure category, so the caller can tell the user what went wrong:
    /// `as_unreachable` (a server could not be asked), `quote_invalid` or
    /// `as_rejected` (a definite bad verdict), `device_unattested` (no device
    /// token), `classical_key_exchange` (the hybrid post-quantum group was
    /// required and not negotiated), `test_platform` (the server is on the
    /// Privasys test platform and the caller did not accept it: nothing was
    /// sent), `app_mismatch`, `connection` or `config`.
    /// Every kind refuses the
    /// connection: none of them may be continued past or overridden. Omitted
    /// only for the legacy `json_error` path.
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    /// The evidence family the enclave presented ("tdx-gpu", ...), when its
    /// evidence was fetched before the verification failed. Unverified: it
    /// only lets a caller refuse a GPU enclave the attestation service could
    /// not vouch for.
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_family: Option<String>,
}

// ---------------------------------------------------------------------------
//  Helper functions
// ---------------------------------------------------------------------------

/// Convert a CertInfo to JSON result.
fn cert_info_to_result(info: &CertInfo, tee_type: Option<TeeType>) -> AttestationResult {
    let tee_str = tee_type.map(|t| match t {
        TeeType::Sgx => "sgx".to_string(),
        TeeType::Tdx => "tdx".to_string(),
        TeeType::SevSnp => "sev-snp".to_string(),
        TeeType::NvidiaGpu => "nvidia-gpu".to_string(),
    });

    // Extract known OID values as hex strings
    let find_oid = |oid: &str| -> Option<String> {
        info.custom_oids
            .iter()
            .find(|o| o.oid == oid)
            .map(|o| hex::encode(&o.value))
    };

    let is_sgx = info.evidence.as_ref().map_or(false, |e| e.tee == "sgx");
    let is_tdx = info
        .evidence
        .as_ref()
        .map_or(false, |e| e.tee.starts_with("tdx"));

    AttestationResult {
        valid: true,
        key_exchange_group: None,
        tee_type: tee_str,
        mrenclave: info.quote.as_ref().and_then(|q| {
            if is_sgx {
                let format = ratls_client::detect_sgx_format(&q.raw);
                let range = match format {
                    ratls_client::SgxQuoteFormat::DcapV3 => ratls_client::sgx_quote::MRENCLAVE,
                    ratls_client::SgxQuoteFormat::RawReport => ratls_client::sgx_report::MRENCLAVE,
                };
                if q.raw.len() > range.end {
                    Some(hex::encode(&q.raw[range]))
                } else {
                    None
                }
            } else {
                None
            }
        }),
        mrsigner: info.quote.as_ref().and_then(|q| {
            if is_sgx {
                let format = ratls_client::detect_sgx_format(&q.raw);
                let range = match format {
                    ratls_client::SgxQuoteFormat::DcapV3 => ratls_client::sgx_quote::MRSIGNER,
                    ratls_client::SgxQuoteFormat::RawReport => ratls_client::sgx_report::MRSIGNER,
                };
                if q.raw.len() > range.end {
                    Some(hex::encode(&q.raw[range]))
                } else {
                    None
                }
            } else {
                None
            }
        }),
        mrtd: info.quote.as_ref().and_then(|q| {
            if is_tdx && q.raw.len() >= ratls_client::tdx_quote::MIN_SIZE {
                Some(hex::encode(&q.raw[ratls_client::tdx_quote::MRTD]))
            } else {
                None
            }
        }),
        rtmr1: info.quote.as_ref().and_then(|q| {
            if is_tdx && q.raw.len() >= ratls_client::tdx_quote::MIN_SIZE {
                Some(hex::encode(&q.raw[ratls_client::tdx_quote::RTMR1]))
            } else {
                None
            }
        }),
        rtmr2: info.quote.as_ref().and_then(|q| {
            if is_tdx && q.raw.len() >= ratls_client::tdx_quote::MIN_SIZE {
                Some(hex::encode(&q.raw[ratls_client::tdx_quote::RTMR2]))
            } else {
                None
            }
        }),
        // One OID per field; never conflate platform (.1.x/.2.x) with
        // workload (.3.x). Caller decides which to trust.
        config_merkle_root: find_oid(ratls_client::OID_CONFIG_MERKLE_ROOT),
        combined_workloads_hash: find_oid(ratls_client::OID_COMBINED_WORKLOADS_HASH),
        attestation_servers_hash: find_oid(ratls_client::OID_ATTESTATION_SERVERS_HASH),
        dek_origin: info
            .custom_oids
            .iter()
            .find(|o| o.oid == ratls_client::OID_DEK_ORIGIN)
            .and_then(|o| String::from_utf8(o.value.clone()).ok()),

        workload_config_merkle_root: find_oid(ratls_client::OID_WORKLOAD_CONFIG_MERKLE_ROOT),
        workload_code_hash: find_oid(ratls_client::OID_WORKLOAD_CODE_HASH),
        workload_image_ref: info
            .custom_oids
            .iter()
            .find(|o| o.oid == ratls_client::OID_WORKLOAD_IMAGE_REF)
            .and_then(|o| String::from_utf8(o.value.clone()).ok()),
        workload_key_source: info
            .custom_oids
            .iter()
            .find(|o| o.oid == ratls_client::OID_WORKLOAD_KEY_SOURCE)
            .and_then(|o| String::from_utf8(o.value.clone()).ok()),
        quote_verification_status: info
            .quote_verification
            .as_ref()
            .map(|qv| qv.status.to_string()),
        advisory_ids: info
            .quote_verification
            .as_ref()
            .map(|qv| qv.advisory_ids.clone())
            .unwrap_or_default(),
        attestation: info.attestation.as_str().to_string(),
        test_platform_accepted: info.test_platform_accepted,
        quote_time: info.evidence.as_ref().map(|e| e.quote_time.clone()),
        evidence_family: info.evidence.as_ref().map(|e| e.tee.clone()),
        gpu: info
            .quote_verification
            .as_ref()
            .and_then(|qv| qv.gpu.as_ref())
            .map(|g| GpuResult {
                verified: g.verified,
                measurements_verified: g.measurements_verified,
                status: g.status.clone(),
                message: g.message.clone(),
                error: g.error.clone(),
                gpu_uuid: g.gpu_uuid.clone(),
                driver: g.driver.clone(),
                vbios: g.vbios.clone(),
                cc_environment: g.cc_environment.clone(),
            }),
        cert_subject: info.subject.clone(),
        cert_not_before: info.not_before.clone(),
        cert_not_after: info.not_after.clone(),
        custom_oids: info
            .custom_oids
            .iter()
            .map(|o| OidEntry {
                oid: o.oid.clone(),
                label: o.label.clone(),
                value_hex: hex::encode(&o.value),
            })
            .collect(),
    }
}

fn to_c_string(s: &str) -> *mut c_char {
    CString::new(s).unwrap_or_default().into_raw()
}

fn json_error(msg: &str) -> *mut c_char {
    let result = ErrorResult {
        error: msg.to_string(),
        kind: None,
        evidence_family: None,
    };
    to_c_string(
        &serde_json::to_string(&result)
            .unwrap_or_else(|_| r#"{"error":"serialization failed"}"#.to_string()),
    )
}

/// Like [`json_error`] but tags the failure with a stable [`ErrorResult::kind`]
/// so the caller can branch its recovery UX.
fn json_error_kind(msg: &str, kind: &str) -> *mut c_char {
    json_error_kind_family(msg, kind, None)
}

/// Like [`json_error_kind`], with the evidence family the enclave presented.
fn json_error_kind_family(msg: &str, kind: &str, evidence_family: Option<String>) -> *mut c_char {
    let result = ErrorResult {
        error: msg.to_string(),
        kind: Some(kind.to_string()),
        evidence_family,
    };
    to_c_string(
        &serde_json::to_string(&result)
            .unwrap_or_else(|_| r#"{"error":"serialization failed"}"#.to_string()),
    )
}

unsafe fn read_c_str(ptr: *const c_char) -> Result<String, &'static str> {
    if ptr.is_null() {
        return Err("null pointer");
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(|s| s.to_string())
        .map_err(|_| "invalid UTF-8")
}

// ---------------------------------------------------------------------------
//  C FFI functions
// ---------------------------------------------------------------------------

/// Connect to an enclave via RA-TLS and inspect its attestation certificate.
///
/// Returns a JSON string with attestation details. The caller must free
/// the returned string with `ratls_free_string()`.
///
/// # Parameters
/// - `host`: hostname or IP address (C string)
/// - `port`: port number
/// - `ca_cert_pem_path`: optional path to a CA certificate PEM file
///   (C string, NULL to skip CA verification — typical for RA-TLS)
///
/// # Returns
/// JSON string: `{ "valid": true, "tee_type": "sgx", ... }` or `{ "error": "..." }`
#[no_mangle]
pub unsafe extern "C" fn ratls_inspect(
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
) -> *mut c_char {
    inspect_inner(
        host,
        port,
        ca_cert_pem_path,
        ratls_client::KeyExchange::Prefer,
        false,
    )
}

/// `ratls_inspect` with connection options: `options_json` is an optional
/// JSON object `{"key_exchange": "prefer" | "require_hybrid",
/// "accept_development_fleet": true | false}`, as in
/// `ratls_verify`. NULL or empty is `ratls_inspect`. With `"require_hybrid"`
/// a server without the hybrid post-quantum group fails with the error kind
/// `classical_key_exchange`, which is terminal.
#[no_mangle]
pub unsafe extern "C" fn ratls_inspect_with(
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    let defaults = (ratls_client::KeyExchange::Prefer, false);
    let (key_exchange, accept) = if options_json.is_null() {
        defaults
    } else {
        match read_c_str(options_json) {
            Ok(s) if s.trim().is_empty() => defaults,
            Ok(s) => match (parse_key_exchange(&s), parse_accept_development_fleet(&s)) {
                (Ok(k), Ok(a)) => (k, a),
                (Err(e), _) | (_, Err(e)) => return json_error_kind(&e, "config"),
            },
            Err(e) => return json_error(e),
        }
    };
    inspect_inner(host, port, ca_cert_pem_path, key_exchange, accept)
}

/// The inspection shared by `ratls_inspect` and `ratls_inspect_with`.
unsafe fn inspect_inner(
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    key_exchange: ratls_client::KeyExchange,
    accept_development_fleet: bool,
) -> *mut c_char {
    let host_str = match read_c_str(host) {
        Ok(s) => s,
        Err(e) => return json_error(e),
    };

    let ca_path = if ca_cert_pem_path.is_null() {
        None
    } else {
        match read_c_str(ca_cert_pem_path) {
            Ok(s) => Some(s),
            Err(e) => return json_error(e),
        }
    };

    if let Err(e) = check_development_fleet(
        accept_development_fleet,
        ca_path.is_some(),
        ratls_client::TrustSelection::Auto,
    ) {
        return json_error_kind(&e, "config");
    }

    // Inspection asks for deterministic evidence so the TEE family and the
    // measurements can be shown; nothing is verified against a policy here.
    let client = match ratls_client::RaTlsClient::connect_with(
        &host_str,
        port,
        ratls_client::ConnectOptions {
            ca_cert_pem: ca_path,
            attestation: ratls_client::AttestationMode::Deterministic,
            accept_development_fleet,
            key_exchange,
            ..ratls_client::ConnectOptions::default()
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            let message = format!("connection failed: {e}");
            return match connect_kind(&e) {
                "connection" => json_error(&message),
                kind => json_error_kind(&message, kind),
            };
        }
    };

    let mut info = client.inspect_certificate();
    let tee_type = client
        .evidence()
        .and_then(|ev| ratls_client::tee_type_of(&ev.tee));
    if let Some(ev) = client.evidence() {
        info.evidence = Some(ev.clone());
        info.attestation = ev.mode;
        // Unverified display of the evidence body (measurements), as the
        // v1 inspect showed the certificate's quote.
        if let Ok(rd) = ratls_client::quote_report_data(&ev.tee, &ev.quote) {
            info.quote = Some(ratls_client::QuoteInfo {
                oid: String::new(),
                label: ev.tee.clone(),
                critical: false,
                raw: ev.quote.clone(),
                is_mock: false,
                version: None,
                report_data: Some(rd.to_vec()),
            });
        }
    }
    let mut result = cert_info_to_result(&info, tee_type);
    result.key_exchange_group = group_of(&client);
    to_c_string(&serde_json::to_string(&result).unwrap_or_default())
}

/// Verify an SGX DCAP quote that came without a connection (relayed by a
/// server, say) with the attestation servers, exactly as `ratls_verify`
/// does: Privasys's server with `attestation_server_token`, plus any
/// `attestation_server` named, all of which must confirm; the same accepted
/// statuses; no mock outside a `ratls_mock` build.
///
/// Request JSON:
/// ```json
/// {
///   "tee": "sgx",
///   "quote": "<base64url, padded or not>",
///   "attestation_server_token": "device-attestation-token",
///   "mrenclave": "optional 64 hex: refused unless it matches"
/// }
/// ```
///
/// Returns `{ "valid": true, "tee_type": "sgx", "status": "...",
/// "mrenclave": "<hex>", "report_data": "<hex>", "advisory_ids": [...],
/// "verifications": [{ "url", "status", "tcb_status" }] }` or the typed
/// error of `ratls_verify` (`config`, `device_unattested`, `quote_invalid`,
/// `as_unreachable`, `as_rejected`). The servers judge the quote's signature
/// chain and TCB only: what its `report_data` binds is the caller's to
/// check. Free the string with `ratls_free_string()`.
///
/// # Safety
/// `request_json` is a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn ratls_verify_quote(request_json: *const c_char) -> *mut c_char {
    let req = match read_c_str(request_json) {
        Ok(s) => s,
        Err(e) => return json_error_kind(e, "config"),
    };
    match verify_quote_inner(&req) {
        Ok(v) => to_c_string(&v.to_string()),
        Err((e, kind)) => json_error_kind(&e, kind),
    }
}

/// The relayed quote of a `ratls_verify_quote` request: base64url, with or
/// without padding.
fn decode_quote(req: &str) -> Result<Vec<u8>, String> {
    use base64::engine::{
        general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig,
    };
    use base64::{alphabet, Engine as _};
    #[derive(serde::Deserialize)]
    struct Q {
        #[serde(default)]
        quote: Option<String>,
    }
    let q: Q = serde_json::from_str(req).map_err(|e| format!("invalid JSON: {e}"))?;
    let quote = q.quote.filter(|s| !s.is_empty()).ok_or("no quote")?;
    let engine = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    engine
        .decode(quote.trim())
        .map_err(|e| format!("quote is not base64url: {e}"))
}

fn verify_quote_inner(req: &str) -> Result<serde_json::Value, (String, &'static str)> {
    let quote = decode_quote(req).map_err(|e| (e, "config"))?;
    let (policy, _) = parse_policy_json(req).map_err(|e| (e, "config"))?;
    // No connection, so no attestation mode: only the token is checked.
    check_verify(&policy, AttestationMode::Challenge)?;
    let v =
        ratls_client::verify_quote(&quote, &policy).map_err(|e| (e.message, e.kind.as_str()))?;
    let first = v.verdicts.first().map(|s| &s.result);
    Ok(serde_json::json!({
        "valid": true,
        "tee_type": "sgx",
        "status": first.map(|r| r.status.to_string()),
        "mrenclave": hex::encode(v.mr_enclave),
        "report_data": hex::encode(&v.report_data),
        "advisory_ids": first.map(|r| r.advisory_ids.clone()).unwrap_or_default(),
        "verifications": v.verdicts.iter().map(|s| serde_json::json!({
            "url": s.url,
            "status": s.result.status.to_string(),
            "tcb_status": s.result.tcb_status,
        })).collect::<Vec<_>>(),
    }))
}

/// Connect to an enclave, verify its RA-TLS certificate against a policy,
/// and return verified attestation details.
///
/// # Parameters
/// - `host`, `port`, `ca_cert_pem_path`: same as `ratls_inspect`
/// - `policy_json`: JSON-encoded verification policy (see below)
///
/// Policy JSON example:
/// ```json
/// {
///   "tee": "sgx",
///   "mrenclave": "abcd1234...",
///   "attestation": "challenge",
///   "attestation_server_token": "device-attestation-token"
/// }
/// ```
///
/// Privasys's attestation server is built in and always verifies the quote,
/// with `attestation_server_token`; without that token nothing is sent and
/// the error kind is `device_unattested`. An `attestation_server` the caller
/// names is ADDED (it must confirm the quote too, and gets no token), unless
/// it is another spelling of Privasys's. Every server must confirm.
///
/// `attestation` is `"challenge"` (default: evidence bound to this
/// connection's TLS exporter and a fresh context) or `"deterministic"` (the
/// runtime's cached quote). `"none"` (legacy `report_data_mode` `"skip"`)
/// has no evidence and is refused here: it is only for plain TLS to a host
/// that is not an enclave, with trust `"public"`. A `nonce` is ignored.
///
/// `key_exchange` is `"prefer"` (default: the hybrid post-quantum group
/// X25519MLKEM768 is offered first and a classical one accepted) or
/// `"require_hybrid"` (offered alone; otherwise the connection fails with the
/// kind `classical_key_exchange`, which is terminal: never retried with
/// `"prefer"`). The result names the negotiated group in `key_exchange_group`.
///
/// `accept_development_fleet` is a boolean, false by default: only machines of
/// the Privasys production platform are accepted, and one of the test platform
/// fails with the kind `test_platform` before anything is sent. True accepts
/// both. It changes the certificate chain check only, and must be the caller's
/// own decision, never a value a server sent. With it the result carries
/// `test_platform_accepted: true`.
#[no_mangle]
pub unsafe extern "C" fn ratls_verify(
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    policy_json: *const c_char,
) -> *mut c_char {
    let host_str = match read_c_str(host) {
        Ok(s) => s,
        Err(e) => return json_error(e),
    };

    let ca_path = if ca_cert_pem_path.is_null() {
        None
    } else {
        match read_c_str(ca_cert_pem_path) {
            Ok(s) => Some(s),
            Err(e) => return json_error(e),
        }
    };

    let policy_str = match read_c_str(policy_json) {
        Ok(s) => s,
        Err(e) => return json_error(e),
    };

    let (policy, attestation) = match parse_policy_json(&policy_str) {
        Ok(p) => p,
        Err(e) => return json_error_kind(&e, "config"),
    };
    let trust = match parse_trust(&policy_str) {
        Ok(t) => t,
        Err(e) => return json_error_kind(&e, "config"),
    };
    let key_exchange = match parse_key_exchange(&policy_str) {
        Ok(k) => k,
        Err(e) => return json_error_kind(&e, "config"),
    };
    if let Err((e, kind)) = check_verify(&policy, attestation) {
        return json_error_kind(&e, kind);
    }
    let accept_development_fleet = match parse_accept_development_fleet(&policy_str)
        .and_then(|a| check_development_fleet(a, ca_path.is_some(), trust).map(|()| a))
    {
        Ok(a) => a,
        Err(e) => return json_error_kind(&e, "config"),
    };

    let client = ratls_client::RaTlsClient::connect_with(
        &host_str,
        port,
        ratls_client::ConnectOptions {
            ca_cert_pem: ca_path,
            attestation,
            accept_development_fleet,
            trust,
            key_exchange,
            ..ratls_client::ConnectOptions::default()
        },
    );

    let mut client = match client {
        Ok(c) => c,
        Err(e) => return json_error_kind(&format!("connection failed: {e}"), connect_kind(&e)),
    };

    // Typed verification, so the caller can tell an unreachable attestation
    // server from a definite bad verdict. Both refuse the connection.
    match client.verify_certificate_typed(&policy) {
        Ok(verified_info) => {
            let mut result = cert_info_to_result(&verified_info, Some(policy.tee));
            result.key_exchange_group = group_of(&client);
            to_c_string(&serde_json::to_string(&result).unwrap_or_default())
        }
        Err(e) => json_error_kind_family(
            &e.message,
            e.kind.as_str(),
            client.evidence().map(|ev| ev.tee.clone()),
        ),
    }
}

/// Connect to an enclave via RA-TLS and perform an HTTP POST request.
///
/// Returns a JSON string with `{ "status": <http_code>, "body": "<response>" }`
/// or `{ "error": "..." }`. The caller must free with `ratls_free_string()`.
///
/// # Parameters
/// - `host`: hostname or IP address
/// - `port`: port number
/// - `ca_cert_pem_path`: optional CA cert path (NULL for RA-TLS self-signed)
/// - `path`: HTTP path (e.g. "/fido2/register/begin")
/// - `body`: JSON request body (C string)
#[no_mangle]
pub unsafe extern "C" fn ratls_post(
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    path: *const c_char,
    body: *const c_char,
    headers_json: *const c_char,
) -> *mut c_char {
    let method = c"POST".as_ptr();
    ratls_request(
        method,
        host,
        port,
        ca_cert_pem_path,
        path,
        body,
        headers_json,
    )
}

/// Connect to an enclave via RA-TLS and perform an HTTP request with an
/// arbitrary method (GET, POST, PUT, DELETE, …).
///
/// Returns a JSON string with `{ "status": <http_code>, "body": "<response>" }`
/// or `{ "error": "..." }`. The caller must free with `ratls_free_string()`.
///
/// # Parameters
/// - `method`: HTTP method (C string, e.g. "GET"). Empty/NULL → "POST".
/// - `host`: hostname or IP address
/// - `port`: port number
/// - `ca_cert_pem_path`: optional CA cert path (NULL for RA-TLS self-signed)
/// - `path`: HTTP path (e.g. "/tools/list_root")
/// - `body`: request body (C string; empty/NULL sends no body, correct for GET/DELETE)
/// - `headers_json`: optional JSON object of extra request headers
#[no_mangle]
pub unsafe extern "C" fn ratls_request(
    method: *const c_char,
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    path: *const c_char,
    body: *const c_char,
    headers_json: *const c_char,
) -> *mut c_char {
    ratls_request_with(
        method,
        host,
        port,
        ca_cert_pem_path,
        path,
        body,
        headers_json,
        std::ptr::null(),
    )
}

/// The request shared by the string and bytes FFIs: the HTTP status and the
/// raw response body, or the error as the JSON C string the FFIs return.
unsafe fn request_inner(
    method: *const c_char,
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    path: *const c_char,
    body: *const c_char,
    headers_json: *const c_char,
    options_json: *const c_char,
) -> Result<(u16, Vec<u8>, String), *mut c_char> {
    let defaults = (
        ratls_client::AttestationMode::Challenge,
        ratls_client::TrustSelection::Auto,
        ratls_client::KeyExchange::Prefer,
    );
    let mut accept_development_fleet = false;
    let mut app_id: Option<[u8; 16]> = None;
    let (attestation, trust, key_exchange) = if options_json.is_null() {
        defaults
    } else {
        match read_c_str(options_json) {
            Ok(s) if s.trim().is_empty() => defaults,
            Ok(s) => {
                #[derive(serde::Deserialize)]
                struct O {
                    #[serde(default)]
                    attestation: Option<String>,
                    #[serde(default)]
                    app_id: Option<String>,
                }
                let o: O = match serde_json::from_str(&s) {
                    Ok(o) => o,
                    Err(e) => {
                        return Err(json_error_kind(
                            &format!("invalid options_json: {e}"),
                            "config",
                        ))
                    }
                };
                let attestation = match o.attestation.as_deref().unwrap_or("challenge") {
                    "challenge" => ratls_client::AttestationMode::Challenge,
                    "deterministic" => ratls_client::AttestationMode::Deterministic,
                    "none" => ratls_client::AttestationMode::None,
                    other => {
                        return Err(json_error_kind(
                            &format!("unknown attestation mode: {other}"),
                            "config",
                        ))
                    }
                };
                let trust = match parse_trust(&s) {
                    Ok(t) => t,
                    Err(e) => return Err(json_error_kind(&e, "config")),
                };
                if let Err(e) = check_unattested(attestation, trust) {
                    return Err(json_error_kind(&e, "config"));
                }
                if let Some(id) = o.app_id.as_deref() {
                    if attestation == ratls_client::AttestationMode::None {
                        return Err(json_error_kind(
                            "app_id needs an attested connection",
                            "config",
                        ));
                    }
                    app_id = match parse_app_id(id) {
                        Ok(id) => Some(id),
                        Err(e) => return Err(json_error_kind(&e, "config")),
                    };
                }
                accept_development_fleet = match parse_accept_development_fleet(&s).and_then(|a| {
                    check_development_fleet(a, !ca_cert_pem_path.is_null(), trust).map(|()| a)
                }) {
                    Ok(a) => a,
                    Err(e) => return Err(json_error_kind(&e, "config")),
                };
                let key_exchange = match parse_key_exchange(&s) {
                    Ok(k) => k,
                    Err(e) => return Err(json_error_kind(&e, "config")),
                };
                (attestation, trust, key_exchange)
            }
            Err(e) => return Err(json_error(e)),
        }
    };
    let method_str = if method.is_null() {
        "POST".to_string()
    } else {
        match read_c_str(method) {
            Ok(s) if !s.trim().is_empty() => s.trim().to_uppercase(),
            Ok(_) => "POST".to_string(),
            Err(e) => return Err(json_error(e)),
        }
    };

    let host_str = match read_c_str(host) {
        Ok(s) => s,
        Err(e) => return Err(json_error(e)),
    };

    let ca_path = if ca_cert_pem_path.is_null() {
        None
    } else {
        match read_c_str(ca_cert_pem_path) {
            Ok(s) => Some(s),
            Err(e) => return Err(json_error(e)),
        }
    };

    let path_str = match read_c_str(path) {
        Ok(s) => s,
        Err(e) => return Err(json_error(e)),
    };

    // A NULL or empty body sends no body — correct for GET/DELETE, and
    // avoids a spurious Content-Length: 0 on bodyless methods.
    let body_bytes: Option<Vec<u8>> = if body.is_null() {
        None
    } else {
        match read_c_str(body) {
            Ok(s) if !s.is_empty() => Some(s.into_bytes()),
            Ok(_) => None,
            Err(e) => return Err(json_error(e)),
        }
    };

    // Optional extra request headers, a JSON object of name → value (e.g.
    // {"X-Privasys-Voucher": "<jwt>"}). NULL or empty means none.
    let extra_headers: Vec<(String, String)> = if headers_json.is_null() {
        Vec::new()
    } else {
        match read_c_str(headers_json) {
            Ok(s) if !s.trim().is_empty() => {
                match serde_json::from_str::<std::collections::BTreeMap<String, String>>(&s) {
                    Ok(m) => m.into_iter().collect(),
                    Err(e) => return Err(json_error(&format!("invalid headers_json: {e}"))),
                }
            }
            Ok(_) => Vec::new(),
            Err(e) => return Err(json_error(e)),
        }
    };

    let mut client = match ratls_client::RaTlsClient::connect_with(
        &host_str,
        port,
        ratls_client::ConnectOptions {
            ca_cert_pem: ca_path,
            attestation,
            accept_development_fleet,
            trust,
            key_exchange,
            ..ratls_client::ConnectOptions::default()
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            return Err(json_error_kind(
                &format!("connection failed: {e}"),
                connect_kind(&e),
            ))
        }
    };

    // Data-plane binding check: the evidence obtained at connect must commit
    // to this connection's leaf key (and, in challenge mode, to its exporter).
    // Fail closed: never send a request over a swapped certificate or a relayed
    // quote. Local and network-free; full verification with measurement
    // pinning and the attestation service happens at the flow gate. An
    // unattested request (attestation "none") has no evidence to check: its
    // chain was verified against the trust selection in the handshake.
    if attestation != ratls_client::AttestationMode::None {
        if let Err(e) = client.check_report_data_binding() {
            return Err(json_error_kind(&e.message, e.kind.as_str()));
        }
    }

    // The caller's headers are for one app. This connection must be to it, and
    // attested, before any of them is sent.
    if let Some(want) = app_id {
        if client.evidence().is_none() {
            return Err(json_error_kind(
                "app_id needs an attested connection",
                "app_mismatch",
            ));
        }
        if let Err(e) = check_app_id(&client.inspect_certificate().custom_oids, &want) {
            return Err(json_error_kind(&e, "app_mismatch"));
        }
    }

    let group = client.key_exchange_group();
    let (status, resp_body) = match client.http_request(
        &method_str,
        &path_str,
        body_bytes.as_deref(),
        None,
        if extra_headers.is_empty() {
            None
        } else {
            Some(&extra_headers)
        },
    ) {
        Ok(r) => r,
        Err(e) => return Err(json_error(&format!("request failed: {e}"))),
    };

    Ok((status, resp_body, group))
}

/// `ratls_request` with connection options: `options_json` is an optional
/// JSON object `{"attestation": "challenge" | "deterministic" | "none",
/// "trust": "auto" | "fleet" | "public", "app_id": "<uuid>"}`. The defaults
/// (NULL or empty) are challenge mode and automatic trust, the attested request
/// of `ratls_request`. With `app_id` the request is sent only when the
/// certificate of this connection carries exactly that workload app id;
/// otherwise nothing is sent and the error has the kind `app_mismatch`. A host that is not an enclave (the identity provider)
/// is reached with `{"attestation": "none", "trust": "public"}`: an ordinary
/// TLS connection verified against the public PKI, no evidence exchange.
/// `"key_exchange": "prefer" | "require_hybrid"` and
/// `"accept_development_fleet": true | false` are as in `ratls_verify`, and
/// the result names the negotiated group in `key_exchange_group`.
#[no_mangle]
pub unsafe extern "C" fn ratls_request_with(
    method: *const c_char,
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    path: *const c_char,
    body: *const c_char,
    headers_json: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    match request_inner(
        method,
        host,
        port,
        ca_cert_pem_path,
        path,
        body,
        headers_json,
        options_json,
    ) {
        Ok((status, resp_body, group)) => {
            #[derive(serde::Serialize)]
            struct RequestResult {
                status: u16,
                body: String,
                #[serde(skip_serializing_if = "Option::is_none")]
                key_exchange_group: Option<String>,
            }
            let result = RequestResult {
                status,
                body: String::from_utf8_lossy(&resp_body).into_owned(),
                key_exchange_group: Some(group).filter(|g| !g.is_empty()),
            };
            to_c_string(
                &serde_json::to_string(&result)
                    .unwrap_or_else(|_| r#"{"error":"serialization failed"}"#.to_string()),
            )
        }
        Err(e) => e,
    }
}

/// A response with its body as raw bytes, from `ratls_request_bytes`.
///
/// On success `error` is NULL, `status` is the HTTP status and
/// `body`/`body_len` the body exactly as received (NULL and 0 when empty).
/// On failure `status` is 0, `body` is NULL and `error` is the same
/// `{"error": ...}` JSON the string FFIs return. Free with
/// `ratls_free_response()`.
#[repr(C)]
pub struct RatlsResponse {
    pub status: u16,
    pub body: *mut u8,
    pub body_len: usize,
    pub error: *mut c_char,
}

/// `ratls_request_with`, returning the body as bytes rather than inside a
/// JSON string, so a binary body (a PDF, an image) arrives intact. Never
/// returns NULL.
#[no_mangle]
pub unsafe extern "C" fn ratls_request_bytes(
    method: *const c_char,
    host: *const c_char,
    port: u16,
    ca_cert_pem_path: *const c_char,
    path: *const c_char,
    body: *const c_char,
    headers_json: *const c_char,
    options_json: *const c_char,
) -> *mut RatlsResponse {
    let resp = match request_inner(
        method,
        host,
        port,
        ca_cert_pem_path,
        path,
        body,
        headers_json,
        options_json,
    ) {
        Ok((status, resp_body, _)) => {
            let body_len = resp_body.len();
            let body = if body_len == 0 {
                std::ptr::null_mut()
            } else {
                Box::into_raw(resp_body.into_boxed_slice()) as *mut u8
            };
            RatlsResponse {
                status,
                body,
                body_len,
                error: std::ptr::null_mut(),
            }
        }
        Err(e) => RatlsResponse {
            status: 0,
            body: std::ptr::null_mut(),
            body_len: 0,
            error: e,
        },
    };
    Box::into_raw(Box::new(resp))
}

/// Free a response from `ratls_request_bytes`, its body and its error.
#[no_mangle]
pub unsafe extern "C" fn ratls_free_response(resp: *mut RatlsResponse) {
    if resp.is_null() {
        return;
    }
    let r = Box::from_raw(resp);
    if !r.body.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
            r.body, r.body_len,
        )));
    }
    if !r.error.is_null() {
        ratls_free_string(r.error);
    }
}

/// Free a string returned by `ratls_inspect`, `ratls_verify`,
/// `ratls_post`, or `ratls_request`.
#[no_mangle]
pub unsafe extern "C" fn ratls_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

// ---------------------------------------------------------------------------
//  Policy JSON parsing
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct PolicyJson {
    tee: String,
    #[serde(default)]
    mrenclave: Option<String>,
    /// Enclave OS Mini signs each build with a fresh key, so MRSIGNER does not
    /// identify a Privasys enclave: pin `mrenclave`.
    #[serde(default)]
    mrsigner: Option<String>,
    #[serde(default)]
    mrtd: Option<String>,
    #[serde(default)]
    attestation: Option<String>,
    /// Legacy name of `attestation` ("skip" | "deterministic" | "challenge").
    #[serde(default)]
    report_data_mode: Option<String>,
    #[serde(default)]
    attestation_server: Option<String>,
    #[serde(default)]
    attestation_server_token: Option<String>,
    /// Which anchors the server chain must reach: "auto" (default), "fleet"
    /// or "public" (unattested connections only).
    #[serde(default)]
    trust: Option<String>,
}

/// A workload app id as its 16 bytes: a UUID, with or without dashes.
fn parse_app_id(id: &str) -> Result<[u8; 16], String> {
    let plain = id.replace('-', "");
    let bytes = hex::decode(&plain).map_err(|_| format!("app_id is not a UUID: {id}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("app_id is not a UUID: {id}"))
}

/// The certificate must name `want` as its app, once: none or several is a no.
fn check_app_id(oids: &[ratls_client::OidExtension], want: &[u8; 16]) -> Result<(), String> {
    let named: Vec<&[u8]> = oids
        .iter()
        .filter(|o| o.oid == ratls_client::OID_WORKLOAD_APP_ID)
        .map(|o| o.value.as_slice())
        .collect();
    match named.as_slice() {
        [got] if *got == want.as_slice() => Ok(()),
        [got] => Err(format!("the host is another app: {}", hex::encode(got))),
        [] => Err("the host names no app id".into()),
        _ => Err("the host names several app ids".into()),
    }
}

/// A verification needs an attested connection and the device's token for
/// Privasys's attestation server: without one nothing is sent.
fn check_verify(
    policy: &VerificationPolicy,
    attestation: AttestationMode,
) -> Result<(), (String, &'static str)> {
    if attestation == AttestationMode::None {
        return Err((
            "a connection with attestation \"none\" has no evidence and is never verified".into(),
            "config",
        ));
    }
    if policy
        .quote_verification
        .base
        .iter()
        .any(|s| s.token.is_none())
    {
        return Err((
            "no device attestation token for the Privasys attestation server: nothing was sent"
                .into(),
            "device_unattested",
        ));
    }
    Ok(())
}

/// Attestation "none" is plain TLS to a host that is not an enclave, so it
/// goes only with the public PKI: never with the fleet anchors, where it
/// would reach an enclave without checking it.
fn check_unattested(
    attestation: AttestationMode,
    trust: ratls_client::TrustSelection,
) -> Result<(), String> {
    if attestation == AttestationMode::None && trust != ratls_client::TrustSelection::Public {
        return Err("attestation \"none\" is only for plain TLS with trust \"public\"".into());
    }
    Ok(())
}

/// Whether `a` and `b` have the same scheme, host and port.
fn same_origin(a: &str, b: &str) -> bool {
    fn origin(u: &str) -> Option<String> {
        let u = u.trim();
        let (scheme, rest) = u.split_once("://")?;
        let authority = rest.split(['/', '?', '#']).next()?.to_ascii_lowercase();
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let scheme = scheme.to_ascii_lowercase();
        let default = if scheme == "https" { ":443" } else { ":80" };
        let authority = authority
            .strip_suffix(default)
            .unwrap_or(&authority)
            .to_string();
        Some(format!("{scheme}://{authority}"))
    }
    matches!((origin(a), origin(b)), (Some(x), Some(y)) if x == y)
}

/// Parses the optional `key_exchange` key of a policy or options JSON object:
/// "prefer" (the default) or "require_hybrid".
fn parse_key_exchange(json: &str) -> Result<ratls_client::KeyExchange, String> {
    #[derive(serde::Deserialize)]
    struct K {
        #[serde(default)]
        key_exchange: Option<String>,
    }
    let k: K = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    match k.key_exchange.as_deref() {
        None => Ok(ratls_client::KeyExchange::Prefer),
        Some(s) => ratls_client::KeyExchange::parse(s)
            .ok_or_else(|| format!("unknown key_exchange: {s} (prefer | require_hybrid)")),
    }
}

/// Parses the optional `accept_development_fleet` key of a policy or options
/// JSON object: true or false (the default), and nothing else.
fn parse_accept_development_fleet(json: &str) -> Result<bool, String> {
    #[derive(serde::Deserialize)]
    struct A {
        #[serde(default)]
        accept_development_fleet: bool,
    }
    let a: A = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    Ok(a.accept_development_fleet)
}

/// The test platform is accepted only next to Privasys's own anchors.
fn check_development_fleet(
    accept: bool,
    own_ca: bool,
    trust: ratls_client::TrustSelection,
) -> Result<(), String> {
    if accept && (own_ca || trust == ratls_client::TrustSelection::Public) {
        return Err(
            "accept_development_fleet cannot be combined with a CA file or with trust \"public\""
                .into(),
        );
    }
    Ok(())
}

/// The error kind of a failed connect: `classical_key_exchange` when the
/// hybrid post-quantum group was required and not negotiated (terminal: never
/// retried with "prefer"), `test_platform` when the server is on the Privasys
/// test platform and the caller accepts production only, `connection`
/// otherwise.
fn connect_kind(e: &std::io::Error) -> &'static str {
    if ratls_client::is_classical_key_exchange(e) {
        "classical_key_exchange"
    } else if ratls_client::is_test_platform(e) {
        "test_platform"
    } else {
        "connection"
    }
}

/// The negotiated key-exchange group, when there is one.
fn group_of(client: &ratls_client::RaTlsClient) -> Option<String> {
    Some(client.key_exchange_group()).filter(|g| !g.is_empty())
}

/// Parses the optional `trust` key of a policy or options JSON object.
fn parse_trust(json: &str) -> Result<ratls_client::TrustSelection, String> {
    #[derive(serde::Deserialize)]
    struct T {
        #[serde(default)]
        trust: Option<String>,
    }
    let t: T = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    match t.trust.as_deref() {
        None => Ok(ratls_client::TrustSelection::Auto),
        Some(s) => ratls_client::TrustSelection::parse(s)
            .ok_or_else(|| format!("unknown trust selection: {s} (auto | fleet | public)")),
    }
}

fn parse_policy_json(json: &str) -> Result<(VerificationPolicy, AttestationMode), String> {
    let p: PolicyJson =
        serde_json::from_str(json).map_err(|e| format!("invalid policy JSON: {e}"))?;

    let tee = match p.tee.as_str() {
        "sgx" => TeeType::Sgx,
        "tdx" => TeeType::Tdx,
        "sev-snp" => TeeType::SevSnp,
        "nvidia-gpu" => TeeType::NvidiaGpu,
        other => return Err(format!("unknown tee type: {other}")),
    };

    let mr_enclave = p.mrenclave.as_deref().map(decode_hex32).transpose()?;
    let mr_signer = p.mrsigner.as_deref().map(decode_hex32).transpose()?;
    let mr_td = p.mrtd.as_deref().map(decode_hex48).transpose()?;

    let mode_str = p
        .attestation
        .or(p.report_data_mode)
        .unwrap_or_else(|| "challenge".to_string());
    let attestation = match mode_str.as_str() {
        "challenge" => AttestationMode::Challenge,
        "deterministic" => AttestationMode::Deterministic,
        "none" | "skip" => AttestationMode::None,
        other => return Err(format!("unknown attestation mode: {other}")),
    };

    // Privasys's attestation server always verifies, with the device's token;
    // a server the caller names is only added (without the token), unless it
    // is another spelling of Privasys's.
    let token = p
        .attestation_server_token
        .filter(|t| !t.trim().is_empty())
        .map(|t| Arc::new(StaticToken(t)) as Arc<dyn TokenSource>);
    let mut quote_verification = QuoteVerification::new(privasys_servers(token));
    quote_verification.accepted_statuses = vec![
        QuoteVerificationStatus::Ok,
        QuoteVerificationStatus::SwHardeningNeeded,
    ];
    if let Some(url) = p.attestation_server.filter(|u| !u.trim().is_empty()) {
        if !same_origin(&url, ratls_client::PRIVASYS_ATTESTATION_SERVER) {
            quote_verification.add_extra(AttestationServer::new(url));
        }
    }

    Ok((
        VerificationPolicy {
            tee,
            mr_enclave,
            mr_signer,
            mr_td,
            measurement: None,
            host_data: None,
            expected_oids: Vec::new(),
            quote_verification,
            allow_debug_images: false,
            allowed_platform_ids: Vec::new(),
        },
        attestation,
    ))
}

fn decode_hex32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("hex decode: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn decode_hex48(hex_str: &str) -> Result<[u8; 48], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("hex decode: {e}"))?;
    if bytes.len() != 48 {
        return Err(format!("expected 48 bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; 48];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

#[cfg(test)]
mod bytes_ffi_tests {
    use super::*;

    #[test]
    fn a_bad_request_returns_the_json_error_and_frees() {
        unsafe {
            let r = ratls_request_bytes(
                c"GET".as_ptr(),
                std::ptr::null(), // no host
                443,
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            assert!(!r.is_null());
            assert_eq!((*r).status, 0);
            assert!((*r).body.is_null());
            assert_eq!((*r).body_len, 0);
            assert!(!(*r).error.is_null());
            let msg = CStr::from_ptr((*r).error).to_string_lossy().into_owned();
            assert!(msg.contains("\"error\""), "{msg}");
            ratls_free_response(r);
            ratls_free_response(std::ptr::null_mut());
        }
    }

    #[test]
    fn options_errors_reach_the_bytes_caller_too() {
        unsafe {
            let r = ratls_request_bytes(
                c"GET".as_ptr(),
                c"example.org".as_ptr(),
                443,
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                c"{\"attestation\":\"sometimes\"}".as_ptr(),
            );
            let msg = CStr::from_ptr((*r).error).to_string_lossy().into_owned();
            assert!(msg.contains("unknown attestation mode"), "{msg}");
            ratls_free_response(r);
        }
    }
}

#[cfg(test)]
mod app_id_tests {
    use super::*;

    const ID: &str = "11111111-2222-4333-8444-555555555555";

    fn named(values: &[&[u8]]) -> Vec<ratls_client::OidExtension> {
        values
            .iter()
            .map(|v| ratls_client::OidExtension {
                oid: ratls_client::OID_WORKLOAD_APP_ID.into(),
                label: String::new(),
                value: v.to_vec(),
            })
            .collect()
    }

    #[test]
    fn reads_a_uuid_with_or_without_dashes() {
        let id = parse_app_id(ID).unwrap();
        assert_eq!(hex::encode(id), "11111111222243338444555555555555");
        assert_eq!(parse_app_id(&ID.replace('-', "")).unwrap(), id);
        for bad in [
            "",
            "-",
            "1111",
            "zz111111222243338444555555555555",
            "1111111122224333844455555555555555",
        ] {
            assert!(parse_app_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_one_app_named_once_passes() {
        let want = parse_app_id(ID).unwrap();
        let other = [9u8; 16];
        assert!(check_app_id(&named(&[&want]), &want).is_ok());
        for oids in [
            named(&[]),
            named(&[&other]),
            named(&[&want, &other]),
            named(&[&other, &want]),
            named(&[&want, &want]),
            named(&[&want[..15]]),
            named(&[b""]),
            named(&[ID.as_bytes()]),
        ] {
            assert!(check_app_id(&oids, &want).is_err());
        }
        // The same bytes under another extension name no app.
        let mut elsewhere = named(&[&want]);
        elsewhere[0].oid = ratls_client::OID_WORKLOAD_CODE_HASH.into();
        assert!(check_app_id(&elsewhere, &want).is_err());
    }

    /// The error a request with these options ends in, before any connection.
    fn refused(options: &CStr) -> String {
        unsafe {
            let p = ratls_request_with(
                c"GET".as_ptr(),
                c"example.invalid".as_ptr(),
                443,
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                options.as_ptr(),
            );
            let msg = CStr::from_ptr(p).to_string_lossy().into_owned();
            ratls_free_string(p);
            msg
        }
    }

    #[test]
    fn a_bad_or_unattested_app_id_is_refused_before_connecting() {
        assert!(refused(c"{\"app_id\":\"nonsense\"}").contains("not a UUID"));
        assert!(refused(c"{\"app_id\":\"\"}").contains("not a UUID"));
        let none =
            refused(c"{\"attestation\":\"none\",\"trust\":\"public\",\"app_id\":\"11111111222243338444555555555555\"}");
        assert!(none.contains("needs an attested connection"), "{none}");
    }
}

#[cfg(test)]
mod error_family_tests {
    use super::*;

    fn take(ptr: *mut c_char) -> serde_json::Value {
        let s = unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { ratls_free_string(ptr) };
        serde_json::from_str(&s).unwrap()
    }

    #[test]
    fn a_failed_verification_names_the_evidence_family_when_known() {
        let v = take(json_error_kind_family(
            "service down",
            "as_unreachable",
            Some("tdx-gpu".into()),
        ));
        assert_eq!(v["kind"], "as_unreachable");
        assert_eq!(v["evidence_family"], "tdx-gpu");
        let v = take(json_error_kind("no route", "connection"));
        assert!(v.get("evidence_family").is_none(), "{v}");
        let v = take(json_error("bad"));
        assert!(
            v.get("evidence_family").is_none() && v.get("kind").is_none(),
            "{v}"
        );
    }
}

#[cfg(test)]
mod attestation_server_rules {
    use super::*;

    fn policy(extra: &str) -> (VerificationPolicy, AttestationMode) {
        parse_policy_json(&format!("{{\"tee\":\"tdx\"{extra}}}")).unwrap()
    }

    // Privasys's server always verifies with the device's token; a named
    // server is only added, tokenless, unless it is Privasys's own.
    #[test]
    fn privasys_always_verifies_and_others_are_added() {
        let (p, _) = policy(r#","attestation_server_token":"dev-tok""#);
        let qv = &p.quote_verification;
        assert_eq!(qv.base.len(), 1);
        assert_eq!(qv.base[0].url, ratls_client::PRIVASYS_ATTESTATION_SERVER);
        assert!(qv.base[0].token.is_some() && qv.extra.is_empty());
        for same in [
            "https://as.privasys.org",
            "https://AS.privasys.org:443/verify/",
            "https://as.privasys.org/verify",
        ] {
            let (p, _) = policy(&format!(
                r#","attestation_server":"{same}","attestation_server_token":"t""#
            ));
            assert!(p.quote_verification.extra.is_empty(), "{same} was added");
        }
        let (p, _) = policy(
            r#","attestation_server":"https://as.example.org/verify","attestation_server_token":"t""#,
        );
        assert_eq!(
            p.quote_verification.base[0].url,
            ratls_client::PRIVASYS_ATTESTATION_SERVER
        );
        assert_eq!(p.quote_verification.extra.len(), 1);
        assert!(p.quote_verification.extra[0].token.is_none());
    }

    #[test]
    fn no_device_token_refuses_before_anything_is_sent() {
        for extra in [
            "",
            r#","attestation_server_token":"""#,
            r#","attestation_server":"https://as.privasys.org/verify""#,
        ] {
            let (p, mode) = policy(extra);
            let err = check_verify(&p, mode).unwrap_err();
            assert_eq!(err.1, "device_unattested", "{extra}");
        }
        let (p, mode) = policy(r#","attestation_server_token":"t""#);
        assert!(check_verify(&p, mode).is_ok());
    }

    // A "none" connection is never verified, so it is never reported or
    // cached as attested.
    #[test]
    fn a_none_connection_is_never_verified() {
        let (p, mode) = policy(r#","attestation":"none","attestation_server_token":"t""#);
        assert_eq!(mode, AttestationMode::None);
        assert_eq!(check_verify(&p, mode).unwrap_err().1, "config");
        let (p, mode) = policy(r#","report_data_mode":"skip","attestation_server_token":"t""#);
        assert_eq!(check_verify(&p, mode).unwrap_err().1, "config");
    }

    // "none" is plain TLS for a host that is not an enclave: only with the
    // public PKI.
    #[test]
    fn none_goes_only_with_public_trust() {
        use ratls_client::TrustSelection::*;
        assert!(check_unattested(AttestationMode::None, Public).is_ok());
        assert!(check_unattested(AttestationMode::None, Fleet).is_err());
        assert!(check_unattested(AttestationMode::None, Auto).is_err());
        assert!(check_unattested(AttestationMode::Challenge, Fleet).is_ok());
        assert!(check_unattested(AttestationMode::Challenge, Auto).is_ok());
    }
}

#[cfg(test)]
mod key_exchange_ffi {
    //! "key_exchange": "require_hybrid" against a server without the hybrid
    //! group fails with the kind classical_key_exchange, after one dial.
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::ffi::{CStr, CString};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const INT: &[u8] = include_bytes!("../../tests/certs/test-intermediate.pem");
    const LEAF: &[u8] = include_bytes!("../../tests/certs/test-leaf.pem");
    const KEY: &[u8] = include_bytes!("../../tests/certs/test-leaf-key.pem");

    /// A TLS 1.3 server offering X25519 alone, counting connections.
    fn classical_server() -> (u16, Arc<AtomicUsize>) {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(LEAF)
            .chain(CertificateDer::pem_slice_iter(INT))
            .collect::<Result<_, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(KEY).unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = accepts.clone();
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let mut conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let _ = conn.complete_io(&mut sock);
            }
        });
        (port, accepts)
    }

    fn kind_of(out: *mut c_char) -> String {
        let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        unsafe { ratls_free_string(out) };
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        v["kind"].as_str().unwrap_or_default().to_string()
    }

    #[test]
    fn verify_refuses_a_classical_server_once() {
        let (port, accepts) = classical_server();
        let host = CString::new("127.0.0.1").unwrap();
        let policy = CString::new(
            r#"{"tee":"tdx","attestation":"deterministic","attestation_server_token":"t","key_exchange":"require_hybrid"}"#,
        )
        .unwrap();
        let out = unsafe { ratls_verify(host.as_ptr(), port, std::ptr::null(), policy.as_ptr()) };
        assert_eq!(kind_of(out), "classical_key_exchange");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_request_refuses_a_classical_server_once() {
        let (port, accepts) = classical_server();
        let method = CString::new("GET").unwrap();
        let host = CString::new("127.0.0.1").unwrap();
        let path = CString::new("/").unwrap();
        let opts = CString::new(
            r#"{"attestation":"none","trust":"public","key_exchange":"require_hybrid"}"#,
        )
        .unwrap();
        let out = unsafe {
            ratls_request_with(
                method.as_ptr(),
                host.as_ptr(),
                port,
                std::ptr::null(),
                path.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                opts.as_ptr(),
            )
        };
        assert_eq!(kind_of(out), "classical_key_exchange");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn inspect_with_refuses_a_classical_server_once() {
        let (port, accepts) = classical_server();
        let host = CString::new("127.0.0.1").unwrap();
        let opts = CString::new(r#"{"key_exchange":"require_hybrid"}"#).unwrap();
        let out =
            unsafe { ratls_inspect_with(host.as_ptr(), port, std::ptr::null(), opts.as_ptr()) };
        assert_eq!(kind_of(out), "classical_key_exchange");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn inspect_with_refuses_an_unknown_value_before_dialling() {
        let (port, accepts) = classical_server();
        let host = CString::new("127.0.0.1").unwrap();
        let opts = CString::new(r#"{"key_exchange":"require"}"#).unwrap();
        let out =
            unsafe { ratls_inspect_with(host.as_ptr(), port, std::ptr::null(), opts.as_ptr()) };
        assert_eq!(kind_of(out), "config");
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn key_exchange_parses_two_values_and_refuses_others() {
        assert_eq!(
            parse_key_exchange("{}"),
            Ok(ratls_client::KeyExchange::Prefer)
        );
        assert_eq!(
            parse_key_exchange(r#"{"key_exchange":"require_hybrid"}"#),
            Ok(ratls_client::KeyExchange::RequireHybrid)
        );
        assert!(parse_key_exchange(r#"{"key_exchange":"require"}"#).is_err());
        let io = std::io::Error::new(std::io::ErrorKind::Other, "refused");
        assert_eq!(connect_kind(&io), "connection");
    }

    /// The library's refusal has a kind of its own (whole handshakes are
    /// tested in the library).
    #[test]
    fn a_test_platform_refusal_has_its_own_kind() {
        let io = std::io::Error::new(std::io::ErrorKind::Other, ratls_client::TestPlatform);
        assert_eq!(connect_kind(&io), "test_platform");
    }

    #[test]
    fn accept_development_fleet_is_true_or_false() {
        assert_eq!(parse_accept_development_fleet("{}"), Ok(false));
        for (v, want) in [("true", true), ("false", false)] {
            let json = format!(r#"{{"accept_development_fleet":{v}}}"#);
            assert_eq!(parse_accept_development_fleet(&json), Ok(want));
        }
        for v in ["1", "\"true\"", "null"] {
            let json = format!(r#"{{"accept_development_fleet":{v}}}"#);
            assert!(parse_accept_development_fleet(&json).is_err(), "{v}");
        }
    }

    /// Every entry point refuses a bad value or combination before it dials.
    #[test]
    fn a_bad_accept_development_fleet_is_refused_before_dialling() {
        let (port, accepts) = classical_server();
        let c = |s: &str| CString::new(s).unwrap();
        let (host, ca, path) = (c("127.0.0.1"), c("ca.pem"), c("/"));
        let none = std::ptr::null();
        let policy = |v: &str| {
            c(&format!(
                r#"{{"tee":"tdx","attestation_server_token":"t","accept_development_fleet":{v}}}"#
            ))
        };
        let options = |v: &str| c(&format!(r#"{{"accept_development_fleet":{v}}}"#));
        let public =
            c(r#"{"attestation":"none","trust":"public","accept_development_fleet":true}"#);
        unsafe {
            for (v, ca) in [("\"true\"", none), ("true", ca.as_ptr())] {
                let (p, o) = (policy(v), options(v));
                for out in [
                    ratls_inspect_with(host.as_ptr(), port, ca, o.as_ptr()),
                    ratls_verify(host.as_ptr(), port, ca, p.as_ptr()),
                    ratls_request_with(
                        none,
                        host.as_ptr(),
                        port,
                        ca,
                        path.as_ptr(),
                        none,
                        none,
                        o.as_ptr(),
                    ),
                ] {
                    assert_eq!(kind_of(out), "config", "{v}");
                }
            }
            let out = ratls_request_with(
                none,
                host.as_ptr(),
                port,
                none,
                path.as_ptr(),
                none,
                none,
                public.as_ptr(),
            );
            assert_eq!(kind_of(out), "config");
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod verify_quote_ffi {
    //! ratls_verify_quote: its refusals, all decided before any attestation
    //! server is asked (the servers' verdicts are tested in the library).
    use super::*;
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use std::ffi::{CStr, CString};

    fn call(req: &str) -> serde_json::Value {
        let c = CString::new(req).unwrap();
        unsafe {
            let out = ratls_verify_quote(c.as_ptr());
            let v = serde_json::from_str(CStr::from_ptr(out).to_str().unwrap()).unwrap();
            ratls_free_string(out);
            v
        }
    }

    /// An SGX DCAP v3 quote shape with MRENCLAVE 0x11...
    fn quote() -> Vec<u8> {
        let mut q = vec![0u8; 1024];
        q[0] = 3;
        q[ratls_client::sgx_quote::MRENCLAVE].fill(0x11);
        q
    }

    fn req(quote: &[u8], extra: &str) -> String {
        format!(
            r#"{{"tee":"sgx","quote":"{}"{extra}}}"#,
            URL_SAFE_NO_PAD.encode(quote)
        )
    }

    const TOKEN: &str = r#","attestation_server_token":"t""#;

    #[test]
    fn padded_and_unpadded_base64url_decode_alike() {
        let q: Vec<u8> = (0u8..=255).collect();
        for enc in [URL_SAFE.encode(&q), URL_SAFE_NO_PAD.encode(&q)] {
            let got = decode_quote(&format!(r#"{{"quote":"{enc}"}}"#)).unwrap();
            assert_eq!(got, q);
        }
        assert!(
            decode_quote(r#"{"quote":"a+b/"}"#).is_err(),
            "standard base64 accepted"
        );
    }

    #[test]
    fn refusals_are_typed() {
        let mut raw_report = quote();
        raw_report[0] = 0;
        let mut debug = quote();
        debug[ratls_client::sgx_quote::ATTRIBUTES_FLAGS.start] = 0x02;
        let tdx_policy = format!(
            r#"{{"tee":"tdx","quote":"{}"{TOKEN}}}"#,
            URL_SAFE_NO_PAD.encode(quote())
        );
        let cases = [
            ("not json".to_string(), "config"),
            (format!(r#"{{"tee":"sgx"{TOKEN}}}"#), "config"),
            (
                r#"{"tee":"sgx","quote":"a+b/","attestation_server_token":"t"}"#.into(),
                "config",
            ),
            (tdx_policy, "config"),
            (req(&quote(), ""), "device_unattested"),
            (
                req(&quote(), r#","attestation_server_token":"  ""#),
                "device_unattested",
            ),
            (req(b"MOCK_QUOTE:x", TOKEN), "quote_invalid"),
            (req(&raw_report, TOKEN), "quote_invalid"),
            (req(&debug, TOKEN), "quote_invalid"),
            (
                req(
                    &quote(),
                    &format!(r#"{TOKEN},"mrenclave":"{}""#, "33".repeat(32)),
                ),
                "quote_invalid",
            ),
        ];
        for (r, kind) in cases {
            let v = call(&r);
            assert_eq!(v["kind"], kind, "{r}: {v}");
            assert!(v.get("valid").is_none(), "{r}: {v}");
        }
    }
}
