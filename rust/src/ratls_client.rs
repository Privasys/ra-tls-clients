// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! RA-TLS client connector for enclave-os-mini.
//!
//! Provides:
//! - TLS connection with optional CA certificate verification
//! - RA-TLS certificate inspection (SGX / TDX quote extraction)
//! - Minimal HTTP/1.1 protocol over RA-TLS (curl-compatible)
//! - Typed request/response helpers matching the server REST API
//!
//! # Dependencies
//! ```toml
//! [dependencies]
//! rustls = "0.23"
//! webpki-roots = "0.26"
//! serde = { version = "1", features = ["derive"] }
//! serde_json = "1"
//! x509-parser = "0.16"
//! ```

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use aws_lc_rs::digest;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use x509_parser::prelude::FromDer;

// ---------------------------------------------------------------------------
//  RA-TLS OIDs
// ---------------------------------------------------------------------------

/// ALPN protocol identifier advertised by every RA-TLS-capable client.
/// The Privasys gateway inspects the ClientHello: connections that
/// advertise this token are spliced (pure L4, the enclave terminates
/// RA-TLS); all others are terminated by the gateway with its public
/// Let's Encrypt cert and forwarded over an internal RA-TLS leg.
pub const RATLS_ALPN_PROTO: &[u8] = b"privasys-ratls/1";

mod oids_gen;
pub use oids_gen::*;

mod quote_verification;
#[cfg(feature = "ratls_mock")]
pub use quote_verification::mock_quote_verification;
pub use quote_verification::{
    deployment_base, privasys_servers, AttestationServer, QuoteVerification, ServerVerdict,
    StaticToken, TokenSource, ENV_ATTESTATION_SERVERS, PRIVASYS_ATTESTATION_SERVER,
};

pub mod attest;
pub mod xwing;
pub use attest::{
    check_quote_time, client_report_data, expected_report_data, parse_quote_time,
    quote_report_data, tee_type_of, AttestationMode, ClientEvidence, ClientEvidenceRequest,
    ClientEvidenceSource, Evidence, Framing, ATTEST_PATH, CONTEXT_LEN, EXPORTER_LABEL_CLIENT,
    EXPORTER_LABEL_SERVER, HCTX_LEN, MAX_FRAME, PROTOCOL_VERSION, QUOTE_TIME_LEN,
};

// ---------------------------------------------------------------------------
//  Quote byte-offset constants
// ---------------------------------------------------------------------------

/// SGX DCAP Quote v3 layout: QuoteHeader(48) + ReportBody(384).
pub mod sgx_quote {
    pub const MIN_SIZE: usize = 432;
    /// ATTRIBUTES.FLAGS (report body + 48, little-endian u64); bit 1 is DEBUG.
    pub const ATTRIBUTES_FLAGS: std::ops::Range<usize> = 96..104;
    pub const MRENCLAVE: std::ops::Range<usize> = 112..144;
    pub const MRSIGNER: std::ops::Range<usize> = 176..208;
    pub const REPORT_DATA: std::ops::Range<usize> = 368..432;
}

/// SGX raw Report structure (as returned by `sgx_create_report`).
///
/// Layout: `ReportBody(384) + KeyId(32) + MAC(16)` = 432 bytes.
/// The offsets differ from a DCAP Quote v3 because there is no
/// 48-byte QuoteHeader prefix.
pub mod sgx_report {
    pub const SIZE: usize = 432;
    /// ATTRIBUTES.FLAGS (little-endian u64); bit 1 is DEBUG.
    pub const ATTRIBUTES_FLAGS: std::ops::Range<usize> = 48..56;
    pub const MRENCLAVE: std::ops::Range<usize> = 64..96;
    pub const MRSIGNER: std::ops::Range<usize> = 128..160;
    pub const REPORT_DATA: std::ops::Range<usize> = 320..384;
}

/// TDX DCAP Quote v4 layout: Quote4Header(48) + Report2Body(584).
pub mod tdx_quote {
    pub const MIN_SIZE: usize = 632;
    /// TDATTRIBUTES (report body + 120, little-endian u64); bit 0 is DEBUG.
    pub const TD_ATTRIBUTES: std::ops::Range<usize> = 168..176;
    pub const MRTD: std::ops::Range<usize> = 184..232;
    // The TDREPORT td_info places MRCONFIGID / MROWNER / MROWNERCONFIG
    // (3 × 48 B) after MRTD, then RTMR0..3 (4 × 48 B), then REPORT_DATA.
    // The platform-runtime measurements the session-relay enc_pub is pinned
    // to (management-service ensureSessionRelayKey hashes MRTD|RTMR1|RTMR2)
    // live in RTMR1/RTMR2: RTMR1 = 424..472, RTMR2 = 472..520, and
    // 520 + 48 = 568 = REPORT_DATA, which anchors the offsets.
    pub const RTMR1: std::ops::Range<usize> = 424..472;
    pub const RTMR2: std::ops::Range<usize> = 472..520;
    pub const REPORT_DATA: std::ops::Range<usize> = 568..632;
}

/// AMD SEV-SNP Attestation Report layout.
/// Report size: 0x4A0 = 1184 bytes.
pub mod sev_snp_report {
    pub const MIN_SIZE: usize = 0x4A0;
    pub const REPORT_DATA: std::ops::Range<usize> = 0x050..0x090;
    pub const MEASUREMENT: std::ops::Range<usize> = 0x090..0x0C0;
    pub const HOST_DATA: std::ops::Range<usize> = 0x0C0..0x0E0;
}

// ---------------------------------------------------------------------------
//  SGX format detection
// ---------------------------------------------------------------------------

/// Detected format of the SGX attestation blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SgxQuoteFormat {
    /// Full DCAP Quote v3 (48-byte header + report body + sig).
    DcapV3,
    /// Raw SGX Report from `sgx_create_report` (no header).
    RawReport,
}

/// Detect whether an SGX attestation blob is a DCAP Quote v3 or a raw Report.
///
/// DCAP Quote v3 starts with a 2-byte LE version field equal to 3.
/// Raw SGX Reports start with `CPUSVN[16]`, which never decodes to
/// version 3 in practice.
pub fn detect_sgx_format(raw: &[u8]) -> SgxQuoteFormat {
    if raw.len() >= 4 {
        let version = u16::from_le_bytes([raw[0], raw[1]]);
        if version == 3 {
            return SgxQuoteFormat::DcapV3;
        }
    }
    SgxQuoteFormat::RawReport
}

/// Return the offsets for the detected SGX format.
fn sgx_offsets(
    format: SgxQuoteFormat,
) -> (
    std::ops::Range<usize>,
    std::ops::Range<usize>,
    std::ops::Range<usize>,
    usize,
) {
    match format {
        SgxQuoteFormat::DcapV3 => (
            sgx_quote::MRENCLAVE,
            sgx_quote::MRSIGNER,
            sgx_quote::REPORT_DATA,
            sgx_quote::MIN_SIZE,
        ),
        SgxQuoteFormat::RawReport => (
            sgx_report::MRENCLAVE,
            sgx_report::MRSIGNER,
            sgx_report::REPORT_DATA,
            sgx_report::SIZE,
        ),
    }
}

// ---------------------------------------------------------------------------
//  RA-TLS verification types
// ---------------------------------------------------------------------------

/// Target TEE type for RA-TLS verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeeType {
    Sgx,
    Tdx,
    SevSnp,
    NvidiaGpu,
}

/// An expected X.509 extension OID and its value.
#[derive(Debug, Clone)]
pub struct ExpectedOid {
    pub oid: String,
    pub expected_value: Vec<u8>,
}

// ---------------------------------------------------------------------------
//  Quote verification types
// ---------------------------------------------------------------------------

/// TCB status returned by a quote verification service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuoteVerificationStatus {
    Ok,
    TcbOutOfDate,
    ConfigurationNeeded,
    SwHardeningNeeded,
    ConfigurationAndSwHardeningNeeded,
    TcbRevoked,
    TcbExpired,
    /// The evidence comes from a platform outside the request's allow-list.
    PlatformNotAllowed,
    Unrecognized(String),
}

impl std::fmt::Display for QuoteVerificationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ok => write!(f, "OK"),
            Self::TcbOutOfDate => write!(f, "TCB_OUT_OF_DATE"),
            Self::ConfigurationNeeded => write!(f, "CONFIGURATION_NEEDED"),
            Self::SwHardeningNeeded => write!(f, "SW_HARDENING_NEEDED"),
            Self::ConfigurationAndSwHardeningNeeded => {
                write!(f, "CONFIGURATION_AND_SW_HARDENING_NEEDED")
            }
            Self::TcbRevoked => write!(f, "TCB_REVOKED"),
            Self::TcbExpired => write!(f, "TCB_EXPIRED"),
            Self::PlatformNotAllowed => write!(f, "PLATFORM_NOT_ALLOWED"),
            Self::Unrecognized(s) => write!(f, "{}", s),
        }
    }
}

impl QuoteVerificationStatus {
    fn from_str(s: &str) -> Self {
        match s {
            "OK" => Self::Ok,
            "TCB_OUT_OF_DATE" => Self::TcbOutOfDate,
            "CONFIGURATION_NEEDED" => Self::ConfigurationNeeded,
            "SW_HARDENING_NEEDED" => Self::SwHardeningNeeded,
            "CONFIGURATION_AND_SW_HARDENING_NEEDED" => Self::ConfigurationAndSwHardeningNeeded,
            "TCB_REVOKED" => Self::TcbRevoked,
            "TCB_EXPIRED" => Self::TcbExpired,
            "PLATFORM_NOT_ALLOWED" => Self::PlatformNotAllowed,
            other => Self::Unrecognized(other.to_string()),
        }
    }
}

/// One request to one attestation server, with the policy its answer is
/// judged by (see [`QuoteVerification`]).
#[derive(Debug, Clone)]
pub(crate) struct QuoteVerificationConfig {
    /// URL of the quote verification endpoint (POST).
    pub endpoint: String,
    /// Optional Bearer token for the verification service.
    pub token: Option<String>,
    /// TCB statuses accepted in addition to `Ok`.
    pub accepted_statuses: Vec<QuoteVerificationStatus>,
    /// Opt-in client-side enforcement of the server's Intel `tcbStatus` against the
    /// secure floor (UpToDate, SWHardeningNeeded) + `acceptable_tcb_statuses`. Default
    /// false so rebuilding against a server that newly reports tcbStatus does not
    /// silently start rejecting previously-accepted platforms. The status is always
    /// parsed into the result; only rejection is gated.
    pub enforce_tcb_status: bool,
    /// Intel TCB statuses accepted in addition to the secure floor (e.g.
    /// "ConfigurationAndSWHardeningNeeded"). Only consulted when `enforce_tcb_status`.
    /// "Revoked" is never accepted, even if listed.
    pub acceptable_tcb_statuses: Vec<String>,
    /// What is left of the server's deadline for the request.
    pub timeout: std::time::Duration,
}

/// Returns true if `status` is in the secure TCB floor (accepted without relaxation).
fn tcb_in_secure_floor(status: &str) -> bool {
    matches!(status, "UpToDate" | "SWHardeningNeeded")
}

/// Checks a reported Intel TCB status against the secure floor + caller relaxations.
/// Empty (server didn't report) is Ok; Revoked is never Ok; floor statuses are Ok;
/// anything else must appear in `acceptable`.
fn tcb_status_acceptable(status: &str, acceptable: &[String]) -> Result<(), String> {
    if status.is_empty() {
        return Ok(());
    }
    if status == "Revoked" {
        return Err("TCB status Revoked is never acceptable".to_string());
    }
    if tcb_in_secure_floor(status) {
        return Ok(());
    }
    if acceptable.iter().any(|s| s == status) {
        return Ok(());
    }
    Err(format!(
        "TCB status {:?} not accepted: not in the secure floor and not in the configured acceptable set",
        status
    ))
}

/// Result of remote quote verification.
#[derive(Debug, Clone)]
pub struct QuoteVerificationResult {
    /// TCB status returned by the verification service.
    pub status: QuoteVerificationStatus,
    /// TCB date from the collateral (if provided).
    pub tcb_date: Option<String>,
    /// Intel Security Advisory IDs (if any).
    pub advisory_ids: Vec<String>,
    /// Intel platform TCB status (the server's `tcbStatus`), when reported.
    pub tcb_status: Option<String>,
    /// Platform identity of the verified evidence, lowercase hex: read by the
    /// SDK from the PCK certificate embedded in the quote (`platform_from_quote`
    /// true) and cross-checked with the server's `platform` object, or the
    /// server's value alone when the quote carries none.
    pub platform_instance_id: String,
    pub ppid: String,
    pub fmspc: String,
    pub chip_id: String,
    pub platform_from_quote: bool,
    /// The attestation server's NVIDIA GPU verdict (`gpuAttestation`), for
    /// tdx-gpu evidence; None for every other evidence.
    pub gpu: Option<GpuAttestationResult>,
}

/// The attestation server's NVIDIA GPU verdict, field for field as its
/// `gpuAttestation` object (attestation-server src/verify.go,
/// GPUAttestationResult). `verified` is a genuine GPU in confidential-computing
/// mode with an authentic report bound to this evidence; `measurements_verified`
/// is, in addition, firmware and driver measurements matching NVIDIA's signed
/// reference values. When it is false, `message` says which indexes differ.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuAttestationResult {
    pub verified: bool,
    pub measurements_verified: bool,
    pub status: String,
    pub message: String,
    pub error: String,
    pub gpu_uuid: String,
    pub driver: String,
    pub vbios: String,
    pub cc_environment: String,
}

impl GpuAttestationResult {
    /// Read from the server's `gpuAttestation` JSON object. Missing or
    /// mistyped fields read as false or empty.
    pub fn from_json(v: &serde_json::Value) -> Self {
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        Self {
            verified: v["verified"].as_bool() == Some(true),
            measurements_verified: v["measurementsVerified"].as_bool() == Some(true),
            status: s("status"),
            message: s("message"),
            error: s("error"),
            gpu_uuid: s("gpuUuid"),
            driver: s("driver"),
            vbios: s("vbios"),
            cc_environment: s("ccEnvironment"),
        }
    }
}

impl QuoteVerificationResult {
    /// The identifier an allow-list entry is matched against: the Platform
    /// Instance ID when present, else the PPID, else the SEV-SNP CHIP_ID.
    pub fn platform_id(&self) -> &str {
        platform_id_of(&self.platform_instance_id, &self.ppid, &self.chip_id)
    }
}

fn platform_id_of<'a>(piid: &'a str, ppid: &'a str, chip: &'a str) -> &'a str {
    if !piid.is_empty() {
        piid
    } else if !ppid.is_empty() {
        ppid
    } else {
        chip
    }
}

/// The identity of the physical platform read from the evidence itself: the
/// PCK certificate embedded in an SGX or TDX quote's certification data, or
/// the CHIP_ID of an SEV-SNP report. Lowercase hex.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformIdentity {
    pub ppid: String,
    pub platform_instance_id: String,
    pub fmspc: String,
    pub chip_id: String,
}

impl PlatformIdentity {
    /// Platform Instance ID, else PPID, else CHIP_ID.
    pub fn platform_id(&self) -> &str {
        platform_id_of(&self.platform_instance_id, &self.ppid, &self.chip_id)
    }
}

// DER-encoded OID contents of the SGX extension and its members
// (1.2.840.113741.1.13.1, .1 PPID, .4 FMSPC, .6 Platform Instance ID).
const OID_SGX_EXTENSION: &str = "1.2.840.113741.1.13.1";
const OID_SGX_PPID_DER: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01, 0x01];
const OID_SGX_FMSPC_DER: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01, 0x04];
const OID_SGX_PIID_DER: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01, 0x06];
const SEV_SNP_CHIP_ID_OFFSET: usize = 0x1A0;
const SEV_SNP_CHIP_ID_LEN: usize = 64;

/// (tag, content start, content end) of the DER TLV at `off`.
fn der_tlv(data: &[u8], off: usize) -> Result<(u8, usize, usize), String> {
    if off + 2 > data.len() {
        return Err("DER truncated".into());
    }
    let tag = data[off];
    let first = data[off + 1] as usize;
    let (len, lh) = if first < 0x80 {
        (first, 1)
    } else {
        let n = first & 0x7F;
        if n == 0 || n > 4 || off + 2 + n > data.len() {
            return Err("DER length malformed".into());
        }
        let mut len = 0usize;
        for b in &data[off + 2..off + 2 + n] {
            len = (len << 8) | *b as usize;
        }
        (len, 1 + n)
    };
    let start = off + 1 + lh;
    let end = start + len;
    if end > data.len() {
        return Err("DER truncated".into());
    }
    Ok((tag, start, end))
}

/// The platform identity carried by raw evidence of family `tee` ("sgx",
/// "tdx", "tdx-gpu", "sev-snp"). For DCAP quotes it is the SGX extension of
/// the first certificate of the PEM chain in the certification data, the PCK
/// leaf whose key certified the quote, so the value is only as trustworthy as
/// the quote's verification (the SDK reads it after the attestation server
/// accepted the quote). `Ok(None)` when the evidence carries no identity (a
/// quote whose certification data is not a PEM chain).
pub fn platform_identity_from_quote(
    tee: &str,
    quote: &[u8],
) -> Result<Option<PlatformIdentity>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    if tee == "sev-snp" {
        if quote.len() < SEV_SNP_CHIP_ID_OFFSET + SEV_SNP_CHIP_ID_LEN {
            return Err(format!(
                "SEV-SNP report too small for CHIP_ID: {} bytes",
                quote.len()
            ));
        }
        return Ok(Some(PlatformIdentity {
            chip_id: hex::encode(
                &quote[SEV_SNP_CHIP_ID_OFFSET..SEV_SNP_CHIP_ID_OFFSET + SEV_SNP_CHIP_ID_LEN],
            ),
            ..Default::default()
        }));
    }
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let Some(begin) = quote.windows(BEGIN.len()).position(|w| w == BEGIN) else {
        return Ok(None);
    };
    let body_start = begin + BEGIN.len();
    let Some(end_rel) = quote[body_start..]
        .windows(END.len())
        .position(|w| w == END)
    else {
        return Err("PCK chain in quote: unterminated PEM block".into());
    };
    let b64: Vec<u8> = quote[body_start..body_start + end_rel]
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let der = STANDARD
        .decode(&b64)
        .map_err(|e| format!("PCK certificate in quote: {e}"))?;
    let (_, cert) = x509_parser::prelude::X509Certificate::from_der(&der)
        .map_err(|e| format!("PCK certificate in quote: {e}"))?;
    let raw = cert
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == OID_SGX_EXTENSION)
        .map(|e| e.value)
        .ok_or_else(|| {
            format!("certificate in quote carries no SGX extension ({OID_SGX_EXTENSION}): not a PCK certificate")
        })?;
    let (tag, s, e) = der_tlv(raw, 0)?;
    if tag != 0x30 {
        return Err("SGX extension: not a SEQUENCE".into());
    }
    let mut identity = PlatformIdentity::default();
    let mut off = s;
    while off < e {
        let (etag, es, ee) = der_tlv(raw, off)?;
        off = ee;
        if etag != 0x30 {
            continue;
        }
        let (otag, os, oe) = der_tlv(raw, es)?;
        if otag != 0x06 || oe >= ee {
            continue;
        }
        let (name, size, slot) = match &raw[os..oe] {
            x if x == OID_SGX_PPID_DER => ("PPID", 16, &mut identity.ppid),
            x if x == OID_SGX_FMSPC_DER => ("FMSPC", 6, &mut identity.fmspc),
            x if x == OID_SGX_PIID_DER => (
                "Platform Instance ID",
                16,
                &mut identity.platform_instance_id,
            ),
            _ => continue,
        };
        let (vtag, vs, ve) = der_tlv(raw, oe)?;
        if vtag != 0x04 || ve - vs != size {
            return Err(format!(
                "SGX extension {name}: expected a {size}-byte OCTET STRING"
            ));
        }
        *slot = hex::encode(&raw[vs..ve]);
    }
    if identity.ppid.is_empty() {
        return Err("PCK certificate SGX extension carries no PPID".into());
    }
    Ok(Some(identity))
}

fn normalize_platform_id(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | ':' | ' '))
        .collect()
}

/// Reconciles the identity read from the quote with the server's report: the
/// quote's value is authoritative once the server verified the quote (the PCK
/// leaf it embeds is the key that certified it); a server value that disagrees
/// is an error, and a server value fills in when the quote carries none.
fn apply_local_platform(
    result: &mut QuoteVerificationResult,
    tee: &str,
    quote: &[u8],
) -> Result<(), String> {
    let Some(local) = platform_identity_from_quote(tee, quote)? else {
        return Ok(());
    };
    for (mine, theirs) in [
        (&local.ppid, &result.ppid),
        (&local.platform_instance_id, &result.platform_instance_id),
        (&local.fmspc, &result.fmspc),
        (&local.chip_id, &result.chip_id),
    ] {
        if !mine.is_empty()
            && !theirs.is_empty()
            && normalize_platform_id(mine) != normalize_platform_id(theirs)
        {
            return Err(format!(
                "platform identity mismatch: the quote carries {}, the attestation server reported {}",
                local.platform_id(),
                result.platform_id()
            ));
        }
    }
    result.ppid = local.ppid;
    result.platform_instance_id = local.platform_instance_id;
    result.fmspc = local.fmspc;
    result.chip_id = local.chip_id;
    result.platform_from_quote = true;
    Ok(())
}

/// The relying party's platform decision: an empty list allows every
/// platform; a non-empty list must contain the identity of the verified
/// evidence (read from the quote, else reported by the attestation server;
/// case and separators ignored) and fails closed when there is none.
pub fn platform_allowed(
    result: &QuoteVerificationResult,
    allowed: &[String],
) -> Result<(), String> {
    if allowed.is_empty() {
        return Ok(());
    }
    let id = normalize_platform_id(result.platform_id());
    if id.is_empty() {
        return Err(
            "platform allow-list: the evidence carries no platform identity and the \
                    attestation server reported none"
                .to_string(),
        );
    }
    if allowed.iter().any(|a| normalize_platform_id(a) == id) {
        return Ok(());
    }
    Err(format!(
        "platform {} is not in allowed_platform_ids ({} entries)",
        id,
        allowed.len()
    ))
}

/// RA-TLS verification policy.
///
/// Pass to [`verify_ratls_cert`] to verify an RA-TLS certificate.
#[derive(Debug, Clone)]
pub struct VerificationPolicy {
    /// Which TEE type to expect.
    pub tee: TeeType,
    /// Expected MRENCLAVE (SGX, 32 bytes). `None` = skip.
    pub mr_enclave: Option<[u8; 32]>,
    /// Expected MRSIGNER (SGX, 32 bytes). `None` = skip.
    ///
    /// Enclave OS Mini signs each build with a fresh key, so MRSIGNER does not
    /// identify a Privasys enclave: pin MRENCLAVE (or the app's code digest).
    /// MRSIGNER is a meaningful pin only for an SGX enclave whose signer keeps
    /// its key.
    pub mr_signer: Option<[u8; 32]>,
    /// Expected MRTD (TDX, 48 bytes). `None` = skip.
    pub mr_td: Option<[u8; 48]>,
    /// Expected MEASUREMENT (SEV-SNP, 48 bytes). `None` = skip.
    pub measurement: Option<[u8; 48]>,
    /// Expected HOST_DATA (SEV-SNP, 32 bytes). `None` = skip.
    pub host_data: Option<[u8; 32]>,
    /// Expected custom OID values to verify.
    pub expected_oids: Vec<ExpectedOid>,
    /// The attestation servers that must confirm the quote (see
    /// [`QuoteVerification`]). Required: a policy with no base server
    /// refuses every connection.
    pub quote_verification: QuoteVerification,
    /// Accept certificates whose Image Profile extension (OID
    /// 1.3.6.1.4.1.65230.1.2) is not "production" (e.g. "dev" images
    /// built with SSH and debug tools). Must stay `false` in
    /// production. The check fails closed: any unknown profile value is
    /// rejected. Certificates without the extension (images predating
    /// the marker) are accepted.
    pub allow_debug_images: bool,
    /// Pin the physical machines the evidence may come from: hex
    /// identifiers (case and separators ignored) compared with the platform
    /// identity the attestation server reads from the verified evidence, the
    /// PCK certificate's Platform Instance ID (else its PPID) for Intel SGX
    /// and TDX, the CHIP_ID for AMD SEV-SNP. Empty accepts any platform.
    /// Needs `quote_verification`; fails closed when the server reports no
    /// identity.
    pub allowed_platform_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
//  Certificate inspection
// ---------------------------------------------------------------------------

/// Parsed attestation quote from the certificate.
#[derive(Debug, Clone)]
pub struct QuoteInfo {
    pub oid: String,
    pub label: String,
    pub critical: bool,
    pub raw: Vec<u8>,
    pub is_mock: bool,
    pub version: Option<u16>,
    pub report_data: Option<Vec<u8>>,
}

/// A custom X.509 extension (e.g. Privasys configuration OID).
#[derive(Debug, Clone)]
pub struct OidExtension {
    pub oid: String,
    pub label: String,
    pub value: Vec<u8>,
}

/// Summary of the server certificate.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub sig_algo: String,
    /// A v1 certificate: attestation evidence carried as a certificate
    /// extension. A v2 verifier fails closed on it.
    pub v1_leaf: bool,
    /// The evidence body verified for the connection (RA-TLS v2: from the
    /// attest response, never from the certificate). `None` until
    /// verification ran with evidence; on a `v1_leaf` the unverified
    /// extension, for display only.
    pub quote: Option<QuoteInfo>,
    /// NVIDIA GPU CC evidence of the attest response, when present.
    pub gpu_evidence: Option<Vec<u8>>,
    /// The mode the evidence was obtained in; `None` when the connection
    /// carries no evidence.
    pub attestation: AttestationMode,
    /// The connection was opened with
    /// [`ConnectOptions::accept_development_fleet`]; see
    /// [`RaTlsClient::test_platform_accepted`].
    pub test_platform_accepted: bool,
    /// The full evidence record after verification succeeded.
    pub evidence: Option<Evidence>,
    /// Privasys configuration OIDs found in the certificate.
    pub custom_oids: Vec<OidExtension>,
    /// The first base server's verdict (populated during verify).
    pub quote_verification: Option<QuoteVerificationResult>,
    /// Every server's verdict, in the order asked.
    pub quote_verifications: Vec<ServerVerdict>,
}

impl CertInfo {
    /// An empty summary (no certificate).
    pub fn empty() -> Self {
        CertInfo {
            subject: String::new(),
            issuer: String::new(),
            serial: String::new(),
            not_before: String::new(),
            not_after: String::new(),
            sig_algo: String::new(),
            v1_leaf: false,
            quote: None,
            gpu_evidence: None,
            attestation: AttestationMode::None,
            test_platform_accepted: false,
            evidence: None,
            custom_oids: Vec::new(),
            quote_verification: None,
            quote_verifications: Vec::new(),
        }
    }
}

/// Inspect a DER-encoded certificate for RA-TLS extensions.
///
/// A v2 leaf carries Privasys OIDs and no evidence. A leaf that carries an
/// Intel-arc quote extension is a v1 leaf: it is flagged (`v1_leaf`) and its
/// quote is parsed for display only; a v2 verifier rejects it.
pub fn inspect_der_certificate(der: &[u8]) -> CertInfo {
    use x509_parser::prelude::*;

    let mut info = CertInfo::empty();

    let (_, cert) = match X509Certificate::from_der(der) {
        Ok(r) => r,
        Err(_) => return info,
    };

    info.subject = cert.subject().to_string();
    info.issuer = cert.issuer().to_string();
    info.serial = cert.raw_serial_as_string();
    info.not_before = cert.validity().not_before.to_rfc2822().unwrap_or_default();
    info.not_after = cert.validity().not_after.to_rfc2822().unwrap_or_default();
    info.sig_algo = cert.signature_algorithm.algorithm.to_id_string();

    for ext in cert.extensions() {
        let oid_str = ext.oid.to_id_string();
        if oid_str == OID_SGX_QUOTE || oid_str == OID_TDX_QUOTE {
            info.v1_leaf = true;
            info.quote = Some(parse_quote(&oid_str, ext.critical, ext.value));
        } else if oid_str.starts_with(OID_PRIVASYS_ARC_PREFIX) {
            // Everything under the Privasys arc, including the open-ended
            // app-defined 5.4.* extensions (an exact-match allowlist silently
            // dropped those, found 2026-08-01).
            info.custom_oids.push(OidExtension {
                oid: oid_str.clone(),
                label: oid_label(&oid_str),
                value: ext.value.to_vec(),
            });
        }
    }

    info
}

fn parse_quote(oid: &str, critical: bool, raw: &[u8]) -> QuoteInfo {
    let mut q = QuoteInfo {
        oid: oid.to_string(),
        label: oid_label(oid),
        critical,
        raw: raw.to_vec(),
        is_mock: false,
        version: None,
        report_data: None,
    };

    if raw.starts_with(b"MOCK_QUOTE:") {
        q.is_mock = true;
        let rd_end = raw.len().min(75);
        q.report_data = Some(raw[11..rd_end].to_vec());
    } else if oid == OID_SGX_QUOTE && raw.len() >= 4 {
        q.version = Some(u16::from_le_bytes([raw[0], raw[1]]));
        let format = detect_sgx_format(raw);
        let (_, _, rd_range, min_sz) = sgx_offsets(format);
        if raw.len() >= min_sz {
            q.report_data = Some(raw[rd_range].to_vec());
        }
    } else if oid == OID_TDX_QUOTE && raw.len() >= 4 {
        q.version = Some(u16::from_le_bytes([raw[0], raw[1]]));
        if raw.len() >= tdx_quote::MIN_SIZE {
            q.report_data = Some(raw[tdx_quote::REPORT_DATA].to_vec());
        }
    }

    q
}

/// The [`QuoteInfo`] of an attest-response quote.
fn quote_info_of(ev: &Evidence) -> QuoteInfo {
    let oid = match ev.tee.as_str() {
        "tdx" | "tdx-gpu" => OID_EVIDENCE_TDX_QUOTE,
        "sev-snp" => OID_EVIDENCE_SEV_SNP_REPORT,
        _ => OID_EVIDENCE_SGX_QUOTE,
    };
    QuoteInfo {
        oid: oid.to_string(),
        label: oid_label(oid),
        critical: false,
        raw: ev.quote.clone(),
        is_mock: ev.quote.starts_with(b"MOCK_QUOTE:"),
        version: if ev.quote.len() >= 2 {
            Some(u16::from_le_bytes([ev.quote[0], ev.quote[1]]))
        } else {
            None
        },
        report_data: quote_report_data(&ev.tee, &ev.quote)
            .ok()
            .map(|r| r.to_vec()),
    }
}

/// The DER `SubjectPublicKeyInfo` of a certificate (91 bytes for P-256), the
/// input of every `report_data` recipe.
pub fn spki_der_of(der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, cert) = x509_parser::prelude::X509Certificate::from_der(der)
        .map_err(|e| format!("parse cert: {e}"))?;
    Ok(build_p256_spki_der(
        &cert.public_key().subject_public_key.data,
    ))
}

// ---------------------------------------------------------------------------
//  RA-TLS verification
// ---------------------------------------------------------------------------

/// Category of an RA-TLS verification failure, so a caller can tell a definite
/// bad verdict from an inconclusive one (an attestation server that could not
/// be asked). Every category refuses the connection: none is a reason to
/// continue without verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyErrorKind {
    /// Bad caller input (policy/JSON/arguments). A programming error.
    Config,
    /// Could not connect to, or complete the TLS handshake with, the enclave.
    /// There is nothing to proceed to: retry.
    Connection,
    /// A quote was present but failed a local check: missing/mock quote, wrong
    /// TEE family, measurement mismatch, `report_data`/channel-binder mismatch,
    /// a disallowed image profile, or an expected-OID mismatch. A definite
    /// negative verdict.
    QuoteInvalid,
    /// The attestation service was unreachable, timed out, or returned a
    /// response we could not interpret: no clear verdict either way, and the
    /// connection is refused.
    AsUnreachable,
    /// The attestation service returned a clear negative verdict (an HTTP error
    /// status, or a non-accepted quote status). A definite negative verdict.
    AsRejected,
}

impl VerifyErrorKind {
    /// Stable lowercase token surfaced across the FFI boundary.
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyErrorKind::Config => "config",
            VerifyErrorKind::Connection => "connection",
            VerifyErrorKind::QuoteInvalid => "quote_invalid",
            VerifyErrorKind::AsUnreachable => "as_unreachable",
            VerifyErrorKind::AsRejected => "as_rejected",
        }
    }
}

/// An RA-TLS verification failure carrying its [`VerifyErrorKind`] category.
#[derive(Debug, Clone)]
pub struct VerifyError {
    pub kind: VerifyErrorKind,
    pub message: String,
    status: Option<u16>,
}

impl VerifyError {
    pub fn new(kind: VerifyErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            status: None,
        }
    }

    /// The HTTP status an attestation server answered with, when that is
    /// what the error is.
    pub fn http_status(&self) -> Option<u16> {
        self.status
    }
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// Verify a v2 leaf against the certificate part of a policy only: v2 shape
/// (no evidence in the certificate), image profile and expected OIDs. It
/// proves nothing about the TEE; callers that need evidence use
/// [`verify_evidence`] or [`RaTlsClient::verify_certificate`].
pub fn verify_certificate_extensions(
    der: &[u8],
    policy: &VerificationPolicy,
) -> Result<CertInfo, VerifyError> {
    let bad = |m: String| VerifyError::new(VerifyErrorKind::QuoteInvalid, m);
    let info = inspect_der_certificate(der);
    if info.v1_leaf {
        return Err(bad(
            "v1 RA-TLS certificate (evidence inside the certificate) is not accepted by a v2 verifier".into(),
        ));
    }
    verify_image_profile(&info.custom_oids, policy).map_err(bad)?;
    verify_expected_oids(&info.custom_oids, &policy.expected_oids).map_err(bad)?;
    Ok(info)
}

/// Verify the evidence obtained for the connection whose leaf is `der`
/// against `policy`. See [`verify_evidence_typed`].
pub fn verify_evidence(
    der: &[u8],
    ev: &Evidence,
    policy: &VerificationPolicy,
) -> Result<CertInfo, String> {
    verify_evidence_typed(der, ev, policy).map_err(|e| e.message)
}

/// Verify the evidence `ev` obtained for the connection whose leaf is `der`,
/// against `policy`, in this order: v2 leaf shape, evidence family against
/// `policy.tee`, measurement registers, `report_data` (predicted from the leaf
/// SPKI and `ev`, never taken from the peer), image profile, expected OIDs,
/// then the attestation server (quote signature and TCB, GPU verdict).
///
/// Every local check maps to [`VerifyErrorKind::QuoteInvalid`]; the remote
/// attestation-service call carries its own
/// [`VerifyErrorKind::AsUnreachable`] / [`VerifyErrorKind::AsRejected`].
pub fn verify_evidence_typed(
    der: &[u8],
    ev: &Evidence,
    policy: &VerificationPolicy,
) -> Result<CertInfo, VerifyError> {
    let bad = |m: String| VerifyError::new(VerifyErrorKind::QuoteInvalid, m);
    // A policy that cannot be honoured is refused before anything is looked at.
    if policy.quote_verification.base.is_empty() && !policy.quote_verification.is_mock() {
        return Err(quote_verification::no_server());
    }
    let mut info = inspect_der_certificate(der);
    if info.v1_leaf {
        return Err(bad(
            "v1 RA-TLS certificate (evidence inside the certificate) is not accepted by a v2 verifier".into(),
        ));
    }
    if ev.quote.starts_with(b"MOCK_QUOTE:") {
        return Err(bad("evidence is a MOCK quote".into()));
    }

    // 1. Evidence family against the policy.
    let tee =
        tee_type_of(&ev.tee).ok_or_else(|| bad(format!("unknown evidence family {:?}", ev.tee)))?;
    if policy.tee == TeeType::NvidiaGpu {
        return Err(bad(
            "TeeType::NvidiaGpu is not a primary evidence family in RA-TLS v2; verify a tdx-gpu connection with TeeType::Tdx".into(),
        ));
    }
    if tee != policy.tee {
        return Err(bad(format!(
            "expected {:?} evidence, got {}",
            policy.tee, ev.tee
        )));
    }
    if ev.tee == "tdx-gpu" && ev.gpu_evidence.as_deref().map_or(true, |g| g.is_empty()) {
        return Err(bad("tdx-gpu evidence without gpu_evidence".into()));
    }

    // 2. Measurement registers.
    verify_measurements(&ev.quote, policy).map_err(bad)?;
    refuse_debug(policy.tee, &ev.quote).map_err(bad)?;

    // 3. report_data: predicted from the leaf and the evidence.
    let spki = spki_der_of(der).map_err(bad)?;
    let expected = expected_report_data(&spki, ev).map_err(bad)?;
    let actual = quote_report_data(&ev.tee, &ev.quote).map_err(bad)?;
    if actual != expected.as_slice() {
        return Err(bad(format!(
            "report_data mismatch ({} mode):\n  got:      {}\n  expected: {}",
            ev.mode,
            hex::encode(actual),
            hex::encode(expected)
        )));
    }

    // 4. Certificate extensions.
    verify_image_profile(&info.custom_oids, policy).map_err(bad)?;
    verify_expected_oids(&info.custom_oids, &policy.expected_oids).map_err(bad)?;

    info.quote = Some(quote_info_of(ev));
    info.gpu_evidence = ev.gpu_evidence.clone();
    info.attestation = ev.mode;
    info.evidence = Some(ev.clone());

    // 5. Attestation server: quote signature, collateral, TCB; GPU verdict;
    //    platform allow-list (platform_allowed).
    let verdicts = quote_verification::verify_all(
        &policy.quote_verification,
        &ev.quote,
        ev.gpu_evidence.as_deref(),
        &policy.allowed_platform_ids,
        &ev.tee,
        &webpki_roots_store(),
    )?;
    info.quote_verification = verdicts.first().map(|v| v.result.clone());
    info.quote_verifications = verdicts;

    Ok(info)
}

/// A standalone quote that the attestation servers confirmed.
#[derive(Debug, Clone)]
pub struct VerifiedQuote {
    /// MRENCLAVE read from the quote.
    pub mr_enclave: [u8; 32],
    /// The quote's 64-byte `report_data`. Nothing here checks what it binds:
    /// that is the caller's.
    pub report_data: Vec<u8>,
    /// Every server's verdict, in the order asked.
    pub verdicts: Vec<ServerVerdict>,
}

/// Verify an SGX DCAP quote that came without a connection (relayed by a
/// third party, say), with the attestation servers of `policy` exactly as an
/// RA-TLS connection would: every server must confirm, with the policy's
/// accepted statuses, TCB enforcement and platform allow-list, and no mock
/// outside a `ratls_mock` build. A measurement the policy pins is checked.
///
/// The quote's signature chain and TCB are what the servers judge; who the
/// quote speaks for is what its `report_data` binds, which the caller checks.
/// Only `TeeType::Sgx` and a DCAP v3 quote are accepted here: a raw SGX
/// report has no signature to verify.
///
/// Local refusals are [`VerifyErrorKind::QuoteInvalid`] (or `Config` for a
/// policy that cannot be honoured); the servers' carry
/// [`VerifyErrorKind::AsUnreachable`] / [`VerifyErrorKind::AsRejected`].
pub fn verify_quote(
    quote: &[u8],
    policy: &VerificationPolicy,
) -> Result<VerifiedQuote, VerifyError> {
    verify_quote_roots(quote, policy, &webpki_roots_store())
}

/// [`verify_quote`] with the roots the attestation servers must chain to.
fn verify_quote_roots(
    quote: &[u8],
    policy: &VerificationPolicy,
    roots: &rustls::RootCertStore,
) -> Result<VerifiedQuote, VerifyError> {
    let bad = |m: String| VerifyError::new(VerifyErrorKind::QuoteInvalid, m);
    if policy.tee != TeeType::Sgx {
        return Err(VerifyError::new(
            VerifyErrorKind::Config,
            format!("verify_quote takes SGX quotes only, not {:?}", policy.tee),
        ));
    }
    if policy.quote_verification.base.is_empty() && !policy.quote_verification.is_mock() {
        return Err(quote_verification::no_server());
    }
    if quote.starts_with(b"MOCK_QUOTE:") {
        return Err(bad("the quote is a MOCK quote".into()));
    }
    if detect_sgx_format(quote) != SgxQuoteFormat::DcapV3 || quote.len() < sgx_quote::MIN_SIZE {
        return Err(bad("not an SGX DCAP v3 quote".into()));
    }
    // The header's TEE type: 0 is SGX (0x81 is TDX).
    if quote[4..8] != [0, 0, 0, 0] {
        return Err(bad("not an SGX DCAP v3 quote (header TEE type)".into()));
    }
    verify_measurements(quote, policy).map_err(bad)?;
    refuse_debug(policy.tee, quote).map_err(bad)?;
    let verdicts = quote_verification::verify_all(
        &policy.quote_verification,
        quote,
        None,
        &policy.allowed_platform_ids,
        "sgx",
        roots,
    )?;
    let mut mr_enclave = [0u8; 32];
    mr_enclave.copy_from_slice(&quote[sgx_quote::MRENCLAVE]);
    Ok(VerifiedQuote {
        mr_enclave,
        report_data: quote[sgx_quote::REPORT_DATA].to_vec(),
        verdicts,
    })
}

/// Reject non-production image profiles unless explicitly allowed.
///
/// The Image Profile extension (OID 1.3.6.1.4.1.65230.1.2) carries the
/// VM image build flavor, read from a marker inside the dm-verity
/// measured rootfs: "production" (no SSH, no debug tools) or "dev"
/// (openssh + debug tools). Fail-closed: any value other than
/// "production" counts as a debug image. Certificates without the
/// extension (images predating the marker) are accepted.
fn verify_image_profile(
    actual: &[OidExtension],
    policy: &VerificationPolicy,
) -> Result<(), String> {
    for ext in actual {
        if ext.oid != OID_IMAGE_PROFILE {
            continue;
        }
        let profile = String::from_utf8_lossy(&ext.value);
        let profile = profile.trim();
        if profile != "production" && !policy.allow_debug_images {
            return Err(format!(
                "server runs a {:?} image (OID {}): debug/dev images are \
                 rejected unless VerificationPolicy.allow_debug_images is set",
                profile, OID_IMAGE_PROFILE
            ));
        }
        return Ok(());
    }
    Ok(())
}

/// Refuses evidence from a debug enclave or TD: a debug launch of a published
/// build has the same measurement, and its host can read its memory. SGX: the
/// report's ATTRIBUTES.FLAGS DEBUG bit (bit 1); TDX: TDATTRIBUTES DEBUG
/// (bit 0). Evidence too short to carry the field is refused too. The
/// attestation server refuses debug quotes as well; this is the client's own
/// check of what it can see.
fn refuse_debug(tee: TeeType, raw: &[u8]) -> Result<(), String> {
    let (range, bit, what) = match tee {
        TeeType::Sgx => {
            let range = match detect_sgx_format(raw) {
                SgxQuoteFormat::DcapV3 => sgx_quote::ATTRIBUTES_FLAGS,
                SgxQuoteFormat::RawReport => sgx_report::ATTRIBUTES_FLAGS,
            };
            (range, 1u32, "a debug SGX enclave (ATTRIBUTES.FLAGS DEBUG)")
        }
        TeeType::Tdx => (
            tdx_quote::TD_ATTRIBUTES,
            0,
            "a debug TD (TDATTRIBUTES DEBUG)",
        ),
        _ => return Ok(()),
    };
    let field = raw
        .get(range)
        .ok_or_else(|| "evidence too small to carry its attributes".to_string())?;
    let flags = u64::from_le_bytes(field.try_into().expect("8-byte range"));
    if flags & (1 << bit) != 0 {
        return Err(format!("the evidence comes from {what}: refused"));
    }
    Ok(())
}

/// Verify SGX or TDX measurement registers.
fn verify_measurements(raw: &[u8], policy: &VerificationPolicy) -> Result<(), String> {
    match policy.tee {
        TeeType::Sgx => {
            let format = detect_sgx_format(raw);
            let (mr_enclave_range, mr_signer_range, _, min_sz) = sgx_offsets(format);
            if raw.len() < min_sz {
                return Err(format!(
                    "SGX attestation blob too small: {} < {}",
                    raw.len(),
                    min_sz
                ));
            }
            if let Some(expected) = &policy.mr_enclave {
                let actual = &raw[mr_enclave_range];
                if actual != expected.as_slice() {
                    return Err(format!(
                        "MRENCLAVE mismatch: got {}, expected {}",
                        hex::encode(actual),
                        hex::encode(expected)
                    ));
                }
            }
            if let Some(expected) = &policy.mr_signer {
                let actual = &raw[mr_signer_range];
                if actual != expected.as_slice() {
                    return Err(format!(
                        "MRSIGNER mismatch: got {}, expected {}",
                        hex::encode(actual),
                        hex::encode(expected)
                    ));
                }
            }
        }
        TeeType::Tdx => {
            if raw.len() < tdx_quote::MIN_SIZE {
                return Err(format!(
                    "TDX quote too small: {} < {}",
                    raw.len(),
                    tdx_quote::MIN_SIZE
                ));
            }
            if let Some(expected) = &policy.mr_td {
                let actual = &raw[tdx_quote::MRTD];
                if actual != expected.as_slice() {
                    return Err(format!(
                        "MRTD mismatch: got {}, expected {}",
                        hex::encode(actual),
                        hex::encode(expected)
                    ));
                }
            }
        }
        TeeType::SevSnp => {
            if raw.len() < sev_snp_report::MIN_SIZE {
                return Err(format!(
                    "SEV-SNP report too small: {} < {}",
                    raw.len(),
                    sev_snp_report::MIN_SIZE
                ));
            }
            if let Some(expected) = &policy.measurement {
                let actual = &raw[sev_snp_report::MEASUREMENT];
                if actual != expected.as_slice() {
                    return Err(format!(
                        "MEASUREMENT mismatch: got {}, expected {}",
                        hex::encode(actual),
                        hex::encode(expected)
                    ));
                }
            }
            if let Some(expected) = &policy.host_data {
                let actual = &raw[sev_snp_report::HOST_DATA];
                if actual != expected.as_slice() {
                    return Err(format!(
                        "HOST_DATA mismatch: got {}, expected {}",
                        hex::encode(actual),
                        hex::encode(expected)
                    ));
                }
            }
        }
        TeeType::NvidiaGpu => {
            // NVIDIA GPU evidence is verified remotely; no local measurement check.
        }
    }
    Ok(())
}

/// Verify that each expected custom OID matches a certificate extension.
fn verify_expected_oids(actual: &[OidExtension], expected: &[ExpectedOid]) -> Result<(), String> {
    for exp in expected {
        let found = actual.iter().find(|e| e.oid == exp.oid);
        match found {
            None => {
                return Err(format!(
                    "expected OID {} ({}) not found in certificate",
                    exp.oid,
                    oid_label(&exp.oid)
                ));
            }
            Some(ext) => {
                if ext.value != exp.expected_value {
                    return Err(format!(
                        "{} ({}) mismatch: got {}, expected {}",
                        oid_label(&exp.oid),
                        exp.oid,
                        hex::encode(&ext.value),
                        hex::encode(&exp.expected_value)
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Build a DER-encoded SubjectPublicKeyInfo for an uncompressed P-256 EC
/// point so we match the Go `x509.MarshalPKIXPublicKey` output used by
/// enclave-os-virtual.
///
/// The result is 91 bytes:
///   SEQUENCE {
///     SEQUENCE { OID ecPublicKey, OID prime256v1 }
///     BIT STRING { 0x04 || x(32) || y(32) }
///   }
fn build_p256_spki_der(ec_point: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier for id-ecPublicKey + prime256v1
    const ALGO_ID: [u8; 21] = [
        0x30, 0x13, // SEQUENCE (19 bytes)
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // OID 1.2.840.10045.2.1
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // OID 1.2.840.10045.3.1.7
    ];

    let bit_string_len = 1 + ec_point.len(); // 0x00 pad + point
    let mut spki = Vec::with_capacity(2 + ALGO_ID.len() + 2 + bit_string_len);
    // Outer SEQUENCE
    let inner_len = ALGO_ID.len() + 2 + bit_string_len;
    spki.push(0x30);
    spki.push(inner_len as u8);
    spki.extend_from_slice(&ALGO_ID);
    // BIT STRING: tag, length, unused-bits(0), EC point
    spki.push(0x03);
    spki.push(bit_string_len as u8);
    spki.push(0x00);
    spki.extend_from_slice(ec_point);
    spki
}

/// The roots the attestation server's certificate must chain to: the
/// Mozilla set bundled by webpki-roots.
fn webpki_roots_store() -> rustls::RootCertStore {
    rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// An https endpoint split into host, port and path. Anything but https,
/// or with user information, is refused.
fn parse_https_endpoint(url: &str) -> Result<(String, u16, String), String> {
    let refuse = || format!("the attestation server endpoint must be an https URL: {url:?}");
    let rest = url.strip_prefix("https://").ok_or_else(refuse)?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], &rest[i..]),
        Some(_) => return Err(refuse()),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || path.contains('#') {
        return Err(refuse());
    }
    let port_of = |p: &str| p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(refuse);
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, r) = v6.split_once(']').ok_or_else(refuse)?;
        let port = match r.strip_prefix(':') {
            Some(p) => port_of(p)?,
            None if r.is_empty() => 443,
            None => return Err(refuse()),
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, port_of(p)?),
            None => (authority, 443),
        }
    };
    if host.is_empty() || path.chars().any(|c| c.is_control() || c == ' ') {
        return Err(refuse());
    }
    Ok((host.to_string(), port, path.to_string()))
}

/// POST `body` to the attestation server and read its answer: TLS 1.3 only,
/// on rustls with aws-lc-rs, the certificate checked against `roots` for the
/// endpoint's host, and no redirect ever followed. Returns the HTTP status
/// and body; any failure to get them is AsUnreachable, a bad endpoint Config.
fn post_to_attestation_server(
    endpoint: &str,
    token: Option<&str>,
    body: &[u8],
    timeout: std::time::Duration,
    roots: rustls::RootCertStore,
) -> Result<(u16, Vec<u8>), VerifyError> {
    use std::net::{TcpStream, ToSocketAddrs};
    let config_err = |m: String| VerifyError::new(VerifyErrorKind::Config, m);
    let unreachable = |m: String| {
        VerifyError::new(
            VerifyErrorKind::AsUnreachable,
            format!("quote verification request failed: {m}"),
        )
    };
    let (host, port, path) = parse_https_endpoint(endpoint).map_err(config_err)?;
    if token.is_some_and(|t| t.chars().any(|c| c.is_control())) {
        return Err(config_err(
            "the attestation server token holds a control character".into(),
        ));
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| config_err(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| config_err(format!("attestation server host {host:?}: {e}")))?;

    // One deadline for the whole exchange, connecting included.
    let until = std::time::Instant::now() + timeout;
    let mut sock = None;
    let mut last = None;
    for addr in (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| unreachable(e.to_string()))?
    {
        let left = match until.checked_duration_since(std::time::Instant::now()) {
            Some(d) if !d.is_zero() => d,
            _ => break,
        };
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let sock = sock.ok_or_else(|| {
        unreachable(last.map_or_else(
            || format!("{host}: no address within the deadline"),
            |e| e.to_string(),
        ))
    })?;
    let conn = rustls::ClientConnection::new(Arc::new(tls), name)
        .map_err(|e| unreachable(e.to_string()))?;
    let mut stream = rustls::StreamOwned::new(conn, Deadline { inner: sock, until });

    let host_header = match (host.contains(':'), port) {
        (true, 443) => format!("[{host}]"),
        (true, p) => format!("[{host}]:{p}"),
        (false, 443) => host.clone(),
        (false, p) => format!("{host}:{p}"),
    };
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(t) = token {
        head.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| unreachable(e.to_string()))?;
    read_http_response(&mut stream, ATTESTATION_SERVER_RESPONSE_LIMITS)
        .map_err(|e| unreachable(e.to_string()))
}

/// A socket that reads and writes only until `until`: each call waits at
/// most for the time left, so a server sending a byte at a time cannot keep
/// the exchange going past the deadline.
struct Deadline {
    inner: TcpStream,
    until: std::time::Instant,
}

impl Deadline {
    fn left(&self) -> io::Result<std::time::Duration> {
        match self.until.checked_duration_since(std::time::Instant::now()) {
            Some(d) if !d.is_zero() => Ok(d),
            _ => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the attestation server did not answer within the deadline",
            )),
        }
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.inner.set_read_timeout(Some(left))?;
        self.inner.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.inner.set_write_timeout(Some(left))?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn verify_quote_with(
    quote_raw: &[u8],
    gpu_evidence: Option<&[u8]>,
    config: &QuoteVerificationConfig,
    allowed_platforms: &[String],
    tee: &str,
    roots: rustls::RootCertStore,
) -> Result<QuoteVerificationResult, VerifyError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // Combined CPU + NVIDIA GPU attestation: the server verifies both the TDX
    // quote and the GPU evidence (genuine device, CC mode, nonce-bound report)
    // in one "tdx-gpu" request.
    let mut body = match gpu_evidence.filter(|g| !g.is_empty()) {
        Some(gpu) => serde_json::json!({
            "quote": STANDARD.encode(quote_raw),
            "type": "tdx-gpu",
            "gpuQuote": STANDARD.encode(gpu),
        }),
        None => serde_json::json!({
            "quote": STANDARD.encode(quote_raw),
        }),
    };
    // The allow-list travels with the request so the server enforces it too.
    if !allowed_platforms.is_empty() {
        body["allowedPlatformIds"] = serde_json::json!(allowed_platforms);
    }

    let request = serde_json::to_vec(&body)
        .map_err(|e| VerifyError::new(VerifyErrorKind::Config, e.to_string()))?;
    // Transport failure (DNS, connect, timeout, TLS, certificate) — no verdict.
    let (code, resp_raw) = post_to_attestation_server(
        &config.endpoint,
        config.token.as_deref(),
        &request,
        config.timeout,
        roots,
    )?;

    // The service answered, but with an error status — a clear verdict. A
    // redirect is one too, and is never followed: the verdict comes from the
    // configured host alone.
    if !(200..300).contains(&code) {
        let body = String::from_utf8_lossy(&resp_raw).into_owned();
        return Err(VerifyError {
            kind: VerifyErrorKind::AsRejected,
            message: format!(
                "quote verification failed: HTTP {} — {}",
                code,
                if body.is_empty() {
                    "(empty body)".to_string()
                } else {
                    body
                }
            ),
            status: Some(code),
        });
    }

    // A response we cannot interpret is not a verdict: it is reported as
    // unreachable, and it refuses the connection like every other failure.
    let resp_body: serde_json::Value = serde_json::from_slice(&resp_raw).map_err(|e| {
        VerifyError::new(
            VerifyErrorKind::AsUnreachable,
            format!("failed to parse quote verification response: {}", e),
        )
    })?;

    let status_str = resp_body["status"].as_str().ok_or_else(|| {
        VerifyError::new(
            VerifyErrorKind::AsUnreachable,
            "quote verification response missing 'status' field".to_string(),
        )
    })?;
    let status = QuoteVerificationStatus::from_str(status_str);

    let tcb_date = resp_body["tcbDate"].as_str().map(String::from);
    let advisory_ids = resp_body["advisoryIds"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let tcb_status = resp_body["tcbStatus"].as_str().map(String::from);
    let platform = &resp_body["platform"];
    let pstr = |k: &str| platform[k].as_str().unwrap_or("").to_string();

    let mut result = QuoteVerificationResult {
        status,
        tcb_date,
        advisory_ids,
        tcb_status,
        platform_instance_id: pstr("platformInstanceId"),
        ppid: pstr("ppid"),
        fmspc: pstr("fmspc"),
        chip_id: pstr("chipId"),
        platform_from_quote: false,
        gpu: None,
    };

    if gpu_evidence.is_some() {
        let gpu = &resp_body["gpuAttestation"];
        if gpu.is_null() {
            return Err(VerifyError::new(
                VerifyErrorKind::AsUnreachable,
                "tdx-gpu verification: server returned no GPU attestation result".to_string(),
            ));
        }
        let verdict = GpuAttestationResult::from_json(gpu);
        if !verdict.verified {
            return Err(VerifyError::new(
                VerifyErrorKind::AsRejected,
                format!(
                    "GPU attestation failed: status={} error={}",
                    verdict.status, verdict.error
                ),
            ));
        }
        // Kept for the caller to show. measurements_verified is not a
        // condition here yet: requiring it is a separate change.
        result.gpu = Some(verdict);
    }

    if result.status != QuoteVerificationStatus::Ok
        && !config.accepted_statuses.contains(&result.status)
    {
        // The service gave a clear negative verdict on the quote's TCB status.
        return Err(VerifyError::new(
            VerifyErrorKind::AsRejected,
            format!(
                "quote verification failed: status={}, advisories={:?}",
                result.status, result.advisory_ids
            ),
        ));
    }

    // Opt-in Intel TCB-status enforcement (secure floor + relaxations; Revoked never
    // accepted). Client-side defence in depth.
    if config.enforce_tcb_status {
        if let Err(msg) = tcb_status_acceptable(
            result.tcb_status.as_deref().unwrap_or(""),
            &config.acceptable_tcb_statuses,
        ) {
            return Err(VerifyError::new(
                VerifyErrorKind::AsRejected,
                format!(
                    "quote verification failed: {} (advisories={:?})",
                    msg, result.advisory_ids
                ),
            ));
        }
    }

    // The relying party's own platform decision: the identity read from the
    // verified quote, cross-checked with the server's report.
    if let Err(msg) = apply_local_platform(&mut result, tee, quote_raw) {
        return Err(VerifyError::new(
            VerifyErrorKind::AsRejected,
            format!("quote verification failed: {}", msg),
        ));
    }
    if let Err(msg) = platform_allowed(&result, allowed_platforms) {
        return Err(VerifyError::new(
            VerifyErrorKind::AsRejected,
            format!("quote verification failed: {}", msg),
        ));
    }

    Ok(result)
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    const PIID: &str = "c055fc7b49bd4185dda796bf1795af32";

    fn result(piid: &str, ppid: &str, chip: &str) -> QuoteVerificationResult {
        QuoteVerificationResult {
            status: QuoteVerificationStatus::Ok,
            tcb_date: None,
            advisory_ids: Vec::new(),
            tcb_status: None,
            platform_instance_id: piid.to_string(),
            ppid: ppid.to_string(),
            fmspc: String::new(),
            chip_id: chip.to_string(),
            platform_from_quote: false,
            gpu: None,
        }
    }

    #[test]
    fn gpu_verdict_reads_the_servers_fields() {
        let v = serde_json::json!({
            "verified": true,
            "measurementsVerified": true,
            "status": "ok",
            "message": "",
            "gpuUuid": "GPU-1234",
            "driver": "595.91.07",
            "vbios": "96.00.AF.00.02",
            "ccEnvironment": "PRODUCTION"
        });
        let g = GpuAttestationResult::from_json(&v);
        assert!(g.verified && g.measurements_verified);
        assert_eq!(g.gpu_uuid, "GPU-1234");
        assert_eq!(g.driver, "595.91.07");
        assert_eq!(g.vbios, "96.00.AF.00.02");
        assert_eq!(g.cc_environment, "PRODUCTION");
        // Anything but a JSON true is false.
        let g = GpuAttestationResult::from_json(
            &serde_json::json!({"verified": "true", "measurementsVerified": 1}),
        );
        assert!(!g.verified && !g.measurements_verified);
        assert_eq!(
            GpuAttestationResult::from_json(&serde_json::Value::Null),
            GpuAttestationResult::default()
        );
    }

    const VECTOR: &str = include_str!("../../tests/vectors/ratls-v2/platform.json");

    fn quote_with_chain(pem: &str) -> Vec<u8> {
        let mut q = vec![0x11u8; 632];
        q.extend_from_slice(pem.as_bytes());
        q.extend_from_slice(&[0x22u8; 8]);
        q
    }

    #[test]
    fn identity_from_quote_matches_the_shared_vector() {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let p = platform_identity_from_quote("tdx", &quote_with_chain(&s("pck_leaf_pem")))
            .unwrap()
            .expect("identity");
        assert_eq!(p.ppid, s("ppid"));
        assert_eq!(p.platform_instance_id, s("platform_instance_id"));
        assert_eq!(p.fmspc, s("fmspc"));
        assert_eq!(p.platform_id(), s("platform_id"));
        // No PEM chain: no identity, no error.
        assert_eq!(
            platform_identity_from_quote("sgx", b"no chain here").unwrap(),
            None
        );
        // A certificate without the SGX extension is an error.
        let anchor = include_str!("anchors/privasys-intermediate-ca.pem");
        assert!(platform_identity_from_quote("tdx", anchor.as_bytes())
            .unwrap_err()
            .contains("not a PCK certificate"));
        // SEV-SNP: CHIP_ID from the report body.
        let snp = &v["sev_snp"];
        let chip = snp["chip_id"].as_str().unwrap();
        let off = snp["chip_id_offset"].as_u64().unwrap() as usize;
        let mut report = vec![0u8; snp["report_size"].as_u64().unwrap() as usize];
        report[off..off + 64].copy_from_slice(&hex::decode(chip).unwrap());
        let p = platform_identity_from_quote("sev-snp", &report)
            .unwrap()
            .unwrap();
        assert_eq!(p.chip_id, chip);
        assert_eq!(p.platform_id(), chip);
        assert!(platform_identity_from_quote("sev-snp", &report[..100]).is_err());
    }

    #[test]
    fn local_identity_is_authoritative_and_cross_checked() {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let quote = quote_with_chain(&s("pck_leaf_pem"));
        // The server agrees: the quote's identity is used and marked so.
        let mut r = result(&s("platform_instance_id"), &s("ppid"), "");
        apply_local_platform(&mut r, "tdx", &quote).unwrap();
        assert!(r.platform_from_quote);
        assert_eq!(r.fmspc, s("fmspc"));
        // An older server that reported nothing: the quote fills in.
        let mut r = result("", "", "");
        apply_local_platform(&mut r, "tdx", &quote).unwrap();
        assert_eq!(r.platform_id(), s("platform_id"));
        assert!(platform_allowed(&r, &[s("platform_id")]).is_ok());
        assert!(platform_allowed(&r, &["0000".to_string()]).is_err());
        // A server that disagrees with the quote is an error.
        let mut r = result(PIID, &s("ppid"), "");
        let err = apply_local_platform(&mut r, "tdx", &quote).unwrap_err();
        assert!(err.contains("platform identity mismatch"), "{err}");
        // An opaque quote leaves the server's report in place.
        let mut r = result(PIID, "", "");
        apply_local_platform(&mut r, "tdx", b"opaque").unwrap();
        assert!(!r.platform_from_quote);
        assert_eq!(r.platform_id(), PIID);
    }

    #[test]
    fn platform_id_precedence() {
        assert_eq!(result(PIID, "aa", "cc").platform_id(), PIID);
        assert_eq!(result("", "aa", "cc").platform_id(), "aa");
        assert_eq!(result("", "", "cc").platform_id(), "cc");
        assert_eq!(result("", "", "").platform_id(), "");
    }

    #[test]
    fn allow_list_semantics() {
        let r = result(PIID, "414afbe506e8ac361add41f3133aab6f", "");
        assert!(platform_allowed(&r, &[]).is_ok());
        for ok in [
            PIID.to_string(),
            PIID.to_ascii_uppercase(),
            "c055fc7b-49bd-4185-dda7-96bf1795af32".to_string(),
        ] {
            assert!(platform_allowed(&r, &["deadbeef".to_string(), ok]).is_ok());
        }
        // The PPID does not stand in for a reported Platform Instance ID.
        assert!(platform_allowed(&r, &[r.ppid.clone()]).is_err());
        let err = platform_allowed(&result("", "", ""), &[PIID.to_string()]).unwrap_err();
        assert!(err.contains("no platform identity"), "{}", err);
        let err = platform_allowed(&r, &["0000".to_string()]).unwrap_err();
        assert!(err.contains("not in allowed_platform_ids"), "{}", err);
    }
}

// ---------------------------------------------------------------------------
//  HTTP response parsing helpers
// ---------------------------------------------------------------------------

/// How large one HTTP response may be, so a misbehaving server cannot make
/// the reader hold more than this in memory.
#[derive(Clone, Copy, Debug)]
struct ResponseLimits {
    /// The status line and header fields, with their final blank line.
    header: usize,
    /// The body, after any chunked framing is removed.
    body: usize,
}

/// An enclave's responses: bounded headers; the body is whatever the app
/// sends (a Drive file, for one), as before.
const ENCLAVE_RESPONSE_LIMITS: ResponseLimits = ResponseLimits {
    header: 64 << 10,
    body: usize::MAX,
};

/// The attestation server's verdict, a small JSON object: far below these.
const ATTESTATION_SERVER_RESPONSE_LIMITS: ResponseLimits = ResponseLimits {
    header: 64 << 10,
    body: 1 << 20,
};

fn too_large(what: &str, limit: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("HTTP response {what} larger than {limit} bytes"),
    )
}

/// Read one HTTP/1.1 response (status and body) from `stream`, with
/// Content-Length, chunked or close-delimited framing, within `limits`.
fn read_http_response<S: Read>(
    stream: &mut S,
    limits: ResponseLimits,
) -> io::Result<(u16, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    // Read until \r\n\r\n
    let header_end;
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed before HTTP headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > limits.header {
            return Err(too_large("header", limits.header));
        }
    }
    if header_end + 4 > limits.header {
        return Err(too_large("header", limits.header));
    }

    let header_section = std::str::from_utf8(&buf[..header_end])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    // Parse status
    let status_line = header_section.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    // Parse the framing headers (names are case-insensitive, RFC 9112).
    // Transfer-Encoding matters as much as Content-Length: Go's http
    // server only sets Content-Length for responses that fit its 2 KiB
    // buffer and CHUNKS anything larger, so ignoring chunked framing
    // silently truncated every response over ~2 KiB to an empty body
    // (the wallet's "empty drive" bug, 2026-07-31).
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = false;
    for line in header_section.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("Content-Length") {
            content_length = value.parse().ok();
        } else if name.eq_ignore_ascii_case("Transfer-Encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        } else if name.eq_ignore_ascii_case("Connection") {
            connection_close = value.eq_ignore_ascii_case("close");
        }
    }

    let body_start = header_end + 4;
    let mut rest = if body_start < buf.len() {
        buf[body_start..].to_vec()
    } else {
        Vec::new()
    };

    if chunked {
        let body = decode_chunked(stream, &mut rest, &mut tmp, limits.body)?;
        return Ok((status_code, body));
    }

    let mut body = rest;
    match content_length {
        Some(len) => {
            if len > limits.body {
                return Err(too_large("body", limits.body));
            }
            while body.len() < len {
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(len);
        }
        None => {
            // Without Content-Length or chunked framing, a body exists
            // only when the server ends it by closing the connection
            // (RFC 9112 §6.3); otherwise (204, HEAD, ...) there is none.
            if connection_close {
                loop {
                    if body.len() > limits.body {
                        return Err(too_large("body", limits.body));
                    }
                    let n = stream.read(&mut tmp)?;
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                if body.len() > limits.body {
                    return Err(too_large("body", limits.body));
                }
            } else {
                body.clear();
            }
        }
    }

    Ok((status_code, body))
}

/// Decode a chunked transfer coding (RFC 9112 §7.1): hex size line,
/// chunk data, CRLF, repeated until the terminal zero-size chunk.
/// `rest` holds bytes already read past the headers. Trailer fields
/// are not expected from our servers and are left unread. The decoded body
/// may hold at most `max_body` bytes, and a size line at most 1 KiB.
fn decode_chunked<S: Read>(
    stream: &mut S,
    rest: &mut Vec<u8>,
    tmp: &mut [u8],
    max_body: usize,
) -> io::Result<Vec<u8>> {
    fn find_crlf(hay: &[u8]) -> Option<usize> {
        hay.windows(2).position(|w| w == b"\r\n")
    }
    const MAX_SIZE_LINE: usize = 1 << 10;
    let mut body = Vec::new();
    let mut pos = 0usize;
    loop {
        // Buffer a complete size line.
        let line_end = loop {
            if let Some(i) = find_crlf(&rest[pos..]) {
                break pos + i;
            }
            if rest.len() - pos > MAX_SIZE_LINE {
                return Err(too_large("chunk size line", MAX_SIZE_LINE));
            }
            let n = stream.read(tmp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed inside chunked body",
                ));
            }
            rest.extend_from_slice(&tmp[..n]);
        };
        let size_str = std::str::from_utf8(&rest[pos..line_end])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let size_hex = size_str.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size line {size_str:?}"),
            )
        })?;
        pos = line_end + 2;
        if size > max_body - body.len() {
            return Err(too_large("body", max_body));
        }
        // Buffer the chunk data plus its trailing CRLF.
        while rest.len() < pos + size + 2 {
            let n = stream.read(tmp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed inside chunked body",
                ));
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        if size == 0 {
            return Ok(body);
        }
        body.extend_from_slice(&rest[pos..pos + size]);
        pos += size + 2;
    }
}

/// Find the `\r\n\r\n` header/body separator in a byte buffer.
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// ---------------------------------------------------------------------------
//  Fleet trust anchors: the presented chain must reach a Privasys CA
// ---------------------------------------------------------------------------

/// Every enclave enrolled on the Privasys platform serves an RA-TLS leaf
/// issued by the Privasys Intermediate CA of its environment (production or
/// development), staged into the enclave at approval time. Requiring the
/// presented chain to reach a production anchor (or, with
/// [`ConnectOptions::accept_development_fleet`], a development one) confines
/// acceptance to enclaves Privasys provisioned: a genuine TEE elsewhere running the same
/// measured image, or one whose attestation key has leaked, cannot present
/// a leaf that chains here. The quote checks (measurements, OIDs,
/// `report_data` binding) are unchanged; the chain check is a
/// fleet-membership check layered on top of them.
///
/// Hostname verification is deliberately not part of the chain check:
/// RA-TLS peers are commonly dialled by IP, and the identity a relying
/// party cares about is the quote and the app identity in the certificate,
/// not the DNS name.
pub mod fleet {
    use std::io;
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::WebPkiServerVerifier;
    use rustls::crypto::aws_lc_rs::default_provider;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{
        CertificateError, DigitallySignedStruct, Error, OtherError, RootCertStore, SignatureScheme,
    };

    /// Privasys production intermediate CA (PEM).
    pub const PRIVASYS_INTERMEDIATE_CA_PEM: &str =
        include_str!("anchors/privasys-intermediate-ca.pem");
    /// The development intermediate CAs in use (PEM). Several may follow each
    /// other while one replaces another; they are told apart by key, never by
    /// name.
    pub const PRIVASYS_INTERMEDIATE_CA_DEV_PEM: &str =
        include_str!("anchors/privasys-intermediate-ca-dev.pem");

    fn add_pem(store: &mut RootCertStore, pem: &[u8]) -> io::Result<usize> {
        let certs = rustls_pemfile::certs(&mut &pem[..])
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let n = certs.len();
        for cert in certs {
            store
                .add(cert)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}", e)))?;
        }
        Ok(n)
    }

    /// The embedded Privasys production intermediate CA: the default anchors of
    /// a connection. The test platform's machines do not chain to it; see
    /// [`privasys_development_trust_anchors`].
    pub fn privasys_trust_anchors() -> io::Result<Arc<RootCertStore>> {
        anchors_of(&[PRIVASYS_INTERMEDIATE_CA_PEM])
    }

    /// The embedded intermediate CAs of the Privasys test platform, and only
    /// those. A connection accepts them, in addition to production, with
    /// [`super::ConnectOptions::accept_development_fleet`].
    pub fn privasys_development_trust_anchors() -> io::Result<Arc<RootCertStore>> {
        anchors_of(&[PRIVASYS_INTERMEDIATE_CA_DEV_PEM])
    }

    fn anchors_of(pems: &[&str]) -> io::Result<Arc<RootCertStore>> {
        let mut store = RootCertStore::empty();
        for pem in pems {
            if add_pem(&mut store, pem.as_bytes())? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "an embedded Privasys trust anchor is not a PEM certificate",
                ));
            }
        }
        Ok(Arc::new(store))
    }

    /// The anchors a connection chooses from. The tests use their own.
    pub(crate) struct AnchorSets {
        pub production: String,
        pub development: String,
        /// The public PKI roots, for a connection without evidence.
        pub public: Arc<RootCertStore>,
    }

    impl AnchorSets {
        pub fn embedded() -> Self {
            Self {
                production: PRIVASYS_INTERMEDIATE_CA_PEM.into(),
                development: PRIVASYS_INTERMEDIATE_CA_DEV_PEM.into(),
                public: public_trust_anchors(),
            }
        }
    }

    /// The fleet check of a connection: the caller's CA file, else production,
    /// with the test platform when the caller accepts it. A chain that the
    /// default refuses and that is the test platform's fails with
    /// [`super::TestPlatform`].
    pub(crate) fn fleet_verifier(
        ca_file: Option<&str>,
        accept_development_fleet: bool,
        sets: &AnchorSets,
    ) -> io::Result<FleetVerifier> {
        if let Some(path) = ca_file {
            return FleetVerifier::new(trust_anchors_from_file(path)?);
        }
        if accept_development_fleet {
            return FleetVerifier::new(anchors_of(&[&sets.production, &sets.development])?);
        }
        let mut v = FleetVerifier::new(anchors_of(&[&sets.production])?)?;
        v.test_platform = Some(Box::new(FleetVerifier::new(anchors_of(&[
            &sets.development
        ])?)?));
        Ok(v)
    }

    /// Trust anchors from a PEM file (every certificate in the file, root or
    /// intermediate, becomes an anchor).
    pub fn trust_anchors_from_file(path: &str) -> io::Result<Arc<RootCertStore>> {
        let pem = std::fs::read(path)?;
        let mut store = RootCertStore::empty();
        if add_pem(&mut store, &pem)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no PEM certificate in CA cert file {}", path),
            ));
        }
        Ok(Arc::new(store))
    }

    /// Verifies the server chain against the anchors, ignoring the name
    /// check (the leaf may be dialled by IP). Signature checks are
    /// delegated to the webpki verifier unchanged.
    #[derive(Debug)]
    pub struct FleetVerifier {
        inner: Arc<WebPkiServerVerifier>,
        /// The test platform's anchors, when this verifier does not accept
        /// them: only so that a refusal can say so. They never make a chain
        /// acceptable.
        test_platform: Option<Box<FleetVerifier>>,
    }

    impl FleetVerifier {
        pub fn new(anchors: Arc<RootCertStore>) -> io::Result<Self> {
            let inner =
                WebPkiServerVerifier::builder_with_provider(anchors, Arc::new(default_provider()))
                    .build()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{:?}", e)))?;
            Ok(Self {
                inner,
                test_platform: None,
            })
        }
    }

    /// A refusal of ours as the handshake's error; [`refused_as`] finds it.
    fn refusal<E: std::error::Error + Send + Sync + 'static>(e: E) -> Error {
        Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e))))
    }

    /// Whether a failed handshake was refused with `E` by a verifier here.
    pub(crate) fn refused_as<E: std::error::Error + 'static>(e: &io::Error) -> bool {
        match e.get_ref().and_then(|i| i.downcast_ref::<Error>()) {
            Some(Error::InvalidCertificate(CertificateError::Other(OtherError(inner)))) => {
                inner.is::<E>()
            }
            _ => false,
        }
    }

    impl ServerCertVerifier for FleetVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            match self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(v) => Ok(v),
                Err(Error::InvalidCertificate(
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. },
                )) => Ok(ServerCertVerified::assertion()),
                Err(e) => {
                    let test_platform = self.test_platform.as_ref().map_or(false, |v| {
                        v.verify_server_cert(
                            end_entity,
                            intermediates,
                            server_name,
                            ocsp_response,
                            now,
                        )
                        .is_ok()
                    });
                    if test_platform {
                        return Err(refusal(super::TestPlatform));
                    }
                    Err(e)
                }
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// The public PKI roots (Mozilla's bundle via `webpki-roots`), for
    /// connections that ask for no evidence and reach a host that is not an
    /// enclave (the identity provider, for instance).
    pub fn public_trust_anchors() -> Arc<RootCertStore> {
        let mut store = RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(store)
    }

    /// Standard verification against the public PKI roots, hostname
    /// included (what a browser does).
    pub fn public_verifier() -> io::Result<Arc<WebPkiServerVerifier>> {
        verifier_of(public_trust_anchors())
    }

    fn verifier_of(roots: Arc<RootCertStore>) -> io::Result<Arc<WebPkiServerVerifier>> {
        WebPkiServerVerifier::builder_with_provider(roots, Arc::new(default_provider()))
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{:?}", e)))
    }

    /// The chain check of a connection without evidence: the public PKI with
    /// the name check. A fleet certificate is refused either way; the fleet
    /// anchors here only name that refusal ([`super::FleetWithoutEvidence`]).
    #[derive(Debug)]
    pub(crate) struct NoEvidenceVerifier {
        public: Arc<WebPkiServerVerifier>,
        fleet: FleetVerifier,
    }

    impl NoEvidenceVerifier {
        pub fn new(sets: &AnchorSets) -> io::Result<Self> {
            Ok(Self {
                public: verifier_of(sets.public.clone())?,
                fleet: FleetVerifier::new(anchors_of(&[&sets.production, &sets.development])?)?,
            })
        }
    }

    impl ServerCertVerifier for NoEvidenceVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            let public_err = match self.public.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(v) => return Ok(v),
                Err(e) => e,
            };
            let fleet = self
                .fleet
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .is_ok();
            Err(if fleet {
                refusal(super::FleetWithoutEvidence)
            } else {
                public_err
            })
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.public.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.public.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.public.supported_verify_schemes()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn embedded_anchors_by_fingerprint() {
            for (pem, set, want) in [
                (
                    PRIVASYS_INTERMEDIATE_CA_PEM,
                    privasys_trust_anchors(),
                    "d716dee7cf4b779c2cc8d4ee3496f40edb4ace1bc114dc304f6152333fb372a4",
                ),
                (
                    PRIVASYS_INTERMEDIATE_CA_DEV_PEM,
                    privasys_development_trust_anchors(),
                    "cd86514f1aeade29d1121f44bcf21650c6a9a9d1e203606f69865b1e2149009b",
                ),
            ] {
                let certs = rustls_pemfile::certs(&mut pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let got: Vec<String> = certs
                    .iter()
                    .map(|c| {
                        hex::encode(super::super::digest::digest(
                            &super::super::digest::SHA256,
                            c,
                        ))
                    })
                    .collect();
                assert_eq!(got, [want]);
                // The set holds exactly that certificate.
                let set = set.expect("embedded anchors parse");
                assert_eq!(set.roots, anchors_of(&[pem]).unwrap().roots);
                assert_eq!(set.len(), 1);
                FleetVerifier::new(set).expect("verifier builds from the anchors");
            }
        }

        #[test]
        fn custom_anchor_file_must_exist_and_hold_a_certificate() {
            assert!(trust_anchors_from_file("/nonexistent/ca.pem").is_err());
            let dir = std::env::temp_dir().join(format!("ratls-anchors-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let empty = dir.join("empty.pem");
            std::fs::write(&empty, b"not a certificate\n").unwrap();
            assert!(trust_anchors_from_file(empty.to_str().unwrap()).is_err());
            let one = dir.join("one.pem");
            std::fs::write(&one, PRIVASYS_INTERMEDIATE_CA_DEV_PEM).unwrap();
            assert_eq!(
                trust_anchors_from_file(one.to_str().unwrap())
                    .unwrap()
                    .len(),
                1
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

// ---------------------------------------------------------------------------
//  Client
// ---------------------------------------------------------------------------

/// Which anchors the server chain must reach (see [`ConnectOptions::trust`]).
///
/// An attested connection (deterministic or challenge mode) must chain to the
/// Privasys fleet anchors, or to the caller's CA file: the evidence proves the
/// key, the chain proves the key was minted for a fleet member, and a valid
/// public-PKI certificate for the same name (a gateway's terminate path, or any
/// CA) must not be able to stand in. A connection that asks for no evidence
/// ([`AttestationMode::None`]) is an ordinary TLS connection: it must verify
/// against the public PKI for the name it was opened for, as the identity
/// provider does. It never accepts a fleet certificate: the fleet check ignores
/// the host name, so without evidence any enclave could answer for any other
/// ([`FleetWithoutEvidence`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TrustSelection {
    /// Fleet anchors for attested modes, the public PKI roots with the name
    /// check for [`AttestationMode::None`].
    #[default]
    Auto,
    /// The fleet anchors (or the CA file). Refused with
    /// [`AttestationMode::None`].
    Fleet,
    /// The public PKI roots with the name check. Refused with an attested mode.
    Public,
}

impl TrustSelection {
    /// Parses `"auto"`, `"fleet"` or `"public"`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "fleet" => Some(Self::Fleet),
            "public" => Some(Self::Public),
            _ => None,
        }
    }
}

/// Which TLS key exchange a connection accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyExchange {
    /// The default: the hybrid post-quantum group (X25519MLKEM768) is
    /// offered first and a classical group is accepted.
    /// [`RaTlsClient::key_exchange_group`] reports which one was negotiated.
    #[default]
    Prefer,
    /// X25519MLKEM768 is offered alone and checked after the handshake; a
    /// server without it fails the connection with [`ClassicalKeyExchange`].
    RequireHybrid,
}

impl KeyExchange {
    /// Parses "prefer" or "require_hybrid".
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "prefer" => Some(Self::Prefer),
            "require_hybrid" => Some(Self::RequireHybrid),
            _ => None,
        }
    }
}

/// The name of the hybrid post-quantum TLS group, as
/// [`RaTlsClient::key_exchange_group`] reports it.
pub const HYBRID_KEY_EXCHANGE_GROUP: &str = "X25519MLKEM768";

/// The error a connection fails with when the server belongs to the Privasys
/// test platform and the client accepts production only. Recognise it in the
/// returned `io::Error` with [`is_test_platform`].
#[derive(Debug)]
pub struct TestPlatform;

impl std::fmt::Display for TestPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RA-TLS: this server is on the Privasys test platform, and this client accepts production only. To accept the test platform, set accept_development_fleet.")
    }
}

impl std::error::Error for TestPlatform {}

/// Whether `e` is a [`TestPlatform`] failure.
pub fn is_test_platform(e: &io::Error) -> bool {
    e.get_ref()
        .map_or(false, |inner| inner.is::<TestPlatform>())
}

/// The error a connection with [`AttestationMode::None`] fails with when the
/// server presents a Privasys fleet certificate. Recognise it in the returned
/// `io::Error` with [`is_fleet_without_evidence`].
#[derive(Debug)]
pub struct FleetWithoutEvidence;

impl std::fmt::Display for FleetWithoutEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RA-TLS: this server is a Privasys enclave, and a connection without evidence cannot tell which one; use AttestationMode::Challenge or AttestationMode::Deterministic")
    }
}

impl std::error::Error for FleetWithoutEvidence {}

/// Whether `e` is a [`FleetWithoutEvidence`] failure.
pub fn is_fleet_without_evidence(e: &io::Error) -> bool {
    e.get_ref()
        .map_or(false, |inner| inner.is::<FleetWithoutEvidence>())
}

/// The error a connection fails with when [`KeyExchange::RequireHybrid`] is
/// set and the hybrid post-quantum group was not negotiated. It is terminal:
/// a caller never answers it by connecting again with [`KeyExchange::Prefer`],
/// as that is the downgrade the requirement exists to stop. Find it in an
/// `io::Error` with [`is_classical_key_exchange`].
#[derive(Debug)]
pub struct ClassicalKeyExchange {
    detail: String,
}

impl std::fmt::Display for ClassicalKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the connection did not negotiate the hybrid post-quantum key exchange (X25519MLKEM768): {}",
            self.detail
        )
    }
}

impl std::error::Error for ClassicalKeyExchange {}

fn classical(detail: String) -> io::Error {
    io::Error::new(io::ErrorKind::Other, ClassicalKeyExchange { detail })
}

/// Whether `e` is a [`ClassicalKeyExchange`] failure.
pub fn is_classical_key_exchange(e: &io::Error) -> bool {
    e.get_ref()
        .map_or(false, |inner| inner.is::<ClassicalKeyExchange>())
}

/// Options for [`RaTlsClient::connect_with`].
#[derive(Default)]
pub struct ConnectOptions {
    /// PEM file whose certificates become the trust anchors for the server
    /// chain. `None` uses the embedded Privasys production intermediate CA
    /// (see [`fleet`]). The chain check is mandatory in both cases.
    pub ca_cert_pem: Option<String>,
    /// Accepts the machines of the Privasys test platform in addition to
    /// production. The default, false, is production only: a server of the
    /// test platform is refused with [`TestPlatform`]. It widens the chain
    /// check and nothing else: a policy still refuses development images
    /// unless it allows them. It cannot be combined with `ca_cert_pem` or
    /// [`AttestationMode::None`]. Only the caller's code sets it: the library
    /// reads it from no environment variable and from nothing a server sends.
    pub accept_development_fleet: bool,
    /// What to ask the server for after the handshake. Default: challenge.
    pub attestation: AttestationMode,
    /// Carrier of the attest messages. Default: HTTP.
    pub framing: Framing,
    /// DER client certificate chain (leaf first) for mutual RA-TLS: a v2
    /// identity, leaf key, chain, OIDs, no evidence.
    pub client_cert_der: Option<Vec<Vec<u8>>>,
    /// PKCS#8 private key of the client certificate.
    pub client_key_pkcs8: Option<Vec<u8>>,
    /// Produces this client's evidence when the server requires it on a
    /// mutual leg. Without it such a server fails the connection.
    pub client_evidence: Option<ClientEvidenceSource>,
    /// Fixes the 32-byte challenge context (challenge mode). A verifier that
    /// relays a challenge chosen elsewhere sets it so the evidence commits to
    /// that value; `None` draws a fresh random context per attestation.
    pub context: Option<[u8; CONTEXT_LEN]>,
    /// Which anchors the server chain must reach. Defaults to
    /// [`TrustSelection::Auto`].
    pub trust: TrustSelection,
    /// Which TLS key exchange the connection accepts. Default:
    /// [`KeyExchange::Prefer`]. It covers this connection only: requests to
    /// the attestation servers use their own TLS.
    pub key_exchange: KeyExchange,
}

/// A verified RA-TLS v2 connection.
pub struct RaTlsClient {
    stream: StreamOwned<ClientConnection, TcpStream>,
    peer_certs: Vec<Vec<u8>>,
    host: String,
    mode: AttestationMode,
    framing: Framing,
    evidence: Option<Evidence>,
    client_evidence: Option<ClientEvidenceSource>,
    presented_cert_der: Option<Vec<u8>>,
    last_policy: Option<VerificationPolicy>,
    context: Option<[u8; CONTEXT_LEN]>,
    test_platform_accepted: bool,
    /// Set once a failed re-attestation (or `close`) has shut the connection.
    closed: bool,
}

impl RaTlsClient {
    /// Connect in challenge mode (the default): after the handshake the
    /// server's evidence is requested, bound to this connection's TLS
    /// exporter and a fresh context. Verify it with
    /// [`RaTlsClient::verify_certificate`] before sending application data.
    ///
    /// - `host`: server hostname or IP
    /// - `port`: server port
    /// - `ca_cert_pem`: optional PEM file of trust anchors; `None` uses the
    ///   embedded Privasys intermediate CAs (see [`fleet`]).
    pub fn connect(host: &str, port: u16, ca_cert_pem: Option<&str>) -> io::Result<Self> {
        Self::connect_with(
            host,
            port,
            ConnectOptions {
                ca_cert_pem: ca_cert_pem.map(str::to_string),
                ..ConnectOptions::default()
            },
        )
    }

    /// Connect in deterministic mode: the runtime's cached quote, bound to
    /// the leaf key and a minute timestamp only (the "trust the TEE" tier).
    pub fn connect_deterministic(
        host: &str,
        port: u16,
        ca_cert_pem: Option<&str>,
    ) -> io::Result<Self> {
        Self::connect_with(
            host,
            port,
            ConnectOptions {
                ca_cert_pem: ca_cert_pem.map(str::to_string),
                attestation: AttestationMode::Deterministic,
                ..ConnectOptions::default()
            },
        )
    }

    /// Connect with a client certificate (mutual RA-TLS), in challenge mode.
    /// A server that requires client evidence needs
    /// [`ConnectOptions::client_evidence`]; use [`RaTlsClient::connect_with`].
    pub fn connect_mutual(
        host: &str,
        port: u16,
        ca_cert_pem: Option<&str>,
        client_cert_der: Vec<Vec<u8>>,
        client_key_pkcs8: Vec<u8>,
    ) -> io::Result<Self> {
        Self::connect_with(
            host,
            port,
            ConnectOptions {
                ca_cert_pem: ca_cert_pem.map(str::to_string),
                client_cert_der: Some(client_cert_der),
                client_key_pkcs8: Some(client_key_pkcs8),
                ..ConnectOptions::default()
            },
        )
    }

    /// Connect with explicit options.
    pub fn connect_with(host: &str, port: u16, opts: ConnectOptions) -> io::Result<Self> {
        Self::connect_to(host, port, opts, &fleet::AnchorSets::embedded())
    }

    /// [`RaTlsClient::connect_with`] with the anchors to choose from.
    fn connect_to(
        host: &str,
        port: u16,
        opts: ConnectOptions,
        sets: &fleet::AnchorSets,
    ) -> io::Result<Self> {
        let builder = Self::config_builder(&opts, sets)?;
        let mut presented = None;
        let config = match (opts.client_cert_der, opts.client_key_pkcs8) {
            (Some(chain), Some(key)) => {
                presented = chain.first().cloned();
                let certs: Vec<CertificateDer<'static>> = chain
                    .into_iter()
                    .map(|der| CertificateDer::from(der).into_owned())
                    .collect();
                let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}", e)))?
            }
            (None, None) => builder.with_no_client_auth(),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "client_cert_der and client_key_pkcs8 must be given together",
                ))
            }
        };
        let mut client = Self::finish_connect(host, port, config, opts.key_exchange)?;
        client.mode = opts.attestation;
        client.framing = opts.framing;
        client.client_evidence = opts.client_evidence;
        client.context = opts.context;
        client.test_platform_accepted = opts.accept_development_fleet;
        client.presented_cert_der = presented;
        // Evidence exchange, before any application data. A failure here
        // drops the connection: a caller never gets a client whose evidence
        // is missing in a mode that asked for it.
        if let Err(e) = client.attest(opts.attestation) {
            return Err(e);
        }
        Ok(client)
    }

    /// The server chain check: the Privasys fleet anchors, or the certificates
    /// in `ca_cert_pem`, for an attested connection; the public PKI for one
    /// without evidence. Never both.
    fn chain_verifier(
        opts: &ConnectOptions,
        sets: &fleet::AnchorSets,
    ) -> io::Result<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
        let refuse = |m: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, m));
        if opts.attestation == AttestationMode::None {
            if opts.trust == TrustSelection::Fleet {
                return refuse("TrustSelection::Fleet needs an attested mode: without evidence a fleet certificate does not say which enclave answered");
            }
            if opts.ca_cert_pem.is_some() {
                return refuse("ca_cert_pem needs an attested mode: a connection without evidence is checked against the public PKI");
            }
            if opts.accept_development_fleet {
                return refuse("accept_development_fleet needs an attested mode: a connection without evidence is checked against the public PKI");
            }
            return Ok(Arc::new(fleet::NoEvidenceVerifier::new(sets)?));
        }
        if opts.trust == TrustSelection::Public {
            return refuse("TrustSelection::Public is only valid with AttestationMode::None (an attested connection must chain to the fleet)");
        }
        if opts.accept_development_fleet && opts.ca_cert_pem.is_some() {
            return refuse("accept_development_fleet cannot be combined with ca_cert_pem, which replaces the Privasys anchors");
        }
        Ok(Arc::new(fleet::fleet_verifier(
            opts.ca_cert_pem.as_deref(),
            opts.accept_development_fleet,
            sets,
        )?))
    }

    /// The `ClientConfig` builder shared by every constructor, with
    /// [`RaTlsClient::chain_verifier`] as its chain check. TLS 1.3 only: the
    /// exporter of the challenge mode needs it. The crypto provider is always
    /// this library's own, aws-lc-rs, never the process default: a program
    /// that also contains rustls's ring provider has no default to pick, and
    /// rustls panics.
    fn config_builder(
        opts: &ConnectOptions,
        sets: &fleet::AnchorSets,
    ) -> io::Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>> {
        let verifier = Self::chain_verifier(opts, sets)?;
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if opts.key_exchange == KeyExchange::RequireHybrid {
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        }
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(verifier))
    }

    /// Shared TCP + TLS connection logic.
    fn finish_connect(
        host: &str,
        port: u16,
        mut config: ClientConfig,
        key_exchange: KeyExchange,
    ) -> io::Result<Self> {
        // Advertise the Privasys RA-TLS marker first so gateways that
        // front enclave hosts know to *splice* the connection (pure L4
        // forwarding) instead of terminating with their public LE cert.
        // Then advertise `http/1.1` so the actual TLS server on the
        // spliced upstream (Caddy in enclave-os-virtual, default NextProtos
        // `["h2", "http/1.1"]`) can negotiate a real HTTP version. We do
        // NOT advertise `h2`: this client speaks HTTP/1.1 over the raw
        // connection.
        let wants = [RATLS_ALPN_PROTO, b"http/1.1".as_slice()];
        for (i, proto) in wants.iter().enumerate() {
            if !config.alpn_protocols.iter().any(|p| p.as_slice() == *proto) {
                let insert_at = i.min(config.alpn_protocols.len());
                config.alpn_protocols.insert(insert_at, proto.to_vec());
            }
        }

        let server_name: ServerName<'static> = host.to_string().try_into().unwrap_or_else(|_| {
            let addr: std::net::IpAddr = host.parse().expect("invalid host");
            ServerName::IpAddress(addr.into())
        });

        let conn = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        let tcp = TcpStream::connect(format!("{}:{}", host, port))?;
        let mut tls = StreamOwned::new(conn, tcp);

        // Force handshake. With the hybrid group offered alone, a
        // handshake_failure alert means the server has no group in common.
        if let Err(e) = tls.flush() {
            if fleet::refused_as::<TestPlatform>(&e) {
                return Err(io::Error::new(io::ErrorKind::Other, TestPlatform));
            }
            if fleet::refused_as::<FleetWithoutEvidence>(&e) {
                return Err(io::Error::new(io::ErrorKind::Other, FleetWithoutEvidence));
            }
            let refused = e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                .map_or(false, |r| {
                    *r == rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
                });
            if key_exchange == KeyExchange::RequireHybrid && refused {
                return Err(classical(format!(
                    "the server refused a handshake that offered only X25519MLKEM768 ({e})"
                )));
            }
            return Err(e);
        }
        if key_exchange == KeyExchange::RequireHybrid {
            let group = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
            if group != Some(rustls::NamedGroup::X25519MLKEM768) {
                return Err(classical(format!("negotiated {group:?}")));
            }
        }

        // Save peer certs
        let peer_certs: Vec<Vec<u8>> = tls
            .conn
            .peer_certificates()
            .unwrap_or(&[])
            .iter()
            .map(|c| c.as_ref().to_vec())
            .collect();

        Ok(Self {
            stream: tls,
            peer_certs,
            host: host.to_string(),
            mode: AttestationMode::None,
            framing: Framing::Http,
            evidence: None,
            client_evidence: None,
            presented_cert_der: None,
            last_policy: None,
            context: None,
            test_platform_accepted: false,
            closed: false,
        })
    }

    /// The name of the negotiated TLS key-exchange group, e.g.
    /// "X25519MLKEM768" (the hybrid post-quantum group) or "X25519"; empty
    /// when none was negotiated.
    pub fn key_exchange_group(&self) -> String {
        self.stream
            .conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_default()
    }

    /// Whether this connection was opened with
    /// [`ConnectOptions::accept_development_fleet`], so that a service that
    /// has it on by mistake can be found. It says what the client accepts, not
    /// where the server is.
    pub fn test_platform_accepted(&self) -> bool {
        self.test_platform_accepted
    }

    // -- evidence exchange --------------------------------------------------

    /// The 32-byte exporter value of this connection for `label` and
    /// `context` (RFC 8446 section 7.5).
    fn export_hctx(&self, label: &[u8], context: &[u8]) -> io::Result<[u8; HCTX_LEN]> {
        let out = self
            .stream
            .conn
            .export_keying_material([0u8; HCTX_LEN], label, Some(context))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("exporter: {e}")))?;
        Ok(out)
    }

    fn attest(&mut self, mode: AttestationMode) -> io::Result<()> {
        let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
        if mode == AttestationMode::None {
            self.evidence = None;
            return Ok(());
        }
        let der = self
            .peer_certs
            .first()
            .ok_or_else(|| invalid("no peer certificate".into()))?;
        let spki = spki_der_of(der).map_err(invalid)?;
        let mut ev = Evidence {
            mode,
            tee: String::new(),
            quote: Vec::new(),
            gpu_evidence: None,
            quote_time: String::new(),
            context: None,
            hctx: None,
            client_evidence_required: false,
            client_context: None,
        };
        let mut req = attest::AttestRequest {
            v: PROTOCOL_VERSION,
            mode: mode.as_str(),
            leaf: attest::leaf_id(&spki),
            context: None,
        };
        if mode == AttestationMode::Challenge {
            use aws_lc_rs::rand::{SecureRandom, SystemRandom};
            let mut ctx = [0u8; CONTEXT_LEN];
            match self.context {
                Some(fixed) => ctx = fixed,
                None => SystemRandom::new()
                    .fill(&mut ctx)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "rng"))?,
            }
            let hctx = self.export_hctx(EXPORTER_LABEL_SERVER, &ctx)?;
            ev.context = Some(ctx);
            ev.hctx = Some(hctx);
            req.context = Some(attest::b64_encode(&ctx));
        }
        let body = serde_json::to_vec(&req).map_err(|e| invalid(e.to_string()))?;
        let (status, resp_body) = self.attest_round_trip(&body)?;
        let resp: attest::AttestResponse = serde_json::from_slice(&resp_body)
            .map_err(|e| invalid(format!("attest response: {e}")))?;
        if status != 200 || resp.error.is_some() {
            let msg = resp
                .error
                .unwrap_or_else(|| String::from_utf8_lossy(&resp_body).trim().to_string());
            if status == 404 {
                return Err(invalid(format!(
                    "server has no RA-TLS v2 evidence endpoint ({ATTEST_PATH}): {msg}"
                )));
            }
            return Err(invalid(format!("attest failed ({status}): {msg}")));
        }
        if resp.v != PROTOCOL_VERSION {
            return Err(invalid(format!(
                "attest response version {}, want {}",
                resp.v, PROTOCOL_VERSION
            )));
        }
        if resp.mode != mode.as_str() {
            return Err(invalid(format!(
                "attest response mode {:?}, requested {}",
                resp.mode, mode
            )));
        }
        if tee_type_of(&resp.tee).is_none() {
            return Err(invalid(format!(
                "attest response: unknown tee {:?}",
                resp.tee
            )));
        }
        ev.tee = resp.tee;
        ev.quote = attest::b64_decode(&resp.quote).map_err(|e| invalid(format!("quote: {e}")))?;
        if ev.quote.is_empty() {
            return Err(invalid("attest response: empty quote".into()));
        }
        if let Some(g) = resp.gpu_evidence.filter(|g| !g.is_empty()) {
            ev.gpu_evidence =
                Some(attest::b64_decode(&g).map_err(|e| invalid(format!("gpu_evidence: {e}")))?);
        }
        attest::check_quote_time(&resp.quote_time, attest::now_unix()).map_err(invalid)?;
        ev.quote_time = resp.quote_time;
        match resp.client_evidence.as_str() {
            "" | "none" => {}
            "required" => {
                ev.client_evidence_required = true;
                let cc = resp.client_context.ok_or_else(|| {
                    invalid("server requires client evidence without a client_context".into())
                })?;
                let cc = attest::b64_decode(&cc).map_err(invalid)?;
                let arr: [u8; CONTEXT_LEN] = cc
                    .try_into()
                    .map_err(|_| invalid(format!("client_context is not {CONTEXT_LEN} bytes")))?;
                ev.client_context = Some(arr);
            }
            other => {
                return Err(invalid(format!(
                    "attest response: unknown client_evidence {other:?}"
                )))
            }
        }
        let required = ev.client_evidence_required;
        let client_context = ev.client_context;
        self.evidence = Some(ev);
        if required {
            self.present(client_context.expect("client_context set with required"))?;
        }
        Ok(())
    }

    /// Answer a server that requires client evidence (mutual leg).
    fn present(&mut self, client_context: [u8; CONTEXT_LEN]) -> io::Result<()> {
        let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
        let source = self.client_evidence.as_ref().ok_or_else(|| {
            invalid(
                "server requires client evidence and ConnectOptions::client_evidence is not set"
                    .into(),
            )
        })?;
        let cert = self.presented_cert_der.as_ref().ok_or_else(|| {
            invalid(
                "server requires client evidence but no client certificate was presented".into(),
            )
        })?;
        let spki = spki_der_of(cert).map_err(invalid)?;
        let hctx = self.export_hctx(EXPORTER_LABEL_CLIENT, &client_context)?;
        let req = ClientEvidenceRequest {
            report_data: client_report_data(&spki, &client_context, &hctx, None),
            spki_der: spki,
            context: client_context,
            hctx,
        };
        let ce = source(&req).map_err(|e| invalid(format!("client evidence: {e}")))?;
        if ce.quote.is_empty() {
            return Err(invalid("client evidence source returned no quote".into()));
        }
        let msg = attest::PresentRequest {
            v: PROTOCOL_VERSION,
            mode: "present",
            context: attest::b64_encode(&client_context),
            tee: ce.tee,
            quote: attest::b64_encode(&ce.quote),
            gpu_evidence: ce.gpu_evidence.as_deref().map(attest::b64_encode),
            quote_time: ce.quote_time,
        };
        let body = serde_json::to_vec(&msg).map_err(|e| invalid(e.to_string()))?;
        let (status, resp_body) = self.attest_round_trip(&body)?;
        if self.framing == Framing::Raw {
            let ack: attest::Ack = serde_json::from_slice(&resp_body)
                .map_err(|e| invalid(format!("client evidence acknowledgement: {e}")))?;
            if ack.v != PROTOCOL_VERSION || ack.error.is_some() {
                return Err(invalid(format!(
                    "client evidence rejected: {}",
                    ack.error.unwrap_or_default()
                )));
            }
            return Ok(());
        }
        if status != 204 && status != 200 {
            return Err(invalid(format!(
                "client evidence rejected ({status}): {}",
                String::from_utf8_lossy(&resp_body).trim()
            )));
        }
        Ok(())
    }

    /// One attest message and its answer, on the configured framing.
    fn attest_round_trip(&mut self, body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        self.ensure_open()?;
        match self.framing {
            Framing::Raw => {
                attest::write_frame(&mut self.stream, body)?;
                let resp = attest::read_frame(&mut self.stream)?;
                Ok((200, resp))
            }
            Framing::Http => {
                self.send_http_request("POST", ATTEST_PATH, Some(body), None, None, false)?;
                self.recv_http_response()
            }
        }
    }

    /// The evidence obtained for this connection, `None` in
    /// [`AttestationMode::None`]. Verified only after
    /// [`RaTlsClient::verify_certificate`] returned without error.
    pub fn evidence(&self) -> Option<&Evidence> {
        self.evidence.as_ref()
    }

    /// The mode this connection was attested in.
    pub fn attestation_mode(&self) -> AttestationMode {
        self.mode
    }

    /// Close the connection: TLS close_notify, then the socket. Every later
    /// request fails with `NotConnected`.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.stream.conn.send_close_notify();
        let _ = self.stream.flush();
        let _ = self.stream.sock.shutdown(std::net::Shutdown::Both);
    }

    fn ensure_open(&self) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the connection is closed",
            ));
        }
        Ok(())
    }

    /// Repeat the evidence exchange with a fresh context and, when a policy
    /// was verified before, verify the new evidence against it. Long-lived
    /// connections call it every few minutes. A failure closes the
    /// connection, as in connect, so nothing more is sent over it: reconnect
    /// and verify again.
    pub fn reattest(&mut self) -> io::Result<()> {
        if self.mode == AttestationMode::None {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connection was opened with AttestationMode::None",
            ));
        }
        if self.framing == Framing::Raw {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "re-attestation is not possible on the raw binding; reconnect instead",
            ));
        }
        let result = self
            .attest(self.mode)
            .and_then(|()| match self.last_policy.clone() {
                Some(policy) => self
                    .verify_certificate_typed(&policy)
                    .map(|_| ())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message)),
                None => Ok(()),
            });
        if result.is_err() {
            self.close();
        }
        result
    }

    // -- inspection and verification ------------------------------------------

    /// Inspect the server's leaf certificate.
    pub fn inspect_certificate(&self) -> CertInfo {
        let mut info = match self.peer_certs.first() {
            Some(der) => inspect_der_certificate(der),
            None => CertInfo::empty(),
        };
        info.test_platform_accepted = self.test_platform_accepted;
        info
    }

    /// Verify the server's leaf certificate and the evidence obtained for this
    /// connection against a policy (see [`verify_evidence_typed`]). Call it
    /// before sending any application data. A connection opened in
    /// [`AttestationMode::None`] has no evidence and is refused.
    pub fn verify_certificate(&mut self, policy: &VerificationPolicy) -> Result<CertInfo, String> {
        self.verify_certificate_typed(policy).map_err(|e| e.message)
    }

    /// Typed variant of [`RaTlsClient::verify_certificate`]: returns a
    /// categorised [`VerifyError`] so a caller can tell a definite bad verdict
    /// from an unreachable attestation service and offer the right recovery.
    pub fn verify_certificate_typed(
        &mut self,
        policy: &VerificationPolicy,
    ) -> Result<CertInfo, VerifyError> {
        let der = self
            .peer_certs
            .first()
            .ok_or_else(|| VerifyError::new(VerifyErrorKind::Connection, "no peer certificate"))?;
        self.last_policy = Some(policy.clone());
        if self.mode == AttestationMode::None {
            return Err(VerifyError::new(
                VerifyErrorKind::Config,
                "the connection was opened with AttestationMode::None: there is no evidence to verify, so it is refused",
            ));
        }
        let ev = self.evidence.as_ref().ok_or_else(|| {
            VerifyError::new(
                VerifyErrorKind::QuoteInvalid,
                "no attestation evidence for this connection",
            )
        })?;
        let mut info = verify_evidence_typed(der, ev, policy)?;
        info.test_platform_accepted = self.test_platform_accepted;
        Ok(info)
    }

    /// Cheap, network-free check that the evidence of this connection binds
    /// the peer's leaf key: `report_data` recomputed from the leaf SPKI and
    /// the evidence must equal the quote's. Used on the data plane (every
    /// request) so the transport is never blind to a swapped certificate or a
    /// relayed quote. A connection opened with [`AttestationMode::None`] is a
    /// non-enclave peer (portal, IdP, a plain FIDO2 relying party) and passes:
    /// whether such a peer is acceptable is the caller's decision. There is no
    /// attestation-service call and no measurement pinning here; those belong
    /// to the verification gate.
    pub fn check_report_data_binding(&self) -> Result<(), VerifyError> {
        let der = self
            .peer_certs
            .first()
            .ok_or_else(|| VerifyError::new(VerifyErrorKind::Connection, "no peer certificate"))?;
        let bad = |m: String| VerifyError::new(VerifyErrorKind::QuoteInvalid, m);
        let info = inspect_der_certificate(der);
        if info.v1_leaf {
            return Err(bad(
                "v1 RA-TLS certificate (evidence inside the certificate)".into(),
            ));
        }
        let ev = match self.evidence.as_ref() {
            Some(ev) => ev,
            None => return Ok(()),
        };
        if ev.quote.starts_with(b"MOCK_QUOTE:") {
            return Err(bad("evidence is a MOCK quote".into()));
        }
        let spki = spki_der_of(der).map_err(bad)?;
        let expected = expected_report_data(&spki, ev).map_err(bad)?;
        let actual = quote_report_data(&ev.tee, &ev.quote).map_err(bad)?;
        if actual != expected.as_slice() {
            return Err(bad(
                "report_data does not bind this connection's leaf key".into()
            ));
        }
        Ok(())
    }

    // -- HTTP/1.1 protocol ---------------------------------------------------

    fn send_http_request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        auth_token: Option<&str>,
        extra_headers: Option<&[(String, String)]>,
        connection_close: bool,
    ) -> io::Result<()> {
        self.ensure_open()?;
        let mut header = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, path, self.host);
        if let Some(b) = body {
            if !b.is_empty() {
                header.push_str(&format!(
                    "Content-Length: {}\r\nContent-Type: application/json\r\n",
                    b.len()
                ));
            }
        }
        if let Some(token) = auth_token {
            header.push_str(&format!("Authorization: Bearer {}\r\n", token));
        }
        // Caller-supplied headers (e.g. X-Privasys-Voucher). Names and values are
        // sanitised to a single header line each so a value can never inject
        // additional CRLF-separated headers or a body.
        if let Some(headers) = extra_headers {
            for (name, value) in headers {
                let clean_name: String = name
                    .chars()
                    .filter(|c| *c != '\r' && *c != '\n' && *c != ':')
                    .collect();
                let clean_value: String =
                    value.chars().filter(|c| *c != '\r' && *c != '\n').collect();
                if !clean_name.is_empty() {
                    header.push_str(&format!("{}: {}\r\n", clean_name, clean_value));
                }
            }
        }
        if connection_close {
            header.push_str("Connection: close\r\n");
        }
        header.push_str("\r\n");
        self.stream.write_all(header.as_bytes())?;
        if let Some(b) = body {
            if !b.is_empty() {
                self.stream.write_all(b)?;
            }
        }
        self.stream.flush()
    }

    fn recv_http_response(&mut self) -> io::Result<(u16, Vec<u8>)> {
        read_http_response(&mut self.stream, ENCLAVE_RESPONSE_LIMITS)
    }

    /// GET /healthz — liveness probe (no auth).
    pub fn healthz(&mut self) -> io::Result<serde_json::Value> {
        self.send_http_request("GET", "/healthz", None, None, None, false)?;
        let (status, body) = self.recv_http_response()?;
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "healthz failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&body)
                ),
            ));
        }
        serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// GET /readyz — readiness probe (monitoring+ role).
    pub fn readyz(&mut self, auth_token: Option<&str>) -> io::Result<serde_json::Value> {
        self.send_http_request("GET", "/readyz", None, auth_token, None, false)?;
        let (status, body) = self.recv_http_response()?;
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "readyz failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&body)
                ),
            ));
        }
        serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// GET /status — enclave status (monitoring+ role).
    pub fn status(&mut self, auth_token: Option<&str>) -> io::Result<serde_json::Value> {
        self.send_http_request("GET", "/status", None, auth_token, None, false)?;
        let (status, body) = self.recv_http_response()?;
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "status failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&body)
                ),
            ));
        }
        serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// GET /metrics — Prometheus metrics (monitoring+ role).
    pub fn metrics(&mut self, auth_token: Option<&str>) -> io::Result<String> {
        self.send_http_request("GET", "/metrics", None, auth_token, None, false)?;
        let (status, body) = self.recv_http_response()?;
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "metrics failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&body)
                ),
            ));
        }
        String::from_utf8(body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// POST /data — send module command, return response body.
    pub fn send_data(&mut self, data: &[u8], auth_token: Option<&str>) -> io::Result<Vec<u8>> {
        self.send_http_request("POST", "/data", Some(data), auth_token, None, false)?;
        let (status, body) = self.recv_http_response()?;
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "send_data failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&body)
                ),
            ));
        }
        Ok(body)
    }

    /// PUT /attestation-servers — set attestation server list.
    pub fn set_attestation_servers(
        &mut self,
        servers: &[&str],
        auth_token: Option<&str>,
    ) -> io::Result<serde_json::Value> {
        let payload = serde_json::json!({ "servers": servers });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.send_http_request(
            "PUT",
            "/attestation-servers",
            Some(&body),
            auth_token,
            None,
            false,
        )?;
        let (status, resp) = self.recv_http_response()?;
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "set_attestation_servers failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&resp)
                ),
            ));
        }
        serde_json::from_slice(&resp).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// POST /shutdown — request graceful shutdown.
    pub fn shutdown(&mut self, auth_token: Option<&str>) -> io::Result<()> {
        self.send_http_request("POST", "/shutdown", None, auth_token, None, true)?;
        let (status, body) = self.recv_http_response()?;
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "shutdown failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&body)
                ),
            ));
        }
        Ok(())
    }

    /// Generic HTTP request with an arbitrary method (GET, POST, PUT,
    /// DELETE, …) to an arbitrary path over the RA-TLS connection. A
    /// `None` body sends no body (correct for GET/DELETE); a `Some`
    /// body is sent with `Content-Type: application/json`. Returns
    /// (status_code, response_body).
    pub fn http_request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        auth_token: Option<&str>,
        extra_headers: Option<&[(String, String)]>,
    ) -> io::Result<(u16, Vec<u8>)> {
        self.send_http_request(method, path, body, auth_token, extra_headers, true)?;
        self.recv_http_response()
    }

    /// Generic HTTP POST to an arbitrary path over the RA-TLS connection.
    /// Returns (status_code, response_body). Thin wrapper over
    /// `http_request` kept for existing callers.
    pub fn http_post(
        &mut self,
        path: &str,
        body: &[u8],
        auth_token: Option<&str>,
        extra_headers: Option<&[(String, String)]>,
    ) -> io::Result<(u16, Vec<u8>)> {
        self.http_request("POST", path, Some(body), auth_token, extra_headers)
    }
}

// ---------------------------------------------------------------------------
//  Pretty-print
// ---------------------------------------------------------------------------

pub fn print_cert_info(info: &CertInfo) {
    println!("  Subject      : {}", info.subject);
    println!("  Issuer       : {}", info.issuer);
    println!("  Serial       : {}", info.serial);
    println!("  Not Before   : {}", info.not_before);
    println!("  Not After    : {}", info.not_after);
    println!("  Sig Algo     : {}", info.sig_algo);

    if let Some(ref q) = info.quote {
        println!();
        println!("  ** RA-TLS Extension found! **");
        println!("    OID       : {}  ({})", q.oid, q.label);
        println!("    Critical  : {}", q.critical);
        println!("    Size      : {} bytes", q.raw.len());
        if q.is_mock {
            println!("    ** MOCK QUOTE **");
        }
        if let Some(v) = q.version {
            println!("    Version   : {}", v);
        }
        if let Some(ref rd) = q.report_data {
            println!("    ReportData: {}", hex::encode(rd));
        }

        // Display measurement registers from raw quote
        if q.oid == OID_SGX_QUOTE {
            let format = detect_sgx_format(&q.raw);
            let (mr_enclave_range, mr_signer_range, _, min_sz) = sgx_offsets(format);
            if q.raw.len() >= min_sz {
                println!("    Format    : {:?}", format);
                println!("    MRENCLAVE : {}", hex::encode(&q.raw[mr_enclave_range]));
                println!("    MRSIGNER  : {}", hex::encode(&q.raw[mr_signer_range]));
            }
        } else if q.oid == OID_TDX_QUOTE && q.raw.len() >= tdx_quote::MIN_SIZE {
            println!("    MRTD      : {}", hex::encode(&q.raw[tdx_quote::MRTD]));
        }

        let preview_len = q.raw.len().min(32);
        println!("    Preview   : {}...", hex::encode(&q.raw[..preview_len]));
    } else {
        println!();
        println!("  No RA-TLS extension found.");
    }

    if !info.custom_oids.is_empty() {
        println!();
        println!("  ** Privasys Configuration OIDs **");
        for ext in &info.custom_oids {
            println!(
                "    {} ({}): {}",
                ext.label,
                ext.oid,
                hex::encode(&ext.value)
            );
        }
    }

    if let Some(ref qv) = info.quote_verification {
        println!();
        println!("  ** Quote Verification **");
        println!("    Status    : {}", qv.status);
        if let Some(ref d) = qv.tcb_date {
            println!("    TCB Date  : {}", d);
        }
        if !qv.advisory_ids.is_empty() {
            println!("    Advisories: {}", qv.advisory_ids.join(", "));
        }
    }
}

// ---------------------------------------------------------------------------
//  Attested cross-enclave dependencies
// ---------------------------------------------------------------------------
//
// A workload that depends on other enclaves (for example a service that calls a
// confidential-inference enclave) is pinned to a fixed set of dependency
// identities. The runtime carries that set in the certificate extension
// `OID_ATTESTED_DEPENDENCY_SET` (65230.6.1) and refuses, fail-closed, to complete
// an RA-TLS handshake with a peer that does not match the pinned identity for the
// dependency being dialled. The extension is written by the trusted runtime, so
// the advertised set and the enforced set are one object.
//
// A dependency identity is the SAME tuple used to verify any app — measurement
// registers plus required OID values. Verification therefore reuses the ordinary
// certificate matcher (`super::verify_measurements` / `super::verify_expected_oids`),
// not a parallel one.
//
// Depth soundness comes from the identity fold: a dependency entry commits to the
// dependency's OWN dependency set via `folded_identity`, so a change deep in the
// tree changes the identity a dependent is pinned to. Enforcement stays a single
// direct-edge check at every hop; the recursion lives in the pinned identity, not
// in the verifier. See [`fold_identity`].
//
// This is a byte-for-byte cross-language wire contract: the canonical encoding and
// the fold preimage are reproduced identically in the Go/Python/TypeScript/C#
// SDKs, so an OID value or a folded identity produced by one SDK verifies in any
// other.
pub mod dependencies {
    use super::{digest, CertInfo, ExpectedOid, TeeType, VerificationPolicy, OID_WORKLOAD_APP_ID};

    /// Separates the fold preimage from any other SHA-256 use.
    const DOMAIN_FOLD_IDENTITY: &str = "privasys-app-identity-v1";

    /// A TDX measurement triple (all lowercase hex).
    #[derive(Debug, Clone)]
    pub struct DepTdxMeasurement {
        pub mrtd: String,
        pub rtmr1: String,
        pub rtmr2: String,
    }

    /// One allowed measurement for a dependency, mirroring the vault's
    /// `Measurement` enum. Exactly one of SGX / TDX applies.
    #[derive(Debug, Clone)]
    pub enum DepMeasurement {
        /// A lowercase-hex MRENCLAVE (SGX enclaves).
        Sgx(String),
        /// An MRTD+RTMR triple (TDX VMs).
        Tdx(DepTdxMeasurement),
    }

    impl DepMeasurement {
        /// Stable string form used for sorting and for the fold preimage.
        /// Identical across SDKs.
        pub fn canonical(&self) -> String {
            match self {
                DepMeasurement::Tdx(t) => format!(
                    "tdx:{}:{}:{}",
                    t.mrtd.to_lowercase(),
                    t.rtmr1.to_lowercase(),
                    t.rtmr2.to_lowercase()
                ),
                DepMeasurement::Sgx(s) => format!("sgx:{}", s.to_lowercase()),
            }
        }
    }

    /// Pins one DIRECT dependency: the identity a dependent enclave is allowed to
    /// talk to for that dependency app.
    #[derive(Debug, Clone)]
    pub struct DependencyEntry {
        /// Management app-id of the dependency (matches the peer's
        /// `OID_WORKLOAD_APP_ID` value). Selects which entry applies to the peer
        /// being dialled, and the key the wallet caches an approval under.
        pub app_id: String,
        /// Any-of set of allowed measurement registers. A peer matches when it
        /// satisfies at least one.
        pub measurements: Vec<DepMeasurement>,
        /// OID values the peer's certificate must carry verbatim (typically code
        /// hash 65230.3.2 and app-id 65230.3.6).
        pub required_oids: Vec<ExpectedOid>,
        /// Lowercase-hex commitment to THIS dependency's own transitive
        /// dependency subtree (its [`fold_identity`] output). Empty for a leaf
        /// dependency. Because a parent folds this value in, a change anywhere in
        /// the subtree changes the parent's pinned identity.
        pub folded_identity: String,
    }

    /// A workload's ordered set of direct attested dependencies.
    #[derive(Debug, Clone, Default)]
    pub struct DependencySet {
        pub entries: Vec<DependencyEntry>,
    }

    // -- canonical, length-prefixed byte grammar (big-endian u32 lengths) -------

    fn w_u32(buf: &mut Vec<u8>, n: usize) {
        buf.extend_from_slice(&(n as u32).to_be_bytes());
    }

    fn w_bytes(buf: &mut Vec<u8>, b: &[u8]) {
        w_u32(buf, b.len());
        buf.extend_from_slice(b);
    }

    fn w_str(buf: &mut Vec<u8>, s: &str) {
        w_bytes(buf, s.as_bytes());
    }

    /// Append the normalised canonical bytes of `set` to `buf`. Normalisation
    /// sorts entries by app-id, each entry's measurements by canonical form, and
    /// required OIDs by (oid, value), so the output is independent of declaration
    /// order.
    fn write_canonical(set: &DependencySet, buf: &mut Vec<u8>) {
        let mut entries = set.entries.clone();
        for e in entries.iter_mut() {
            e.measurements
                .sort_by(|a, b| a.canonical().cmp(&b.canonical()));
            e.required_oids.sort_by(|a, b| {
                a.oid
                    .cmp(&b.oid)
                    .then_with(|| a.expected_value.cmp(&b.expected_value))
            });
        }
        entries.sort_by(|a, b| a.app_id.cmp(&b.app_id));

        w_u32(buf, entries.len());
        for e in &entries {
            w_str(buf, &e.app_id);
            w_u32(buf, e.measurements.len());
            for m in &e.measurements {
                w_str(buf, &m.canonical());
            }
            w_u32(buf, e.required_oids.len());
            for o in &e.required_oids {
                w_str(buf, &o.oid);
                w_bytes(buf, &o.expected_value);
            }
            w_str(buf, &e.folded_identity.to_lowercase());
        }
    }

    /// The canonical byte encoding placed in the `OID_ATTESTED_DEPENDENCY_SET`
    /// certificate extension. Deterministic: the same logical set always encodes
    /// to the same bytes regardless of declaration order.
    pub fn encode_dependency_set(set: &DependencySet) -> Vec<u8> {
        let mut buf = Vec::new();
        write_canonical(set, &mut buf);
        buf
    }

    fn r_u32(b: &[u8], off: &mut usize) -> Result<u32, String> {
        if *off + 4 > b.len() {
            return Err("dependency-set encoding truncated".to_string());
        }
        let v = u32::from_be_bytes([b[*off], b[*off + 1], b[*off + 2], b[*off + 3]]);
        *off += 4;
        Ok(v)
    }

    fn r_bytes(b: &[u8], off: &mut usize) -> Result<Vec<u8>, String> {
        let n = r_u32(b, off)? as usize;
        if *off + n > b.len() {
            return Err("dependency-set encoding truncated".to_string());
        }
        let out = b[*off..*off + n].to_vec();
        *off += n;
        Ok(out)
    }

    fn r_str(b: &[u8], off: &mut usize) -> Result<String, String> {
        let bytes = r_bytes(b, off)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Parse the canonical encoding. Measurement and OID-value details collapse to
    /// their canonical string forms; intended for inspection and round-trip checks,
    /// not for reconstructing typed measurements (verification uses the encoded
    /// bytes and the live certificate).
    pub fn decode_dependency_set(b: &[u8]) -> Result<DependencySet, String> {
        let mut off = 0usize;
        let n = r_u32(b, &mut off)?;
        let mut set = DependencySet {
            entries: Vec::with_capacity(n as usize),
        };
        for _ in 0..n {
            let app_id = r_str(b, &mut off)?;
            let mc = r_u32(b, &mut off)?;
            let mut measurements = Vec::with_capacity(mc as usize);
            for _ in 0..mc {
                let s = r_str(b, &mut off)?;
                measurements.push(decode_canonical_measurement(&s));
            }
            let oc = r_u32(b, &mut off)?;
            let mut required_oids = Vec::with_capacity(oc as usize);
            for _ in 0..oc {
                let oid = r_str(b, &mut off)?;
                let value = r_bytes(b, &mut off)?;
                required_oids.push(ExpectedOid {
                    oid,
                    expected_value: value,
                });
            }
            let folded_identity = r_str(b, &mut off)?;
            set.entries.push(DependencyEntry {
                app_id,
                measurements,
                required_oids,
                folded_identity,
            });
        }
        if off != b.len() {
            return Err("trailing bytes in dependency-set encoding".to_string());
        }
        Ok(set)
    }

    fn decode_canonical_measurement(s: &str) -> DepMeasurement {
        if let Some(rest) = s.strip_prefix("tdx:") {
            let parts: Vec<&str> = rest.split(':').collect();
            DepMeasurement::Tdx(DepTdxMeasurement {
                mrtd: parts.first().copied().unwrap_or("").to_string(),
                rtmr1: parts.get(1).copied().unwrap_or("").to_string(),
                rtmr2: parts.get(2).copied().unwrap_or("").to_string(),
            })
        } else {
            DepMeasurement::Sgx(s.strip_prefix("sgx:").unwrap_or(s).to_string())
        }
    }

    /// Compute a workload's folded identity:
    ///
    /// ```text
    /// identity(X) = SHA-256( domain || measurements(X) || requiredOids(X) || encode(deps(X)) )
    /// ```
    ///
    /// Because `deps(X)` carries each direct dependency's own `folded_identity`,
    /// the result transitively commits to the entire dependency subtree while every
    /// hop verifies only its direct edges. A dependent pins X by this value, so any
    /// change beneath X changes what the dependent accepts and forces re-approval.
    ///
    /// `own_measurements` are the workload's own measurement registers (canonical
    /// form, e.g. [`DepMeasurement::canonical`]); `own_required_oids` are its own
    /// pinned OID values.
    pub fn fold_identity(
        own_measurements: &[String],
        own_required_oids: &[ExpectedOid],
        deps: &DependencySet,
    ) -> [u8; 32] {
        let mut buf = Vec::new();
        w_str(&mut buf, DOMAIN_FOLD_IDENTITY);

        let mut ms: Vec<String> = own_measurements.iter().map(|m| m.to_lowercase()).collect();
        ms.sort();
        w_u32(&mut buf, ms.len());
        for m in &ms {
            w_str(&mut buf, m);
        }

        let mut os: Vec<ExpectedOid> = own_required_oids.to_vec();
        os.sort_by(|a, b| {
            a.oid
                .cmp(&b.oid)
                .then_with(|| a.expected_value.cmp(&b.expected_value))
        });
        w_u32(&mut buf, os.len());
        for o in &os {
            w_str(&mut buf, &o.oid);
            w_bytes(&mut buf, &o.expected_value);
        }

        write_canonical(deps, &mut buf);

        let d = digest::digest(&digest::SHA256, &buf);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    /// [`fold_identity`] as lowercase hex, the form stored in
    /// [`DependencyEntry::folded_identity`].
    pub fn fold_identity_hex(
        own_measurements: &[String],
        own_required_oids: &[ExpectedOid],
        deps: &DependencySet,
    ) -> String {
        hex::encode(fold_identity(own_measurements, own_required_oids, deps))
    }

    /// Build a single-measurement [`VerificationPolicy`] so [`match_dependency`]
    /// can reuse [`super::verify_measurements`] for each allowed measurement.
    fn measurement_policy(tee: TeeType, m: &DepMeasurement) -> Result<VerificationPolicy, String> {
        let mut pol = VerificationPolicy {
            tee,
            mr_enclave: None,
            mr_signer: None,
            mr_td: None,
            measurement: None,
            host_data: None,
            expected_oids: Vec::new(),
            quote_verification: crate::QuoteVerification::default(),
            allow_debug_images: false,
            allowed_platform_ids: Vec::new(),
        };
        match tee {
            TeeType::Sgx => {
                let sgx = match m {
                    DepMeasurement::Sgx(s) => s.as_str(),
                    // TEE says SGX but the measurement is TDX: no MRENCLAVE to pin.
                    DepMeasurement::Tdx(_) => "",
                };
                let b = hex::decode(sgx).map_err(|_| format!("invalid SGX MRENCLAVE {:?}", sgx))?;
                if b.len() != 32 {
                    return Err(format!("invalid SGX MRENCLAVE {:?}", sgx));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                pol.mr_enclave = Some(arr);
            }
            TeeType::Tdx => {
                let t = match m {
                    DepMeasurement::Tdx(t) => t,
                    DepMeasurement::Sgx(_) => {
                        return Err("TDX measurement missing MRTD triple".to_string())
                    }
                };
                let b =
                    hex::decode(&t.mrtd).map_err(|_| format!("invalid TDX MRTD {:?}", t.mrtd))?;
                if b.len() != 48 {
                    return Err(format!("invalid TDX MRTD {:?}", t.mrtd));
                }
                let mut arr = [0u8; 48];
                arr.copy_from_slice(&b);
                pol.mr_td = Some(arr);
            }
            _ => return Err("unsupported TEE type for dependency measurement".to_string()),
        }
        Ok(pol)
    }

    /// Whether a peer certificate satisfies a single dependency entry: its
    /// measurement registers match at least one allowed measurement AND every
    /// required OID is present verbatim. Returns `Ok(())` on a match and a
    /// descriptive error otherwise. Fail-closed — this is the check the dialling
    /// runtime runs before sending any application data to a dependency.
    ///
    /// Reuses the ordinary certificate matcher rather than a parallel verifier, so
    /// a dependency is verified exactly as any app.
    pub fn match_dependency(
        peer: &CertInfo,
        tee: TeeType,
        entry: &DependencyEntry,
    ) -> Result<(), String> {
        let quote = match &peer.quote {
            Some(q) if !q.raw.is_empty() => q,
            _ => {
                return Err(format!(
                    "dependency {}: peer certificate carries no quote (fail closed)",
                    entry.app_id
                ))
            }
        };
        if entry.measurements.is_empty() {
            return Err(format!(
                "dependency {}: entry pins no measurement (fail closed)",
                entry.app_id
            ));
        }

        let mut matched = false;
        let mut last_err = String::new();
        for m in &entry.measurements {
            match measurement_policy(tee, m) {
                Err(e) => {
                    last_err = e;
                    continue;
                }
                Ok(pol) => match super::verify_measurements(&quote.raw, &pol) {
                    Ok(()) => {
                        matched = true;
                        break;
                    }
                    Err(e) => last_err = e,
                },
            }
        }
        if !matched {
            return Err(format!(
                "dependency {}: peer matches no pinned measurement (fail closed): {}",
                entry.app_id, last_err
            ));
        }
        super::refuse_debug(tee, &quote.raw)
            .map_err(|e| format!("dependency {}: {e}", entry.app_id))?;

        super::verify_expected_oids(&peer.custom_oids, &entry.required_oids)
            .map_err(|e| format!("dependency {}: {}", entry.app_id, e))?;
        Ok(())
    }

    /// The peer's management app-id (`OID_WORKLOAD_APP_ID`) or "" when absent. A
    /// dependent uses it to select which dependency entry applies to a peer.
    pub fn app_id_from_cert(peer: &CertInfo) -> String {
        for o in &peer.custom_oids {
            if o.oid == OID_WORKLOAD_APP_ID {
                return String::from_utf8_lossy(&o.value).into_owned();
            }
        }
        String::new()
    }

    /// Enforce the whole set: select the entry whose `app_id` matches the peer's
    /// app-id (`OID_WORKLOAD_APP_ID`) and require the peer to match it. A peer whose
    /// app-id is not a declared dependency is rejected — a dependent talks only to
    /// enclaves it has pinned. This is the top-level fail-closed gate.
    pub fn verify_peer_is_dependency(
        peer: &CertInfo,
        tee: TeeType,
        set: &DependencySet,
    ) -> Result<(), String> {
        let app_id = app_id_from_cert(peer);
        if app_id.is_empty() {
            return Err(format!(
                "peer certificate carries no app-id (OID {}); cannot match a declared dependency (fail closed)",
                OID_WORKLOAD_APP_ID
            ));
        }
        for e in &set.entries {
            if e.app_id == app_id {
                return match_dependency(peer, tee, e);
            }
        }
        Err(format!(
            "peer app-id {} is not a declared dependency (fail closed)",
            app_id
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{sgx_report, OidExtension, QuoteInfo, OID_SGX_QUOTE, OID_WORKLOAD_CODE_HASH};

        /// Build a `CertInfo` whose quote is a raw SGX report carrying `mrenclave`,
        /// plus the given custom OID extensions. Mirrors a real dependency peer.
        fn sgx_peer(mrenclave: &[u8], oids: Vec<OidExtension>) -> CertInfo {
            let mut raw = vec![0u8; sgx_report::SIZE];
            raw[sgx_report::MRENCLAVE].copy_from_slice(mrenclave);
            CertInfo {
                subject: String::new(),
                issuer: String::new(),
                serial: String::new(),
                not_before: String::new(),
                not_after: String::new(),
                sig_algo: String::new(),
                quote: Some(QuoteInfo {
                    oid: OID_SGX_QUOTE.to_string(),
                    label: String::new(),
                    critical: false,
                    raw,
                    is_mock: false,
                    version: None,
                    report_data: None,
                }),
                custom_oids: oids,
                ..CertInfo::empty()
            }
        }

        fn mre(b: u8) -> Vec<u8> {
            vec![b; 32]
        }

        fn oid(o: &str, v: &[u8]) -> ExpectedOid {
            ExpectedOid {
                oid: o.to_string(),
                expected_value: v.to_vec(),
            }
        }

        fn ext(o: &str, v: &[u8]) -> OidExtension {
            OidExtension {
                oid: o.to_string(),
                label: String::new(),
                value: v.to_vec(),
            }
        }

        #[test]
        fn encode_dependency_set_deterministic() {
            // Same logical content, different declaration order (entries,
            // measurements, and required OIDs all shuffled) must encode equal.
            let a = DependencySet {
                entries: vec![
                    DependencyEntry {
                        app_id: "bbb".into(),
                        measurements: vec![
                            DepMeasurement::Sgx("22".into()),
                            DepMeasurement::Sgx("11".into()),
                        ],
                        required_oids: vec![
                            oid(OID_WORKLOAD_APP_ID, b"bbb"),
                            oid(OID_WORKLOAD_CODE_HASH, b"hashB"),
                        ],
                        folded_identity: String::new(),
                    },
                    DependencyEntry {
                        app_id: "aaa".into(),
                        measurements: vec![DepMeasurement::Sgx("33".into())],
                        required_oids: vec![oid(OID_WORKLOAD_CODE_HASH, b"hashA")],
                        folded_identity: String::new(),
                    },
                ],
            };
            let b = DependencySet {
                entries: vec![
                    DependencyEntry {
                        app_id: "aaa".into(),
                        measurements: vec![DepMeasurement::Sgx("33".into())],
                        required_oids: vec![oid(OID_WORKLOAD_CODE_HASH, b"hashA")],
                        folded_identity: String::new(),
                    },
                    DependencyEntry {
                        app_id: "bbb".into(),
                        measurements: vec![
                            DepMeasurement::Sgx("11".into()),
                            DepMeasurement::Sgx("22".into()),
                        ],
                        required_oids: vec![
                            oid(OID_WORKLOAD_CODE_HASH, b"hashB"),
                            oid(OID_WORKLOAD_APP_ID, b"bbb"),
                        ],
                        folded_identity: String::new(),
                    },
                ],
            };
            assert_eq!(
                encode_dependency_set(&a),
                encode_dependency_set(&b),
                "encoding is not order-independent"
            );
        }

        #[test]
        fn dependency_set_round_trip() {
            let set = DependencySet {
                entries: vec![DependencyEntry {
                    app_id: "confidential-ai".into(),
                    measurements: vec![
                        DepMeasurement::Sgx("abcd".into()),
                        DepMeasurement::Tdx(DepTdxMeasurement {
                            mrtd: "aa".into(),
                            rtmr1: "bb".into(),
                            rtmr2: "cc".into(),
                        }),
                    ],
                    required_oids: vec![oid(OID_WORKLOAD_CODE_HASH, &[0xde, 0xad])],
                    folded_identity: "00ff".into(),
                }],
            };
            let dec = decode_dependency_set(&encode_dependency_set(&set)).expect("decode");
            assert_eq!(
                encode_dependency_set(&dec),
                encode_dependency_set(&set),
                "round-trip changed the canonical encoding"
            );
        }

        #[test]
        fn decode_rejects_truncated() {
            let enc = encode_dependency_set(&DependencySet {
                entries: vec![DependencyEntry {
                    app_id: "x".into(),
                    measurements: vec![DepMeasurement::Sgx("11".into())],
                    required_oids: vec![],
                    folded_identity: String::new(),
                }],
            });
            assert!(
                decode_dependency_set(&enc[..enc.len() - 1]).is_err(),
                "expected error on truncated encoding"
            );
        }

        #[test]
        fn fold_identity_ripples_on_nested_change() {
            // A depends on B. B's own subtree changes (its folded_identity moves).
            // A's folded identity MUST change even though A's own code/measurement
            // did not — the depth-soundness property.
            let own = vec![format!("sgx:{}", hex::encode(mre(0xA1)))];
            let own_oids = vec![oid(OID_WORKLOAD_CODE_HASH, b"A-code")];

            let dep_b = |folded: &str| DependencySet {
                entries: vec![DependencyEntry {
                    app_id: "B".into(),
                    measurements: vec![DepMeasurement::Sgx(hex::encode(mre(0xB2)))],
                    required_oids: vec![oid(OID_WORKLOAD_APP_ID, b"B")],
                    folded_identity: folded.to_string(),
                }],
            };

            let id1 = fold_identity_hex(&own, &own_oids, &dep_b("1111"));
            let id2 = fold_identity_hex(&own, &own_oids, &dep_b("2222"));
            assert_ne!(
                id1, id2,
                "folded identity did not ripple when a nested dependency changed"
            );

            assert_eq!(
                fold_identity_hex(&own, &own_oids, &dep_b("1111")),
                id1,
                "folded identity is not stable for identical inputs"
            );
        }

        #[test]
        fn match_dependency_accepts_pinned_peer() {
            let mre_b = mre(0xB2);
            let peer = sgx_peer(
                &mre_b,
                vec![
                    ext(OID_WORKLOAD_APP_ID, b"B"),
                    ext(OID_WORKLOAD_CODE_HASH, b"B-code"),
                ],
            );
            let entry = DependencyEntry {
                app_id: "B".into(),
                measurements: vec![DepMeasurement::Sgx(hex::encode(&mre_b))],
                required_oids: vec![oid(OID_WORKLOAD_CODE_HASH, b"B-code")],
                folded_identity: String::new(),
            };
            match_dependency(&peer, TeeType::Sgx, &entry).expect("expected match");
        }

        #[test]
        fn match_dependency_fails_closed_on_measurement_mismatch() {
            // Rogue measurement.
            let peer = sgx_peer(&mre(0xEE), vec![ext(OID_WORKLOAD_CODE_HASH, b"B-code")]);
            let entry = DependencyEntry {
                app_id: "B".into(),
                measurements: vec![DepMeasurement::Sgx(hex::encode(mre(0xB2)))],
                required_oids: vec![oid(OID_WORKLOAD_CODE_HASH, b"B-code")],
                folded_identity: String::new(),
            };
            assert!(
                match_dependency(&peer, TeeType::Sgx, &entry).is_err(),
                "expected fail-closed on measurement mismatch"
            );
        }

        #[test]
        fn match_dependency_fails_closed_on_missing_oid() {
            let mre_b = mre(0xB2);
            // Code hash absent.
            let peer = sgx_peer(&mre_b, vec![ext(OID_WORKLOAD_APP_ID, b"B")]);
            let entry = DependencyEntry {
                app_id: "B".into(),
                measurements: vec![DepMeasurement::Sgx(hex::encode(&mre_b))],
                required_oids: vec![oid(OID_WORKLOAD_CODE_HASH, b"B-code")],
                folded_identity: String::new(),
            };
            assert!(
                match_dependency(&peer, TeeType::Sgx, &entry).is_err(),
                "expected fail-closed on missing required OID"
            );
        }

        #[test]
        fn match_dependency_fails_closed_without_quote() {
            let peer = CertInfo {
                subject: String::new(),
                issuer: String::new(),
                serial: String::new(),
                not_before: String::new(),
                not_after: String::new(),
                sig_algo: String::new(),
                quote: None,
                custom_oids: vec![ext(OID_WORKLOAD_CODE_HASH, b"B-code")],
                ..CertInfo::empty()
            };
            let entry = DependencyEntry {
                app_id: "B".into(),
                measurements: vec![DepMeasurement::Sgx(hex::encode(mre(0xB2)))],
                required_oids: vec![],
                folded_identity: String::new(),
            };
            assert!(
                match_dependency(&peer, TeeType::Sgx, &entry).is_err(),
                "expected fail-closed when peer carries no quote"
            );
        }

        #[test]
        fn verify_peer_is_dependency_accepts_and_rejects() {
            let mre_b = mre(0xB2);
            let set = DependencySet {
                entries: vec![DependencyEntry {
                    app_id: "B".into(),
                    measurements: vec![DepMeasurement::Sgx(hex::encode(&mre_b))],
                    required_oids: vec![oid(OID_WORKLOAD_CODE_HASH, b"B-code")],
                    folded_identity: String::new(),
                }],
            };

            let good = sgx_peer(
                &mre_b,
                vec![
                    ext(OID_WORKLOAD_APP_ID, b"B"),
                    ext(OID_WORKLOAD_CODE_HASH, b"B-code"),
                ],
            );
            verify_peer_is_dependency(&good, TeeType::Sgx, &set)
                .expect("expected declared dependency to verify");

            // A genuine enclave with a valid quote but an app-id we never pinned.
            let rogue = sgx_peer(&mre(0xCC), vec![ext(OID_WORKLOAD_APP_ID, b"C")]);
            assert!(
                verify_peer_is_dependency(&rogue, TeeType::Sgx, &set).is_err(),
                "expected fail-closed for an undeclared dependency app-id"
            );

            // No app-id at all.
            let anon = sgx_peer(&mre_b, vec![]);
            assert!(
                verify_peer_is_dependency(&anon, TeeType::Sgx, &set).is_err(),
                "expected fail-closed when peer has no app-id"
            );

            // The pinned build, launched in debug mode.
            let mut debug = good.clone();
            let q = debug.quote.as_mut().unwrap();
            q.raw[sgx_report::ATTRIBUTES_FLAGS.start] |= 0x02;
            let e = verify_peer_is_dependency(&debug, TeeType::Sgx, &set).unwrap_err();
            assert!(e.contains("debug SGX enclave"), "{e}");
        }
    }
}

#[cfg(test)]
mod attestation_server_transport {
    //! The attestation server's verdict comes over TLS 1.3 from the
    //! configured host alone: a redirect is an answer, never followed, and a
    //! certificate that does not chain to the roots is no answer at all.
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const INT: &str = include_str!("../tests/certs/test-intermediate.pem");
    const LEAF: &str = include_str!("../tests/certs/test-leaf.pem");
    const KEY: &str = include_str!("../tests/certs/test-leaf-key.pem");
    const OK_ANSWER: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"OK\"}";

    /// The test chain's intermediate as the only root.
    fn test_roots() -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut INT.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        roots
    }

    /// A TLS 1.3 server on 127.0.0.1 with the test chain, answering every
    /// request with `answer`. Counts the requests it read.
    fn serve(answer: String) -> (u16, Arc<AtomicUsize>) {
        serve_paced(answer, None)
    }

    /// As `serve`, sending the answer one byte every `pace` when given.
    fn serve_paced(answer: String, pace: Option<std::time::Duration>) -> (u16, Arc<AtomicUsize>) {
        let (port, hits, _) = serve_full(answer, pace);
        (port, hits)
    }

    /// As `serve_paced`, also keeping each request's Authorization header
    /// ("" when none).
    #[allow(clippy::type_complexity)]
    fn serve_full(
        answer: String,
        pace: Option<std::time::Duration>,
    ) -> (u16, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<String>>>) {
        let auths = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = auths.clone();
        let certs = rustls_pemfile::certs(&mut format!("{LEAF}{INT}").as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut KEY.as_bytes())
            .unwrap()
            .unwrap();
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(sock) = sock else { continue };
                let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, sock);
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let complete = loop {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break false,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                    if let Some(end) = find_header_end(&req) {
                        let head = String::from_utf8_lossy(&req[..end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if req.len() >= end + 4 + len {
                            break true;
                        }
                    }
                };
                if !complete {
                    continue;
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let end = find_header_end(&req).unwrap_or(req.len());
                let head = String::from_utf8_lossy(&req[..end]).to_string();
                kept.lock().unwrap().push(
                    head.lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                                .map(|(_, v)| v.trim().to_string())
                        })
                        .unwrap_or_default(),
                );
                match pace {
                    None => {
                        let _ = tls.write_all(answer.as_bytes());
                    }
                    Some(pace) => {
                        for b in answer.as_bytes() {
                            if tls.write_all(&[*b]).and_then(|_| tls.flush()).is_err() {
                                break;
                            }
                            std::thread::sleep(pace);
                        }
                    }
                }
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        (port, hits, auths)
    }

    // ---- the rules (quote_verification.rs) ----

    fn url(port: u16) -> String {
        format!("https://127.0.0.1:{port}/verify")
    }

    fn server(port: u16, token: Option<&str>) -> AttestationServer {
        AttestationServer {
            url: url(port),
            token: token.map(|t| Arc::new(StaticToken(t.into())) as Arc<dyn TokenSource>),
            timeout_secs: 5,
        }
    }

    fn all(qv: &QuoteVerification) -> Result<Vec<ServerVerdict>, VerifyError> {
        quote_verification::verify_all(qv, b"quote", None, &[], "tdx", &test_roots())
    }

    #[test]
    fn no_server_is_refused() {
        let (port, hits) = serve(OK_ANSWER.to_string());
        let err = all(&QuoteVerification::default()).unwrap_err();
        assert!(
            err.message.contains("no attestation server"),
            "{}",
            err.message
        );
        let mut extras_only = QuoteVerification::default();
        extras_only.extra.push(server(port, None));
        assert!(all(&extras_only).is_err(), "extras without a base verified");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a server was asked");
    }

    #[test]
    fn every_server_is_asked_and_must_confirm() {
        let (a, ha) = serve(OK_ANSWER.to_string());
        let (b, hb) = serve(OK_ANSWER.to_string());
        let mut qv = QuoteVerification::new(vec![server(a, None)]);
        qv.add_extra(server(b, None));
        assert_eq!(all(&qv).unwrap().len(), 2);
        assert_eq!(
            (ha.load(Ordering::SeqCst), hb.load(Ordering::SeqCst)),
            (1, 1)
        );
        for bad in [
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nnot json".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n{\"status\":\"Revoked\"}".to_string(),
        ] {
            let (c, _) = serve(bad.clone());
            let mut qv = QuoteVerification::new(vec![server(a, None)]);
            qv.add_extra(server(c, None));
            assert!(all(&qv).is_err(), "one server answering {bad:?} verified");
        }
        // Nothing listens on port 1.
        let mut qv = QuoteVerification::new(vec![server(a, None)]);
        qv.add_extra(server(1, None));
        assert!(all(&qv).is_err(), "an unreachable server verified");
    }

    /// An SGX DCAP v3 quote shape: version 3, TEE type 0, MRENCLAVE 0x11..,
    /// report_data 0x22.. (no real signature: the test server judges it).
    fn sgx_quote() -> Vec<u8> {
        let mut q = vec![0u8; 1024];
        q[0] = 3;
        q[sgx_quote::MRENCLAVE].fill(0x11);
        q[sgx_quote::REPORT_DATA].fill(0x22);
        q
    }

    fn quote_policy(qv: QuoteVerification, mr_enclave: Option<[u8; 32]>) -> VerificationPolicy {
        VerificationPolicy {
            tee: TeeType::Sgx,
            mr_enclave,
            mr_signer: None,
            mr_td: None,
            measurement: None,
            host_data: None,
            expected_oids: Vec::new(),
            quote_verification: qv,
            allow_debug_images: false,
            allowed_platform_ids: Vec::new(),
        }
    }

    #[test]
    fn a_relayed_quote_is_verified_by_every_server() {
        let (a, ha) = serve(OK_ANSWER.to_string());
        let (b, hb) = serve(OK_ANSWER.to_string());
        let mut qv = QuoteVerification::new(vec![server(a, None)]);
        qv.add_extra(server(b, None));
        let v = verify_quote_roots(
            &sgx_quote(),
            &quote_policy(qv, Some([0x11; 32])),
            &test_roots(),
        )
        .unwrap();
        assert_eq!(v.mr_enclave, [0x11; 32]);
        assert_eq!(v.report_data, vec![0x22; 64]);
        assert_eq!(v.verdicts.len(), 2);
        assert_eq!(
            (ha.load(Ordering::SeqCst), hb.load(Ordering::SeqCst)),
            (1, 1)
        );

        // One server refusing, or not answering, refuses the quote.
        let (c, _) = serve(
            "HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n{\"status\":\"TCB_OUT_OF_DATE\"}  "
                .to_string(),
        );
        for extra in [c, 1] {
            let mut qv = QuoteVerification::new(vec![server(a, None)]);
            qv.add_extra(server(extra, None));
            let e = verify_quote_roots(&sgx_quote(), &quote_policy(qv, None), &test_roots())
                .unwrap_err();
            assert!(
                matches!(
                    e.kind,
                    VerifyErrorKind::AsRejected | VerifyErrorKind::AsUnreachable
                ),
                "{e:?}"
            );
        }
    }

    #[test]
    fn the_debug_bit_is_read_where_each_format_keeps_it() {
        let mut raw_report = vec![0u8; sgx_report::SIZE];
        raw_report[0] = 1; // not version 3: a raw report
        let tdx = || {
            let mut q = vec![0u8; tdx_quote::MIN_SIZE];
            q[0] = 4;
            q
        };
        // Clear, and other attribute bits (SGX INIT, TDX bit 1) set: accepted.
        let mut init = sgx_quote();
        init[sgx_quote::ATTRIBUTES_FLAGS.start] = 0x01;
        let mut tdx_other = tdx();
        tdx_other[tdx_quote::TD_ATTRIBUTES.start] = 0x02;
        for (tee, q) in [
            (TeeType::Sgx, sgx_quote()),
            (TeeType::Sgx, init),
            (TeeType::Sgx, raw_report.clone()),
            (TeeType::Tdx, tdx()),
            (TeeType::Tdx, tdx_other),
            (TeeType::SevSnp, vec![0xff; 16]),
        ] {
            refuse_debug(tee, &q).unwrap();
        }
        // DEBUG set, or no room for the field: refused.
        let mut sgx_dbg = sgx_quote();
        sgx_dbg[sgx_quote::ATTRIBUTES_FLAGS.start] = 0x03;
        let mut raw_dbg = raw_report;
        raw_dbg[sgx_report::ATTRIBUTES_FLAGS.start] = 0x02;
        let mut tdx_dbg = tdx();
        tdx_dbg[tdx_quote::TD_ATTRIBUTES.start] = 0x01;
        for (tee, q) in [
            (TeeType::Sgx, sgx_dbg),
            (TeeType::Sgx, raw_dbg),
            (TeeType::Tdx, tdx_dbg),
            (TeeType::Sgx, vec![3, 0, 0, 0, 0, 0]),
            (TeeType::Tdx, vec![4; 100]),
        ] {
            assert!(
                refuse_debug(tee, &q).is_err(),
                "{tee:?} {:?}",
                &q[..8.min(q.len())]
            );
        }
    }

    #[test]
    fn a_debug_enclave_is_refused_on_a_connection_before_any_server_is_asked() {
        let (a, hits) = serve(OK_ANSWER.to_string());
        let der = rustls_pemfile::certs(&mut LEAF.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec();
        let ev = |tee: &str, quote: Vec<u8>| Evidence {
            mode: AttestationMode::Challenge,
            tee: tee.into(),
            quote,
            gpu_evidence: None,
            quote_time: String::new(),
            context: None,
            hctx: None,
            client_evidence_required: false,
            client_context: None,
        };
        let qv = || QuoteVerification::new(vec![server(a, None)]);
        let mut sgx_dbg = sgx_quote();
        sgx_dbg[sgx_quote::ATTRIBUTES_FLAGS.start] = 0x02;
        let mut tdx_q = vec![0u8; tdx_quote::MIN_SIZE];
        tdx_q[0] = 4;
        let mut tdx_dbg = tdx_q.clone();
        tdx_dbg[tdx_quote::TD_ATTRIBUTES.start] = 0x01;
        let tdx_policy = || VerificationPolicy {
            tee: TeeType::Tdx,
            ..quote_policy(qv(), None)
        };

        for (e, policy) in [
            (ev("sgx", sgx_dbg), quote_policy(qv(), None)),
            (ev("tdx", tdx_dbg), tdx_policy()),
        ] {
            let err = verify_evidence_typed(&der, &e, &policy).unwrap_err();
            assert_eq!(err.kind, VerifyErrorKind::QuoteInvalid, "{err:?}");
            assert!(err.message.contains("debug"), "{err:?}");
        }
        // Without the bit the same evidence gets past the check (and fails
        // later, on report_data: nothing here binds the leaf).
        for (e, policy) in [
            (ev("sgx", sgx_quote()), quote_policy(qv(), None)),
            (ev("tdx", tdx_q), tdx_policy()),
        ] {
            let err = verify_evidence_typed(&der, &e, &policy).unwrap_err();
            assert!(!err.message.contains("debug"), "{err:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a server was asked");
    }

    #[test]
    fn a_relayed_quote_is_refused_before_any_server_is_asked() {
        let (a, hits) = serve(OK_ANSWER.to_string());
        let qv = || QuoteVerification::new(vec![server(a, None)]);
        let mut tdx = sgx_quote();
        tdx[4] = 0x81;
        let mut raw_report = sgx_quote();
        raw_report[0] = 0;
        let mut debug = sgx_quote();
        debug[sgx_quote::ATTRIBUTES_FLAGS.start] |= 0x02;
        let cases: Vec<(Vec<u8>, VerificationPolicy, VerifyErrorKind)> = vec![
            (
                b"MOCK_QUOTE:x".to_vec(),
                quote_policy(qv(), None),
                VerifyErrorKind::QuoteInvalid,
            ),
            (
                raw_report,
                quote_policy(qv(), None),
                VerifyErrorKind::QuoteInvalid,
            ),
            (tdx, quote_policy(qv(), None), VerifyErrorKind::QuoteInvalid),
            (
                sgx_quote()[..400].to_vec(),
                quote_policy(qv(), None),
                VerifyErrorKind::QuoteInvalid,
            ),
            (
                sgx_quote(),
                quote_policy(qv(), Some([0x33; 32])),
                VerifyErrorKind::QuoteInvalid,
            ),
            (
                debug,
                quote_policy(qv(), Some([0x11; 32])),
                VerifyErrorKind::QuoteInvalid,
            ),
            (
                sgx_quote(),
                VerificationPolicy {
                    tee: TeeType::Tdx,
                    ..quote_policy(qv(), None)
                },
                VerifyErrorKind::Config,
            ),
            (
                sgx_quote(),
                quote_policy(QuoteVerification::new(Vec::new()), None),
                VerifyErrorKind::Config,
            ),
        ];
        for (i, (quote, policy, kind)) in cases.into_iter().enumerate() {
            let e = verify_quote_roots(&quote, &policy, &test_roots()).unwrap_err();
            assert_eq!(e.kind, kind, "case {i}: {e:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a server was asked");
    }

    #[test]
    fn the_token_goes_only_to_its_server() {
        let (a, _, auth_a) = serve_full(OK_ANSWER.to_string(), None);
        let (b, _, auth_b) = serve_full(OK_ANSWER.to_string(), None);
        let mut qv = QuoteVerification::new(vec![server(a, Some("secret"))]);
        qv.add_extra(server(b, None));
        all(&qv).unwrap();
        assert_eq!(auth_a.lock().unwrap().as_slice(), ["Bearer secret"]);
        assert_eq!(auth_b.lock().unwrap().as_slice(), [""]);
        let empty = QuoteVerification::new(vec![server(a, Some(""))]);
        assert!(all(&empty).is_err(), "an empty token was sent");
    }

    #[test]
    fn a_copy_of_a_base_server_is_asked_once_with_its_token() {
        let (a, hits, auths) = serve_full(OK_ANSWER.to_string(), None);
        let mut qv = QuoteVerification::new(vec![server(a, Some("t"))]);
        qv.add_extra(AttestationServer::new(format!(
            "https://127.0.0.1:{a}/verify/"
        )));
        assert!(qv.extra.is_empty(), "a copy of a base server was added");
        qv.extra.push(AttestationServer::new(format!(
            "https://127.0.0.1:{a}/verify/"
        )));
        all(&qv).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(auths.lock().unwrap().as_slice(), ["Bearer t"]);
    }

    #[derive(Debug)]
    struct Renewing {
        n: AtomicUsize,
        invalidated: AtomicUsize,
    }

    impl TokenSource for Renewing {
        fn token(&self) -> Result<String, String> {
            Ok(format!("tok{}", self.n.fetch_add(1, Ordering::SeqCst) + 1))
        }
        fn invalidate(&self) {
            self.invalidated.fetch_add(1, Ordering::SeqCst);
        }
        fn renewable(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_401_with_a_renewable_token_asks_once_more_then_refuses() {
        let (a, hits, auths) = serve_full(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".into(),
            None,
        );
        let tok = Arc::new(Renewing {
            n: AtomicUsize::new(0),
            invalidated: AtomicUsize::new(0),
        });
        let qv = QuoteVerification::new(vec![AttestationServer {
            url: url(a),
            token: Some(tok.clone()),
            timeout_secs: 5,
        }]);
        assert!(all(&qv).is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            auths.lock().unwrap().as_slice(),
            ["Bearer tok1", "Bearer tok2"]
        );
        assert_eq!(tok.invalidated.load(Ordering::SeqCst), 1);
        // A static token is never retried.
        let (b, hb) = serve("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".into());
        assert!(all(&QuoteVerification::new(vec![server(b, Some("s"))])).is_err());
        assert_eq!(hb.load(Ordering::SeqCst), 1);
    }

    #[derive(Debug)]
    struct Hanging;

    impl TokenSource for Hanging {
        fn token(&self) -> Result<String, String> {
            std::thread::sleep(std::time::Duration::from_secs(30));
            Ok("late".into())
        }
    }

    #[test]
    fn a_hanging_token_is_cut_off_at_the_deadline() {
        let (a, hits) = serve(OK_ANSWER.to_string());
        let qv = QuoteVerification::new(vec![AttestationServer {
            url: url(a),
            token: Some(Arc::new(Hanging)),
            timeout_secs: 1,
        }]);
        let start = std::time::Instant::now();
        assert!(all(&qv).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn servers_must_agree_on_the_platform() {
        let answer = |id: &str| {
            let body =
                format!("{{\"status\":\"OK\",\"platform\":{{\"platformInstanceId\":\"{id}\"}}}}");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let (a, _) = serve(answer(&"a".repeat(32)));
        let (b, _) = serve(answer(&"b".repeat(32)));
        let mut qv = QuoteVerification::new(vec![server(a, None)]);
        qv.add_extra(server(b, None));
        assert!(
            all(&qv).is_err(),
            "servers reporting different platforms verified"
        );
    }

    #[test]
    fn server_urls_are_checked_and_normalised() {
        for bad in [
            "http://as.privasys.org/verify",
            "ftp://x/v",
            "https://u@as.privasys.org/verify",
            "https://as.privasys.org/verify#x",
            "as.privasys.org",
        ] {
            assert!(
                quote_verification::normalise(bad).is_err(),
                "{bad} accepted"
            );
        }
        assert_eq!(
            quote_verification::normalise("https://AS.Privasys.org:443/verify/").unwrap(),
            "https://as.privasys.org/verify"
        );
    }

    #[test]
    fn the_deployment_base() {
        for v in ["", " , ", ","] {
            let b = quote_verification::deployment_base_for_test(
                v,
                Some(Arc::new(StaticToken("t".into()))),
            )
            .unwrap();
            assert_eq!(b.len(), 1);
            assert_eq!(b[0].url, PRIVASYS_ATTESTATION_SERVER);
            assert!(b[0].token.is_some());
        }
        let b = quote_verification::deployment_base_for_test(
            "https://as.example.org/verify, https://as2.example.org/verify",
            Some(Arc::new(StaticToken("t".into()))),
        )
        .unwrap();
        assert_eq!(b.len(), 2);
        assert!(b[0].token.is_none());
        assert!(
            quote_verification::deployment_base_for_test("http://as.example.org/verify", None)
                .is_err()
        );
    }

    fn config(port: u16) -> QuoteVerificationConfig {
        QuoteVerificationConfig {
            endpoint: format!("https://127.0.0.1:{port}/verify"),
            token: None,
            accepted_statuses: Vec::new(),
            enforce_tcb_status: false,
            acceptable_tcb_statuses: Vec::new(),
            timeout: std::time::Duration::from_secs(5),
        }
    }

    #[test]
    fn a_redirect_is_a_verdict_and_never_followed() {
        let (elsewhere, elsewhere_hits) = serve(OK_ANSWER.to_string());
        let (port, hits) = serve(format!(
            "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{elsewhere}/verify\r\nContent-Length: 0\r\n\r\n"
        ));
        let err =
            verify_quote_with(b"quote", None, &config(port), &[], "tdx", test_roots()).unwrap_err();
        assert_eq!(err.kind, VerifyErrorKind::AsRejected, "{err:?}");
        assert!(err.message.contains("HTTP 302"), "{}", err.message);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            elsewhere_hits.load(Ordering::SeqCst),
            0,
            "the redirect was followed"
        );
    }

    #[test]
    fn a_certificate_outside_the_roots_is_no_verdict() {
        let (port, hits) = serve(OK_ANSWER.to_string());
        // The real roots: the test chain is not in them.
        let err = verify_quote_with(
            b"quote",
            None,
            &config(port),
            &[],
            "tdx",
            webpki_roots_store(),
        )
        .unwrap_err();
        assert_eq!(err.kind, VerifyErrorKind::AsUnreachable, "{err:?}");
        assert!(
            err.message.to_ascii_lowercase().contains("certificate"),
            "{}",
            err.message
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "a request was sent over an untrusted connection"
        );
    }

    #[test]
    fn the_answer_comes_back_from_a_trusted_host() {
        let (port, hits) = serve(OK_ANSWER.to_string());
        let (code, body) = post_to_attestation_server(
            &config(port).endpoint,
            Some("token"),
            b"{}",
            std::time::Duration::from_secs(5),
            test_roots(),
        )
        .unwrap();
        assert_eq!((code, body.as_slice()), (200, &b"{\"status\":\"OK\"}"[..]));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    fn post(port: u16, secs: u64) -> Result<(u16, Vec<u8>), VerifyError> {
        post_to_attestation_server(
            &config(port).endpoint,
            None,
            b"{}",
            std::time::Duration::from_secs(secs),
            test_roots(),
        )
    }

    #[test]
    fn an_answer_larger_than_the_limits_is_no_verdict() {
        let answers = [
            (
                "body",
                "HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n".to_string(),
            ),
            (
                "body",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n200000\r\n".to_string(),
            ),
            (
                "header",
                format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n", "a".repeat(70 << 10)),
            ),
        ];
        for (what, answer) in answers {
            let (port, _) = serve(answer);
            let err = post(port, 5).unwrap_err();
            assert_eq!(err.kind, VerifyErrorKind::AsUnreachable, "{err:?}");
            assert!(
                err.message.contains(&format!("{what} larger than")),
                "{}",
                err.message
            );
        }
    }

    #[test]
    fn a_server_sending_a_byte_at_a_time_meets_the_deadline() {
        // Every byte arrives well within any per-read timer; the whole answer
        // would take over 10 s.
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{}",
            "a".repeat(500)
        );
        let (port, _) = serve_paced(answer, Some(std::time::Duration::from_millis(20)));
        let started = std::time::Instant::now();
        let err = post(port, 1).unwrap_err();
        assert_eq!(err.kind, VerifyErrorKind::AsUnreachable, "{err:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn the_endpoint_must_be_https() {
        assert_eq!(
            parse_https_endpoint("https://as.privasys.org/verify").unwrap(),
            ("as.privasys.org".to_string(), 443, "/verify".to_string())
        );
        assert_eq!(
            parse_https_endpoint("https://127.0.0.1:8443").unwrap(),
            ("127.0.0.1".to_string(), 8443, "/".to_string())
        );
        assert_eq!(
            parse_https_endpoint("https://[::1]:9/v").unwrap(),
            ("::1".to_string(), 9, "/v".to_string())
        );
        for bad in [
            "http://as.privasys.org/verify",
            "https://user@as.privasys.org/verify",
            "https://as.privasys.org:0/verify",
            "https://as.privasys.org:x/verify",
            "https:///verify",
            "https://as.privasys.org/ver ify",
            "https://as.privasys.org?x=1",
        ] {
            assert!(parse_https_endpoint(bad).is_err(), "{bad} accepted");
        }
        let err = post_to_attestation_server(
            "https://127.0.0.1:1/verify",
            Some("a\r\nX: y"),
            b"{}",
            std::time::Duration::from_secs(1),
            test_roots(),
        )
        .unwrap_err();
        assert_eq!(err.kind, VerifyErrorKind::Config);
    }
}

/// Who may export the workload key, from OID 6.2 (Workload Key Exportable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExportability {
    /// The certificate does not say: the extension is absent, repeated, or not
    /// exactly one of the two DER BOOLEAN encodings (older container runtimes
    /// published a UTF-8 storage list at 6.2). Never read it as not exportable.
    Unknown,
    /// No person can export the key; only the app's own enclave reads it.
    NotExportable,
    /// The key's owner and holders of the app's export role can export it, each
    /// with a bound passkey approval.
    Exportable,
}

/// Reads OID 6.2 strictly: DER BOOLEAN `01 01 FF` or `01 01 00`, nothing else.
pub fn workload_key_exportable(exts: &[OidExtension]) -> KeyExportability {
    let mut found = exts.iter().filter(|e| e.oid == OID_WORKLOAD_KEY_EXPORTABLE);
    let (Some(only), None) = (found.next(), found.next()) else {
        return KeyExportability::Unknown;
    };
    match only.value.as_slice() {
        [0x01, 0x01, 0xff] => KeyExportability::Exportable,
        [0x01, 0x01, 0x00] => KeyExportability::NotExportable,
        _ => KeyExportability::Unknown,
    }
}

#[cfg(test)]
mod key_exportable_tests {
    use super::*;

    fn ext(v: &[u8]) -> OidExtension {
        OidExtension {
            oid: OID_WORKLOAD_KEY_EXPORTABLE.into(),
            label: String::new(),
            value: v.to_vec(),
        }
    }

    #[test]
    fn reads_oid_6_2_strictly() {
        use KeyExportability::*;
        assert_eq!(
            workload_key_exportable(&[ext(b"volume,holder-folders")]),
            Unknown
        );
        let source = OidExtension {
            oid: OID_WORKLOAD_KEY_SOURCE.into(),
            label: String::new(),
            value: b"vault:x".to_vec(),
        };
        assert_eq!(workload_key_exportable(&[source]), Unknown);
        assert_eq!(
            workload_key_exportable(&[ext(&[0x01, 0x01, 0xff])]),
            Exportable
        );
        assert_eq!(
            workload_key_exportable(&[ext(&[0x01, 0x01, 0x00])]),
            NotExportable
        );
        assert_eq!(
            workload_key_exportable(&[ext(&[0x01, 0x01, 0x01])]),
            Unknown
        );
        assert_eq!(
            workload_key_exportable(&[ext(&[0x01, 0x01, 0xff, 0x00])]),
            Unknown
        );
        assert_eq!(
            workload_key_exportable(&[ext(&[0x01, 0x01, 0xff]), ext(&[0x01, 0x01, 0x00])]),
            Unknown
        );
    }
}

#[cfg(test)]
mod development_fleet {
    //! Production only by default, the test platform by option: whole
    //! handshakes against a server whose CA stands for either platform.
    use super::fleet::{
        AnchorSets, PRIVASYS_INTERMEDIATE_CA_DEV_PEM, PRIVASYS_INTERMEDIATE_CA_PEM,
    };
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    const INT: &str = include_str!("../tests/certs/test-intermediate.pem");
    /// Another CA with the name of `INT` and its own key.
    const INT_RENEWED: &str = include_str!("../tests/certs/test-intermediate-renewed.pem");
    const LEAF: &str = include_str!("../tests/certs/test-leaf.pem");
    const KEY: &str = include_str!("../tests/certs/test-leaf-key.pem");

    fn sets(production: &str, development: &str) -> AnchorSets {
        AnchorSets {
            production: production.into(),
            development: development.into(),
            public: fleet::public_trust_anchors(),
        }
    }

    /// A server that answers the evidence request of one connection, then
    /// reports what it read (nothing when the client refused it).
    fn serve() -> (u16, mpsc::Receiver<Vec<u8>>) {
        let certs = rustls_pemfile::certs(&mut format!("{LEAF}{INT}").as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut KEY.as_bytes())
            .unwrap()
            .unwrap();
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let mut got = Vec::new();
            let mut byte = [0u8; 1];
            while let Ok(1) = tls.read(&mut byte) {
                got.push(byte[0]);
                if got.ends_with(b"\r\n\r\n") {
                    let body = r#"{"v":2,"error":"no evidence in this test"}"#;
                    let _ = tls.write_all(
                        format!("HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
                    );
                    let _ = tls.flush();
                    break;
                }
            }
            let _ = tx.send(got);
        });
        (port, rx)
    }

    /// The outcome of a connection: whether the chain passed (the evidence
    /// request was sent), and the error.
    fn try_connect(opts: ConnectOptions, sets: &AnchorSets) -> (bool, io::Error) {
        let (port, rx) = serve();
        let err = match RaTlsClient::connect_to("127.0.0.1", port, opts, sets) {
            Ok(_) => panic!("the server gave no evidence"),
            Err(e) => e,
        };
        let sent = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        (!sent.is_empty(), err)
    }

    fn opts(accept: bool, trust: TrustSelection) -> ConnectOptions {
        ConnectOptions {
            attestation: AttestationMode::Deterministic,
            accept_development_fleet: accept,
            trust,
            ..ConnectOptions::default()
        }
    }

    #[test]
    fn production_only_by_default() {
        let production = sets(INT, PRIVASYS_INTERMEDIATE_CA_DEV_PEM);
        let test_platform = sets(PRIVASYS_INTERMEDIATE_CA_PEM, INT);
        for trust in [TrustSelection::Auto, TrustSelection::Fleet] {
            for accept in [false, true] {
                let (reached, err) = try_connect(opts(accept, trust), &production);
                assert!(reached, "production, accept={accept}: {err}");
            }
            let (reached, err) = try_connect(opts(true, trust), &test_platform);
            assert!(reached, "test platform accepted: {err}");
            assert!(!is_test_platform(&err));

            let (reached, err) = try_connect(opts(false, trust), &test_platform);
            assert!(!reached, "something was sent to the refused server");
            assert!(is_test_platform(&err), "{err}");
            assert_eq!(err.to_string(), "RA-TLS: this server is on the Privasys test platform, and this client accepts production only. To accept the test platform, set accept_development_fleet.");
        }
    }

    /// A chain of neither platform keeps the ordinary error, option or not.
    #[test]
    fn a_foreign_chain_is_not_called_test_platform() {
        let embedded = AnchorSets::embedded();
        for accept in [false, true] {
            let (reached, err) = try_connect(opts(accept, TrustSelection::Auto), &embedded);
            assert!(!reached);
            assert!(!is_test_platform(&err), "{err}");
        }
    }

    /// With its own CA file the caller has replaced the Privasys anchors.
    #[test]
    fn an_own_ca_does_not_accept_the_test_platform() {
        let mut o = opts(false, TrustSelection::Auto);
        o.ca_cert_pem = Some("src/anchors/privasys-intermediate-ca.pem".into());
        let (reached, err) = try_connect(o, &sets(PRIVASYS_INTERMEDIATE_CA_PEM, INT));
        assert!(!reached);
        assert!(!is_test_platform(&err), "{err}");
    }

    /// While one development CA replaces another, both are accepted, although
    /// they have the same name; without the option neither is.
    #[test]
    fn two_development_cas_with_the_same_name() {
        for both in [format!("{INT}{INT_RENEWED}"), format!("{INT_RENEWED}{INT}")] {
            let s = sets(PRIVASYS_INTERMEDIATE_CA_PEM, &both);
            let (reached, err) = try_connect(opts(true, TrustSelection::Auto), &s);
            assert!(reached, "{err}");
            let (reached, err) = try_connect(opts(false, TrustSelection::Auto), &s);
            assert!(!reached);
            assert!(is_test_platform(&err), "{err}");
        }
        // The name alone is not enough.
        let s = sets(PRIVASYS_INTERMEDIATE_CA_PEM, INT_RENEWED);
        let (reached, err) = try_connect(opts(true, TrustSelection::Auto), &s);
        assert!(!reached, "{err}");
    }

    /// Refused before anything is dialled: nothing listens on port 1.
    #[test]
    fn combinations_that_make_no_sense_are_refused() {
        let mut own_ca = opts(true, TrustSelection::Auto);
        own_ca.ca_cert_pem = Some("tests/certs/test-intermediate.pem".into());
        let mut public = opts(true, TrustSelection::Public);
        public.attestation = AttestationMode::None;
        let mut no_evidence = opts(true, TrustSelection::Auto);
        no_evidence.attestation = AttestationMode::None;
        for o in [own_ca, public, no_evidence] {
            let err = match RaTlsClient::connect_with("127.0.0.1", 1, o) {
                Ok(_) => panic!("accepted"),
                Err(e) => e,
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
            assert!(
                err.to_string().contains("accept_development_fleet"),
                "{err}"
            );
        }
    }

    /// A connection without evidence to a server for `127.0.0.1` and
    /// `localhost`; the handshake alone decides.
    fn connect_none(
        host: &str,
        trust: TrustSelection,
        sets: &AnchorSets,
    ) -> io::Result<RaTlsClient> {
        let (port, _rx) = serve();
        let o = ConnectOptions {
            attestation: AttestationMode::None,
            trust,
            ..ConnectOptions::default()
        };
        RaTlsClient::connect_to(host, port, o, sets)
    }

    /// Without evidence a fleet certificate is refused, of either platform and
    /// even for the name it carries: any enclave could answer for any other.
    #[test]
    fn none_refuses_a_fleet_certificate() {
        for s in [
            sets(INT, PRIVASYS_INTERMEDIATE_CA_DEV_PEM),
            sets(PRIVASYS_INTERMEDIATE_CA_PEM, INT),
        ] {
            for trust in [TrustSelection::Auto, TrustSelection::Public] {
                let err = match connect_none("127.0.0.1", trust, &s) {
                    Ok(_) => panic!("a fleet certificate was accepted without evidence"),
                    Err(e) => e,
                };
                assert!(is_fleet_without_evidence(&err), "{err}");
            }
        }
    }

    /// Without evidence the public PKI decides, host name included.
    #[test]
    fn none_checks_the_public_pki_and_the_name() {
        let mut s = AnchorSets::embedded();
        s.public = fleet::trust_anchors_from_file("tests/certs/test-intermediate.pem").unwrap();
        for trust in [TrustSelection::Auto, TrustSelection::Public] {
            assert!(connect_none("127.0.0.1", trust, &s).is_ok());
            let err = match connect_none("127.0.0.2", trust, &s) {
                Ok(_) => panic!("a certificate for another name was accepted"),
                Err(e) => e,
            };
            assert!(!is_fleet_without_evidence(&err), "{err}");
        }
        // An attested connection does not accept that public certificate.
        let (reached, err) = try_connect(opts(true, TrustSelection::Auto), &s);
        assert!(!reached, "{err}");
    }

    #[test]
    fn none_goes_with_no_fleet_anchor() {
        for (trust, ca, says) in [
            (TrustSelection::Fleet, None, "TrustSelection::Fleet"),
            (TrustSelection::Auto, Some("ca.pem"), "ca_cert_pem"),
        ] {
            let o = ConnectOptions {
                attestation: AttestationMode::None,
                trust,
                ca_cert_pem: ca.map(str::to_string),
                ..ConnectOptions::default()
            };
            let err = match RaTlsClient::connect_with("127.0.0.1", 1, o) {
                Ok(_) => panic!("accepted"),
                Err(e) => e,
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains(says), "{err}");
        }
    }
}

#[cfg(test)]
mod key_exchange {
    //! KeyExchange::RequireHybrid: the hybrid post-quantum group or no
    //! connection, after one dial and never a weaker second one.
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const INT: &str = include_str!("../tests/certs/test-intermediate.pem");
    const LEAF: &str = include_str!("../tests/certs/test-leaf.pem");
    const KEY: &str = include_str!("../tests/certs/test-leaf-key.pem");

    /// A TLS 1.3 server that completes handshakes with the given groups and
    /// counts the connections it accepted.
    fn serve(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> (u16, Arc<AtomicUsize>) {
        let certs = rustls_pemfile::certs(&mut format!("{LEAF}{INT}").as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut KEY.as_bytes())
            .unwrap()
            .unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups;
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
                let cfg = cfg.clone();
                std::thread::spawn(move || {
                    let mut conn = rustls::ServerConnection::new(cfg).unwrap();
                    let _ = conn.complete_io(&mut sock);
                    std::thread::sleep(std::time::Duration::from_millis(200));
                });
            }
        });
        (port, accepts)
    }

    fn connect(port: u16, key_exchange: KeyExchange) -> io::Result<RaTlsClient> {
        // An ordinary TLS connection, with the test CA as the public PKI.
        let mut sets = fleet::AnchorSets::embedded();
        sets.public = fleet::trust_anchors_from_file("tests/certs/test-intermediate.pem")?;
        RaTlsClient::connect_to(
            "127.0.0.1",
            port,
            ConnectOptions {
                attestation: AttestationMode::None,
                key_exchange,
                ..ConnectOptions::default()
            },
            &sets,
        )
    }

    fn hybrid_server() -> (u16, Arc<AtomicUsize>) {
        serve(rustls::crypto::aws_lc_rs::default_provider().kx_groups)
    }

    fn classical_server() -> (u16, Arc<AtomicUsize>) {
        serve(vec![rustls::crypto::aws_lc_rs::kx_group::X25519])
    }

    #[test]
    fn prefer_reports_the_hybrid_group() {
        let (port, _) = hybrid_server();
        let c = connect(port, KeyExchange::Prefer).expect("connect");
        assert_eq!(c.key_exchange_group(), HYBRID_KEY_EXCHANGE_GROUP);
    }

    #[test]
    fn prefer_accepts_a_classical_group_and_names_it() {
        let (port, _) = classical_server();
        let c = connect(port, KeyExchange::Prefer).expect("connect");
        assert_eq!(c.key_exchange_group(), "X25519");
    }

    #[test]
    fn require_hybrid_accepts_the_hybrid_group() {
        let (port, _) = hybrid_server();
        let c = connect(port, KeyExchange::RequireHybrid).expect("connect");
        assert_eq!(c.key_exchange_group(), HYBRID_KEY_EXCHANGE_GROUP);
    }

    /// Terminal: one dial, a ClassicalKeyExchange error, no second dial.
    #[test]
    fn require_hybrid_refuses_a_classical_server_once() {
        let (port, accepts) = classical_server();
        let err = match connect(port, KeyExchange::RequireHybrid) {
            Ok(_) => panic!("a classical server was accepted"),
            Err(e) => e,
        };
        assert!(is_classical_key_exchange(&err), "{err}");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn parse_knows_two_values_only() {
        assert_eq!(KeyExchange::parse("prefer"), Some(KeyExchange::Prefer));
        assert_eq!(
            KeyExchange::parse("require_hybrid"),
            Some(KeyExchange::RequireHybrid)
        );
        assert_eq!(KeyExchange::parse("require"), None);
        assert_eq!(KeyExchange::parse(""), None);
        assert_eq!(KeyExchange::default(), KeyExchange::Prefer);
    }
}
