// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

/// @file ratls_mobile.h
/// @brief C FFI for RA-TLS attestation verification on iOS and Android.
///
/// All returned strings are heap-allocated JSON. The caller MUST free them
/// with ratls_free_string().

#ifndef RATLS_MOBILE_H
#define RATLS_MOBILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Connect to an enclave and inspect its RA-TLS certificate.
///
/// @param host         Hostname or IP (null-terminated UTF-8).
/// @param port         TCP port number.
/// @param ca_cert_path Optional path to a CA PEM file (NULL for the Privasys production CA).
/// @return             JSON string — call ratls_free_string() when done.
///
/// Success: { "valid": true, "tee_type": "sgx"|"tdx", "mrenclave": "hex", ... }
/// Error:   { "error": "description" }
char *ratls_inspect(const char *host, uint16_t port, const char *ca_cert_path);

/// ratls_inspect with connection options.
///
/// @param options_json Optional JSON object {"key_exchange": "prefer" | "require_hybrid"};
///                     NULL or "" is ratls_inspect. With "require_hybrid" only the hybrid
///                     post-quantum group X25519MLKEM768 is offered; a server without it
///                     fails with the error kind "classical_key_exchange" (terminal: never
///                     retried with "prefer").
///                     "accept_development_fleet": true | false is as in ratls_verify.
/// @return             As ratls_inspect; the result names the group in "key_exchange_group".
char *ratls_inspect_with(const char *host, uint16_t port, const char *ca_cert_path,
                         const char *options_json);

/// Connect to an enclave and verify its RA-TLS certificate against a policy.
///
/// @param host         Hostname or IP (null-terminated UTF-8).
/// @param port         TCP port number.
/// @param ca_cert_path Optional path to a CA PEM file (NULL for the Privasys production CA).
/// @param policy_json  JSON-encoded VerificationPolicy (null-terminated).
/// @return             JSON string — call ratls_free_string() when done.
///
/// Policy JSON fields:
///   - "tee": "sgx" | "tdx" | "sev-snp" | "nvidia-gpu"          (required)
///   - "mrenclave", "mrsigner": "hex64"                        (optional, SGX)
///                                                              (Enclave OS Mini signs each
///                                                              build with a fresh key, so
///                                                              "mrsigner" does not identify a
///                                                              Privasys enclave: pin "mrenclave")
///   - "mrtd": "hex96"                                         (optional, TDX)
///   - "attestation": "challenge" | "deterministic"            (default "challenge"; "none"
///                                                              is refused here)
///   - "attestation_server_token": "device-attestation-token"  (required: the device's token
///                                                              for Privasys's attestation
///                                                              server; without it nothing is
///                                                              sent, kind "device_unattested")
///   - "attestation_server": "https://..."                     (optional: ADDED, gets no token,
///                                                              must confirm too)
///   - "trust": "auto" | "fleet"                               (default "auto")
///   - "key_exchange": "prefer" | "require_hybrid"             (default "prefer"; with
///                                                              "require_hybrid" a server without
///                                                              X25519MLKEM768 fails with kind
///                                                              "classical_key_exchange", terminal)
///   - "accept_development_fleet": true | false                (default false: a server of the
///                                                              Privasys test platform fails with
///                                                              kind "test_platform" before
///                                                              anything is sent. true accepts it
///                                                              as well as production, and the
///                                                              result has
///                                                              "test_platform_accepted": true.
///                                                              The caller decides it, never a
///                                                              server. Not with ca_cert_path)
///
/// Every attestation server must confirm the quote; every error kind refuses the connection.
///
/// Success: { "valid": true, "key_exchange_group": "X25519MLKEM768", ... }
/// Error:   { "error": "description", "kind": "..." }
char *ratls_verify(const char *host, uint16_t port, const char *ca_cert_path,
                   const char *policy_json);

/// Verify an SGX DCAP quote that came without a connection (relayed by a server,
/// say) with the attestation servers, exactly as ratls_verify does: Privasys's
/// server with the device's token, plus any "attestation_server" named, all of
/// which must confirm; the same accepted statuses; no mock outside a ratls_mock build.
///
/// @param request_json JSON (null-terminated):
///   - "tee": "sgx"                                            (required; SGX only)
///   - "quote": "base64url"                                    (required; padded or not; a
///                                                              DCAP v3 quote)
///   - "attestation_server_token": "device-attestation-token"  (required, as ratls_verify)
///   - "attestation_server": "https://..."                     (optional, as ratls_verify)
///   - "mrenclave": "hex64"                                    (optional: refused unless it
///                                                              matches)
/// @return JSON string — call ratls_free_string() when done.
///
/// The servers judge the quote's signature chain and TCB only: what its report_data
/// binds is the caller's to check.
///
/// Success: { "valid": true, "tee_type": "sgx", "status": "OK", "mrenclave": "hex",
///            "report_data": "hex", "advisory_ids": [...],
///            "verifications": [{ "url", "status", "tcb_status" }] }
/// Error:   { "error": "description", "kind": "config" | "device_unattested" |
///            "quote_invalid" | "as_unreachable" | "as_rejected" }
char *ratls_verify_quote(const char *request_json);

/// Connect to an enclave via RA-TLS and perform an HTTP POST request.
///
/// @param host         Hostname or IP (null-terminated UTF-8).
/// @param port         TCP port number.
/// @param ca_cert_path Optional path to a CA PEM file (NULL for the Privasys production CA).
/// @param path         HTTP path (e.g. "/fido2/register/begin").
/// @param body         JSON request body (null-terminated UTF-8).
/// @param headers_json Optional JSON object of extra request headers
///                     (e.g. {"X-Privasys-Voucher": "<jwt>"}); NULL or "" for none.
/// @return             JSON string — call ratls_free_string() when done.
///
/// Success: { "status": 200, "body": "{...}" }
/// Error:   { "error": "description" }
char *ratls_post(const char *host, uint16_t port, const char *ca_cert_path,
                 const char *path, const char *body, const char *headers_json);

/// Connect to an enclave via RA-TLS and perform an HTTP request with an
/// arbitrary method (GET, POST, PUT, DELETE, ...).
///
/// @param method       HTTP method (null-terminated UTF-8, e.g. "GET").
///                     Empty or NULL defaults to "POST".
/// @param host         Hostname or IP (null-terminated UTF-8).
/// @param port         TCP port number.
/// @param ca_cert_path Optional path to a CA PEM file (NULL for the Privasys production CA).
/// @param path         HTTP path (e.g. "/tools/list_root").
/// @param body         Request body (null-terminated UTF-8). Empty or NULL sends
///                     no body — correct for GET/DELETE.
/// @param headers_json Optional JSON object of extra request headers; NULL/"" for none.
/// @return             JSON string — call ratls_free_string() when done.
///
/// Success: { "status": 200, "body": "{...}" }
/// Error:   { "error": "description" }
char *ratls_request(const char *method, const char *host, uint16_t port,
                    const char *ca_cert_path, const char *path, const char *body,
                    const char *headers_json);

/// ratls_request with connection options.
///
/// @param options_json Optional JSON object {"attestation": "challenge" | "deterministic" | "none",
///                     "trust": "auto" | "fleet" | "public", "app_id": "<uuid>"}; NULL or ""
///                     means challenge mode with automatic trust (the attested request of
///                     ratls_request). With app_id nothing is sent unless the certificate of
///                     this connection carries that workload app id (error kind
///                     "app_mismatch"). A host
///                     that is not an enclave is reached with {"attestation": "none",
///                     "trust": "public"}: an ordinary TLS connection verified against the
///                     public PKI, no evidence exchange.
///                     "key_exchange": "prefer" | "require_hybrid" and
///                     "accept_development_fleet": true | false are as in ratls_verify; the
///                     result names the group in "key_exchange_group".
char *ratls_request_with(const char *method, const char *host, uint16_t port,
                         const char *ca_cert_path, const char *path, const char *body,
                         const char *headers_json, const char *options_json);

/// Free a string previously returned by ratls_inspect, ratls_inspect_with, ratls_verify_quote,
/// ratls_verify, ratls_post, ratls_request, or ratls_request_with.
void ratls_free_string(char *ptr);

/// A response with its body as raw bytes, from ratls_request_bytes.
/// On success error is NULL, status is the HTTP status and body/body_len the
/// body exactly as received (NULL and 0 when empty). On failure status is 0,
/// body is NULL and error is the {"error": ...} JSON the string calls return.
typedef struct RatlsResponse {
    uint16_t status;
    uint8_t *body;
    size_t body_len;
    char *error;
} RatlsResponse;

/// ratls_request_with, returning the body as bytes rather than inside a JSON
/// string, so a binary body (a PDF, an image) arrives intact. Never NULL.
/// @return             call ratls_free_response() when done.
RatlsResponse *ratls_request_bytes(const char *method, const char *host, uint16_t port,
                                   const char *ca_cert_path, const char *path, const char *body,
                                   const char *headers_json, const char *options_json);

/// Free a response from ratls_request_bytes, with its body and error.
void ratls_free_response(RatlsResponse *resp);

#ifdef __cplusplus
}
#endif

#endif /* RATLS_MOBILE_H */
