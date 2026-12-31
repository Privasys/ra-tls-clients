
![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)

# Remote Attestation TLS Clients

This repository provides multi-language client utilities for connecting to Remote Attestation TLS (RA-TLS) servers. Supported languages: **Python**, **Go**, **Rust**, **TypeScript**, and **C# (.NET)**. Each client demonstrates how to verify attested TLS connections using RA-TLS certificates.

Read more about RA-TLS in our [blog post](https://privasys.org/blog/a-practical-guide-for-an-attested-web/) and the [IETF RATS working group](https://datatracker.ietf.org/wg/rats/about/).



> **Test Certificates:**
> Instructions for creating development CA and certificates are provided in [tests/certificates/README.md](tests/certificates/README.md).
> The client examples below use certificates from this directory.


## What is RA-TLS?

Confidential Computing promises that data stays encrypted even while being processed, shielded from the cloud provider, the host OS, and the hypervisor. But there is an unsolved UX problem: **how does a remote client know it's actually talking to a genuine TEE?**

RA-TLS answers it by tying hardware attestation evidence to the TLS key the client is talking to. The Privasys design (version 2, specified in [docs/ratls-v2.md](docs/ratls-v2.md)) keeps the TLS handshake completely standard and moves the evidence to a small exchange that runs on the connection right after it:

1. The TEE generates a key pair and gets a certificate for it from the Privasys intermediate CA. The certificate carries the runtime and workload identity as X.509 extensions (the OID scheme in [docs/oids.md](docs/oids.md)) and no evidence.
2. The client completes a normal TLS 1.3 handshake and checks the chain.
3. The client asks for evidence on the connection (`POST /__privasys/attest`, or a length-framed message on raw servers). The TEE answers with a quote whose `report_data` commits to the certificate's public key and, in challenge mode, to this very connection.
4. The client verifies the quote with the attestation service and re-derives `report_data` from the certificate and the connection before it sends any application data.

The result is a **normal HTTPS connection** from the client's perspective: the chain verifies with the Privasys CA, no TLS library needs patching, and the evidence rides on the same connection for any verifier that wants it.

### Why This Matters

- **No modified TLS stacks.** The handshake is unchanged, so the SDKs build on upstream TLS libraries (rustls, Go `crypto/tls`, Node `tls`, Python `ssl` or pyOpenSSL, .NET `SslStream` or Bouncy Castle).
- **Composable with existing PKI.** The certificate chains to the Privasys intermediate CA, and can chain into your organisation's own hierarchy.
- **Cryptographic binding.** The quote's `report_data` contains a hash of the public key, so the attestation is inseparable from the TLS key.
- **Session binding when you need it.** In challenge mode the quote also commits to a TLS exporter value of this connection, so a quote relayed from another session cannot pass.
- **Verifiable by anyone.** A relying party checks the chain, obtains the evidence, verifies it against the vendor's attestation infrastructure, and re-derives `report_data` from the certificate to confirm the binding.


## Attestation modes

Every SDK takes an attestation mode when it connects:

**Deterministic** binds the quote to the certificate's public key and the minute the quote was produced: `report_data = SHA-512( SHA-256(SPKI_DER) || quote_time )`, where `SPKI_DER` is the DER-encoded `SubjectPublicKeyInfo` of the leaf public key (the structure whose SHA-256 appears as "Public Key SHA-256" in certificate viewers) and `quote_time` is carried in the evidence response as `"2006-01-02T15:04Z"`. The TEE caches the quote and refreshes it on a schedule, so the mode is cheap and reproducible by any verifier. It proves the key lives in the TEE and that the quote is recent; it does not bind the quote to a particular connection.

**Challenge** (the default in Rust, Go and TypeScript) sends a fresh 32-byte context and expects `report_data = SHA-512( SHA-256(SPKI_DER) || context || hctx )`, where `hctx` is the RFC 8446 TLS exporter of this connection with the label `EXPORTER-privasys-ratls-attest-v2` and the context as exporter context. Both ends derive `hctx` from the key schedule and never send it, so the quote is bound to the connection. The server side of this binding was checked with a ProVerif model, see [Privasys/security](https://github.com/Privasys/security).

**None** completes the handshake and chain check only; the Go SDK refuses to verify a connection opened in this mode. From v2.0.0 it is for hosts that are not enclaves: a server that presents a Privasys fleet certificate is refused with `ratls.ErrFleetWithoutEvidence` (Rust: `is_fleet_without_evidence`; TypeScript and Python: `FleetWithoutEvidenceError`; .NET: `FleetWithoutEvidenceException`), because that check ignores the host name and without evidence any enclave could answer for any other.

When GPU evidence accompanies the quote (confidential AI workloads), `SHA-256(gpu_evidence)` is appended to the input of `report_data` in both modes. The mutual direction works the same way: a server that requires an attested client answers `client_evidence: required`, and the client presents a quote for its own certificate bound to the connection with the label `EXPORTER-privasys-ratls-attest-v2-client`.

> Python's `ssl` module and .NET's `SslStream` expose no TLS exporter, so on those standard-library transports the two clients use **deterministic** mode; they verify the same certificate, chain and quote and only lack the per-connection binding. Each SDK has a second transport that exposes the exporter and makes challenge mode, re-attestation bound to the connection and the mutual leg available: Python uses [pyOpenSSL](https://www.pyopenssl.org/) automatically when it is installed (`pip install pyopenssl`), and .NET has the `Privasys.RaTls.BouncyCastle` project on [Bouncy Castle](https://www.bouncycastle.org/csharp/) (`options.UseBouncyCastle()`). Both then default to challenge mode.

Each verified connection is tagged `X-Privasys-Attestation: none|deterministic|challenge` so a caller or a log can tell which mode produced the verdict.

The chain check follows the mode. An attested connection must chain to the Privasys fleet anchors (or a CA you supply); a valid public-PKI certificate for the same name cannot stand in. A connection that asks for no evidence (`none`) is an ordinary TLS connection as far as the chain is concerned, so a host that is not an enclave (the identity provider, for instance) verifies against the public PKI with the usual hostname check. Every SDK exposes a `trust` option: `auto` (the default described here), `fleet` (refused without evidence), or `public` (refused with an attested mode).

**Production by default.** From v2.0.0 a client accepts the machines of the Privasys production platform only. To reach the test platform as well, set `AcceptDevelopmentFleet` in the Go SDK's `ratls.Options`, `accept_development_fleet` in Rust's `ConnectOptions`, `acceptDevelopmentFleet` in TypeScript's `RaTlsClientOptions`, `accept_development_fleet` in Python's `RaTlsClient`, or `AcceptDevelopmentFleet` in .NET's `RaTlsClientOptions`; without it a server of the test platform is refused with `ratls.ErrTestPlatform` (Rust: `is_test_platform`; TypeScript and Python: `TestPlatformError`; .NET: `TestPlatformException`). In the mobile FFI it is the boolean `accept_development_fleet` of `policy_json` and `options_json`, and the refusal has the error kind `test_platform`. The option widens the chain check and nothing else, so a development image still needs `AllowDebugImages` on the policy. The library reads it from no environment variable. `Client.TestPlatformAccepted()` and `CertInfo.TestPlatformAccepted` say whether a connection was opened with it.

Migration from 1.x, Go (Rust has the same changes, under `accept_development_fleet`, `privasys_trust_anchors` and `privasys_development_trust_anchors`; `fleet::EitherVerifier` is gone; TypeScript, Python and .NET change the same way: `privasysTrustAnchors()`, `PRIVASYS_TRUST_ANCHORS_PEM` and `PrivasysTrustAnchors.Load()` give the production CA only, and `privasysDevelopmentTrustAnchors()`, `PRIVASYS_DEVELOPMENT_TRUST_ANCHORS_PEM` and `PrivasysTrustAnchors.LoadDevelopment()` the test platform's):

- A client of the test platform sets `AcceptDevelopmentFleet: true` in the same change that takes v2.0.0.
- `PrivasysTrustAnchors()` returns the production CA only; `PrivasysDevelopmentTrustAnchors()` returns the test platform's.
- `AttestationNone` is refused with `TrustFleet`, `CACertPath` or `AcceptDevelopmentFleet`. To reach an enclave, use an attested mode.
- The import path does not change, and has no `/v2`. The module keeps the path `enclave-os-mini/clients/go` and is used through a `replace` in your `go.mod`, to a checkout or to a commit: `replace enclave-os-mini/clients/go => github.com/Privasys/ra-tls-clients/go <commit>`, which `go mod tidy` turns into a pseudo-version. The version tags name releases of the whole repository, so Go does not resolve them; take the commit the tag points to.

### Attestation servers

Only an attestation server verifies a quote: it checks the signature, the collateral and the TCB. The measurement and `report_data` checks this library makes first are necessary, but they never stand in for it. The rules, in the Go SDK (from v1.0.0) and the Rust library and its mobile FFI (Python, TypeScript and .NET follow, and until then keep their pre-1.0 behaviour):

- **Every listed server is asked**, with no stop after the first and no sampling, and **every one must confirm** the quote. A server that cannot be reached, times out, answers an error, a redirect or a non-success status, or answers something that does not parse refuses the connection. Servers that report the platform must agree on it.
- **There is always a server.** A policy with no base server is refused before anything is sent, and so is a connection opened in **None** mode. The only way to skip the servers is `MockQuoteVerification()`, which exists only in a build with the `ratls_mock` tag.
- **The base list belongs to the deployment, not to the app.** On the public Privasys platform it is Privasys's servers (`ratls.PrivasysServers`, built in). A private deployment's operator may replace it through `PRIVASYS_ATTESTATION_SERVERS` (comma-separated https URLs), which the runtime sets from the operator's configuration and overwrites in the app's environment; an empty value means Privasys's servers (`ratls.DeploymentBase`). App code adds servers (`QuoteVerification.AddExtra`) and never removes a base one.
- **A token goes only to its own server.** The Privasys bearer travels on the built-in entries; an added server gets none unless the caller gives it its own.
- Servers are reached over https (http only on a loopback address), with a deadline (10 s by default), never through a redirect, and never with TLS certificate checks turned off.

What this cannot do: an app's own code can still build its own `QuoteVerification`, and that choice is in its measured code for anyone to audit. Privasys components use `DeploymentBase`, or on the platform `ratls.PlatformVerification(ctx)`: it reads `PRIVASYS_CONTROL_PLANE_URL` (set by the runtime), proves the workload's identity to the control plane (`GET /api/v1/attestation/token`, the app-identity headers), and caches and renews the bearer, which goes to Privasys's servers only. The control plane's `attestation_server` is only ever added, never put in place of a base server. Off the platform it refuses.

Rust: `VerificationPolicy::quote_verification` is a `QuoteVerification` (`base`, `extra`, `add_extra`, `privasys_servers`, `deployment_base`, `StaticToken` or your own `TokenSource`); `QuoteVerificationConfig` is no longer public, and a `ratls_mock` feature alone has `mock_quote_verification()`. The mobile FFI's `ratls_verify` always verifies with Privasys's server and the device token (`device_unattested` without it), adds a named `attestation_server`, and refuses attestation "none", which is only for plain TLS with trust "public".

Migration from 0.x (Go): `QuoteVerification: &ratls.QuoteVerificationConfig{Endpoint: u, Token: t}` becomes `QuoteVerification: ratls.QuoteVerification{Base: ratls.PrivasysServers(ratls.StaticToken(t))}`, or `Base` from `ratls.DeploymentBase(...)`, plus `AddExtra` for any other server. Code that left `QuoteVerification` unset now refuses every connection until it names its servers. `CertInfo.QuoteVerifications` lists every server's verdict. **Versions before 1.0 skip the attestation server when none is configured.**


### Platform allow-list

A quote that verifies proves that a genuine TEE with the reported measurements signed it, not which machine it came from: evidence from any platform whose attestation key has not been revoked passes. A relying party that knows which machines it operates pins them with `AllowedPlatformIDs` on the verification policy (`allowed_platform_ids`, `allowedPlatformIds`, `AllowedPlatformIds` in the other SDKs): hex identifiers, case and separators ignored. The identity is read by the attestation server from the verified evidence and reported in its response: for Intel SGX and TDX the PCK certificate's Platform Instance ID (SGX extension `1.2.840.113741.1.13.1.6`, present on certificates issued by the PCK Platform CA), else its PPID; for AMD SEV-SNP the report's CHIP_ID. The list travels with the verify request, so the server enforces it too (`PLATFORM_NOT_ALLOWED`), and every SDK reads the identity from the PCK certificate inside the verified quote, cross-checks it with the server's report and enforces the list itself. A non-empty list needs quote verification and fails closed when no identity is available. The server also checks every PCK chain against Intel's CRLs, so a revoked platform never passes. Intel's Platform Ownership Endorsements will replace the list once a distribution channel exists. Details in [docs/platform-allow-list.md](docs/platform-allow-list.md).

### What the CLI Verifies

The Go CLI performs four verification steps on every connection:

1. **Certificate chain** — validates the server certificate against the Privasys intermediate CA (or a CA you supply).
2. **Evidence exchange** — obtains the quote on the connection in the requested mode.
3. **`report_data` binding** — recomputes the mode's `report_data` from the certificate (and the connection, in challenge mode) and confirms it matches the quote. This proves the TLS key was generated inside the TEE.
4. **Quote verification** — sends the raw quote to a remote attestation verification service that checks the cryptographic signature and certificate chain, and checks `quote_time` against the clock.

### SGX Format Detection

Both the Rust and Go clients automatically detect whether an SGX attestation blob is a **DCAP Quote v3** (with 48-byte `QuoteHeader`) or a **raw SGX Report** (from `sgx_create_report`, no header). This is determined by checking the first two bytes: DCAP Quote v3 starts with version `3` (LE), while raw Reports start with `CPUSVN[16]` which never decodes to `3`.

### Challenge Test Binary

Both Rust and Go include a `test_challenge` binary for integration testing:

```bash
# Rust
cd rust && cargo run --release --bin test_challenge -- <host> <port>

# Go
cd go && go build -o test_challenge ./cmd/test_challenge
./test_challenge <host> <port>
```

The binary connects in challenge mode, verifies the server's `report_data` against the certificate and the connection's exporter value, and sends a Ping.

### Test vectors

`tests/vectors/ratls-v2/` holds the `report_data`, message and exporter vectors every SDK checks in its test suite.


## How to Use

### CLI (Go)

The repository ships a Go CLI that connects, inspects the RA-TLS certificate, and verifies the quote.

#### Build

```bash
cd go

# Linux / macOS
go build -o ratls-cli .

# Windows
go build -o ratls-cli.exe .
```

Then run it directly:

```bash
./ratls-cli            # interactive mode
./ratls-cli --help     # non-interactive
```

#### Interactive mode

Run with no flags and the CLI prompts for each setting. Press Enter to accept the default:

```
$ cd go && go run .
--- RA-TLS Client Configuration ---
Press Enter to accept the default value shown in brackets.

  Host [machine-id.privasys.org]:
  Port [443]:
  CA certificate path (empty for the Privasys production CA):
  Privasys attestation server bearer token []:
  Attestation server URL to add to Privasys's (empty for none) []:
```

#### Non-interactive mode

Pass any flag to skip the prompts entirely:

```bash
go run . --host 10.0.0.5 --port 443
go run . --help
```

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | `machine-id.privasys.org` | Server host |
| `--port` | `443` | Server port |
| `--ca-cert` | *(empty)* | PEM CA certificate (empty for the Privasys production CA) |
| `--accept-development-fleet` | `false` | Accept the Privasys test platform in addition to production |
| `--attestation-server-url` | *(empty)* | An attestation server asked in addition to Privasys's (or the operator's) |
| `--attestation-server-bearer-token` | *(empty)* | Bearer token for Privasys's attestation server (required: without it the quote cannot be verified) |

### Client Libraries

Each language directory contains a standalone RA-TLS client library (no CLI, no framework dependency):

| Language | File | Import |
|----------|------|--------|
| Go | `go/ratls/client.go` | `enclave-os-mini/clients/go/ratls` |
| Rust | `rust/src/ratls_client.rs` | `ratls_client` (library crate) |
| Python | `python/ratls_client.py` | `from ratls_client import ...` (challenge mode and the mutual leg with `pip install pyopenssl`) |
| TypeScript | `typescript/ratls_client.ts` | `import { ... } from "./ratls_client.ts"` (Node 22.6+ type stripping) |
| C# (.NET) | `dotnet/RaTlsClient.cs` | `using Privasys.RaTls;` |
| C# (.NET), Bouncy Castle transport | `dotnet/BouncyCastle/` | `using Privasys.RaTls.BouncyCastle;` then `options.UseBouncyCastle()` (challenge mode and the mutual leg) |

Each library provides:
- TLS connection with optional CA certificate verification
- RA-TLS certificate inspection (SGX / TDX quote extraction, OID verification)
- Remote quote verification via HTTP
- Length-delimited framing and typed request/response helpers

### Post-quantum key exchange

Every Privasys runtime and gateway speaks TLS 1.3 and prefers the hybrid post-quantum key-exchange group X25519MLKEM768 (ML-KEM-768 combined with X25519). A client that offers the group gets it; a client that offers classical groups only is served with a classical group (X25519 when offered). Whether a client offers it depends on the TLS stack under each SDK:

| SDK | Offers X25519MLKEM768 when | Reports the negotiated group |
|-----|----------------------------|------------------------------|
| Go | The program's own `go.mod` has a `go` line of 1.24 or later (the line of the main module decides, not this library's) | `client.KeyExchangeGroup()` (built with Go 1.25 or later; empty before) |
| Rust | From v0.17.1 (rustls on aws-lc-rs), group listed first | `client.key_exchange_group()`; the mobile FFI results carry `key_exchange_group` |
| TypeScript | Node is built with OpenSSL 3.5 or later (Node 24; check `process.versions.openssl`). `keyExchangeGroups: "X25519MLKEM768"` accepts nothing else; `keyExchange: KeyExchange.RequireHybrid` does the same and fails with `ClassicalKeyExchangeError` | `client.keyExchangeGroup`; recent Node 24 releases name the hybrid group (24.22 does), earlier ones (24.12) name classical groups only |
| Python | The `ssl` module is linked to OpenSSL 3.5 or later (check `ssl.OPENSSL_VERSION`); the same holds for pyOpenSSL and the OpenSSL it loads | Not exposed by the SDK |
| C# (.NET), Bouncy Castle transport | Always: the transport lists the group first (Bouncy Castle 2.7.0) | `client.KeyExchangeGroup` |
| C# (.NET), `SslStream` | The operating system's TLS stack offers it: OpenSSL 3.5 or later on Linux. Windows Schannel did not offer it when measured (Windows 11, .NET 10, December 2026) | `client.KeyExchangeGroup` is empty |

To check a deployment, read the negotiated group where the SDK reports it, or restrict the client to the hybrid group and confirm that it connects.

**Requiring it.** In Go, `Options.KeyExchange: ratls.KeyExchangeRequireHybrid` offers X25519MLKEM768 alone and checks the negotiated group after the handshake; a server without it fails with `ratls.ErrClassicalKeyExchange`. That error is terminal: never answer it by connecting again with the default (`KeyExchangePrefer`), which is the downgrade the requirement exists to stop. It needs Go 1.25 or later (an older build refuses before dialling), and a manager tunnel (`EgressIdentity.Connect`) refuses it until the manager reports the group. It covers the connection to the target only: the library's own requests to the attestation servers and to the control plane use their `HTTPClient` (or Go's default transport, which prefers the hybrid group and accepts a classical one), so a caller that requires it there too passes an `HTTPClient` whose transport requires it. An owner's own attestation server may be classical. The default stays `KeyExchangePrefer`.

In Rust, `ConnectOptions { key_exchange: KeyExchange::RequireHybrid, .. }` does the same: X25519MLKEM768 is offered alone and checked after the handshake, and a server without it fails with an `io::Error` for which `ratls_client::is_classical_key_exchange` is true. The mobile FFI takes `"key_exchange": "require_hybrid"` in the `ratls_verify` policy and the `ratls_request_with` and `ratls_inspect_with` options, and fails with the error kind `classical_key_exchange`. The same rule holds: terminal, never answered by connecting again with `"prefer"`. In TypeScript, `keyExchange: KeyExchange.RequireHybrid` offers X25519MLKEM768 alone (it refuses before dialling on a Node whose OpenSSL is older than 3.5) and fails with `ClassicalKeyExchangeError`. Node before 24.22 does not name the hybrid group, so there the offer of that group alone is what holds. In .NET, `options.KeyExchange = KeyExchange.RequireHybrid` needs the Bouncy Castle transport (`options.UseBouncyCastle()`), which offers X25519MLKEM768 alone and reports the group; it fails with `ClassicalKeyExchangeException` (a `RaTlsException`). The `SslStream` transport can neither choose nor report the group, so it refuses `RequireHybrid` before dialling. Python cannot require it yet: its `ssl` module can neither choose the group list nor report the negotiated group.

### Vault clients

The Enclave Vaults clients, in Go and Rust, are in [enclave-vaults-client](https://github.com/Privasys/enclave-vaults-client). They build on this transport.

## Third-party dependencies

The Go and TypeScript clients rely exclusively on their standard libraries. The
Python and C#/.NET clients do too by default, and each has an optional transport
on a third-party TLS stack that exposes the RFC 8446 exporter (challenge mode,
re-attestation bound to the connection, the mutual leg):

| Library | License | Usage |
|---------|---------|-------|
| [pyOpenSSL](https://github.com/pyca/pyopenssl) (optional, Python) | Apache 2.0 | TLS 1.3 client with the exporter; used automatically when installed |
| [Bouncy Castle C#](https://github.com/bcgit/bc-csharp) (optional, .NET) | MIT | TLS 1.3 client with the exporter; `Privasys.RaTls.BouncyCastle` project |

The **Rust** client has the following dependencies:

| Library | License | Usage |
|---------|---------|-------|
| [rustls](https://github.com/rustls/rustls) | Apache 2.0 / MIT / ISC | TLS 1.3 client (upstream; the exporter feeds the challenge binding) |
| [ring](https://github.com/briansmith/ring) | ISC | Cryptographic primitives |
| [x509-parser](https://github.com/rusticata/x509-parser) | Apache 2.0 / MIT | X.509 certificate parsing |
| [ureq](https://github.com/algesten/ureq) | Apache 2.0 / MIT | HTTP client for quote verification |
| [serde](https://github.com/serde-rs/serde) / serde_json | Apache 2.0 / MIT | JSON serialization |
| [base64](https://github.com/marshallpierce/rust-base64) | Apache 2.0 / MIT | Base64 encoding |
| [hex](https://github.com/KokaKiwi/rust-hex) | Apache 2.0 / MIT | Hex encoding |
| [rustls-pemfile](https://github.com/rustls/pemfile) | Apache 2.0 / MIT / ISC | PEM file parsing |

Full license texts are in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES).

## Contributing

Contributions are welcome! Please open issues or pull requests for bug reports, feature requests, or improvements. For security issues, see [SECURITY.md](SECURITY.md).

## License

This project is licensed under the **GNU Affero General Public License v3.0** (AGPL-3.0).

You are free to use, modify, and distribute this software under the terms of the AGPL-3.0. Any modified versions or services built on this software that are accessible over a network **must** make the complete source code available under the same license.

### Commercial Licensing

For commercial, closed-source, or proprietary use that is not compatible with the AGPL-3.0, a separate **commercial license** is available.

Please contact **legal@privasys.org** for licensing enquiries.
