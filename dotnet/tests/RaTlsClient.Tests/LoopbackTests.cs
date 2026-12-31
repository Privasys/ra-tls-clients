// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xunit;
using static Privasys.RaTls.Tests.TestSupport;

namespace Privasys.RaTls.Tests;

/// <summary>The whole client flow against the loopback server: handshake, chain check, exchange, verification, tag, re-attestation.</summary>
public class LoopbackTests
{
    private static readonly byte[] AppId = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();

    private static readonly VerificationPolicy TdxPolicy = new(TeeType.Tdx,
        MrTd: Rep(0xAA, 48), Rtmr1: Rep(0xB1, 48), Rtmr2: Rep(0xB2, 48),
        ExpectedOids: new[] { new ExpectedOid(Oids.WorkloadAppID, AppId) });

    private static Chain EnclaveChain() => MakeChain(new[]
    {
        PrivasysExt(Oids.ImageProfile, "production"),
        PrivasysExt(Oids.WorkloadAppID, AppId),
    });

    private static RaTlsClient Client(FakeServer server, Chain chain, Action<RaTlsClientOptions>? configure = null)
    {
        var options = new RaTlsClientOptions { TrustAnchors = chain.Anchors, Framing = server.Framing, TimeoutMs = 10_000 };
        configure?.Invoke(options);
        return new RaTlsClient("127.0.0.1", server.Port, options);
    }

    [Fact]
    public void DeterministicOverHttp()
    {
        using var chain = EnclaveChain();
        using var server = new FakeServer(chain);
        server.Start();
        using var client = Client(server, chain);
        client.Connect();
        Assert.Null(server.Error);

        Assert.Equal("Tls13", client.TlsVersion);
        Assert.Equal(AttestationMode.Deterministic, client.AttestationMode);
        Assert.Equal("deterministic", client.AttestationTag);
        Assert.Equal("deterministic", server.RecordedTag);
        Assert.NotNull(client.Evidence);
        Assert.Equal("tdx", client.Evidence!.Tee);
        Assert.Equal(17, client.Evidence.QuoteTimeRaw.Length);

        var unverified = client.InspectCertificate();
        Assert.Equal(AttestationMode.Deterministic, unverified.Attestation);
        Assert.NotNull(unverified.Quote);
        Assert.Null(unverified.QuoteVerification);

        var info = client.VerifyCertificate(TdxPolicy);
        Assert.Equal(AttestationMode.Deterministic, info.Attestation);
        Assert.Same(client.Evidence, info.Evidence);
        Assert.Equal(chain.Leaf.Thumbprint, client.PeerCertificate!.Thumbprint);

        // The workload sees the tag; /healthz is chunked to exercise the decoder.
        var health = client.Healthz();
        Assert.Equal("ok", health["status"].GetString());
        Assert.Equal("deterministic", health["attestation"].GetString());
        var (status, echoed) = client.HttpDo("POST", "/data", Encoding.UTF8.GetBytes("{\"x\":1}"));
        Assert.Equal(200, status);
        Assert.Equal("{\"x\":1}", Encoding.UTF8.GetString(echoed));

        // Re-attestation on the same connection re-verifies against the last policy.
        var again = client.Reattest();
        Assert.NotNull(again);
        Assert.Equal(2, server.AttestCount);
        Assert.Contains("MRTD mismatch", Assert.Throws<RaTlsException>(() => client.VerifyCertificate(TdxPolicy with { MrTd = Rep(1, 48) })).Message);
    }

    [Fact]
    public void DeterministicOverRawFrames()
    {
        using var chain = EnclaveChain();
        using var server = new FakeServer(chain, AttestFraming.Raw);
        server.Start();
        using var client = Client(server, chain);
        client.Connect();
        Assert.Null(server.Error);
        Assert.Equal("deterministic", client.AttestationTag);
        client.VerifyCertificate(TdxPolicy);
        // The protocol after the exchange: frames echoed by the server.
        client.SendFrame(Encoding.ASCII.GetBytes("kmip"));
        Assert.Equal("kmip", Encoding.ASCII.GetString(client.ReceiveFrame()));
        Assert.Contains("reconnect", Assert.Throws<RaTlsException>(() => client.Reattest()).Message);
    }

    [Fact]
    public void ChallengeWithASuppliedExporter()
    {
        using var chain = EnclaveChain();
        using var server = new FakeServer(chain);
        server.Start();
        var relayed = Rep(0xC0, 32);
        using var client = Client(server, chain, o =>
        {
            o.Attestation = AttestationMode.Challenge;
            o.Exporter = StubExporter;
            o.Context = relayed; // a context chosen elsewhere, relayed verbatim
        });
        client.Connect();
        Assert.Null(server.Error);
        Assert.Equal("challenge", client.AttestationTag);
        Assert.Equal("challenge", server.RecordedTag);
        Assert.Equal(relayed, client.Evidence!.Context);
        Assert.Equal(StubExporter(RaTlsAttest.ExporterLabelServer, relayed, 32), client.Evidence.Hctx);
        var info = client.VerifyCertificate(TdxPolicy);
        Assert.Equal(AttestationMode.Challenge, info.Attestation);
        // A fresh context each time.
        var first = client.Evidence.Context.ToArray();
        client.Reattest();
        Assert.NotEqual(first, client.Evidence!.Context);
        Assert.Equal(2, server.AttestCount);
    }

    [Fact]
    public void ChallengeWithoutAnExporterIsNotSupported()
    {
        using var chain = EnclaveChain();
        using var server = new FakeServer(chain);
        server.Start();
        using var client = Client(server, chain, o => o.Attestation = AttestationMode.Challenge);
        var e = Assert.Throws<NotSupportedException>(() => client.Connect());
        Assert.Contains("exporter", e.Message);
        Assert.Contains("Deterministic", e.Message);
        Assert.Equal(0, server.AttestCount);

        using var server2 = new FakeServer(chain);
        server2.Start();
        using var badContext = Client(server2, chain, o =>
        {
            o.Attestation = AttestationMode.Challenge;
            o.Exporter = StubExporter;
            o.Context = Rep(1, 16);
        });
        Assert.Contains("32 bytes", Assert.Throws<RaTlsException>(() => badContext.Connect()).Message);
    }

    [Fact]
    public void NoneVerifiesExtensionsOnly()
    {
        using var chain = EnclaveChain();
        using var server = new FakeServer(chain);
        server.Start();
        using var client = Client(server, chain, o =>
        {
            o.Attestation = AttestationMode.None;
            o.TrustAnchors = null;
            o.Transport = () => new PublicRootTransport(SslStreamTransport.Create(), chain.Root);
        });
        client.Connect();
        Assert.Equal("none", client.AttestationTag);
        Assert.Null(client.Evidence);
        var info = client.VerifyCertificate(TdxPolicy);
        Assert.Equal(AttestationMode.None, info.Attestation);
        Assert.Null(info.Quote);
        Assert.Contains("mode none", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(client.PeerCertificate!, client.Evidence, TdxPolicy)).Message);
        Assert.Equal("none", client.Healthz()["attestation"].GetString());
        Assert.Equal(0, server.AttestCount);
        Assert.Throws<RaTlsException>(() => client.Reattest());
    }

    [Fact]
    public void ServerFailuresCloseTheConnection()
    {
        using var chain = EnclaveChain();

        using (var server = new FakeServer(chain) { Handler = _ => (404, "404 page not found") })
        {
            server.Start();
            using var client = Client(server, chain);
            Assert.Contains("no RA-TLS v2 evidence endpoint", Assert.Throws<RaTlsException>(() => client.Connect()).Message);
            Assert.Throws<InvalidOperationException>(() => client.Stream);
        }

        using (var server = new FakeServer(chain)
        {
            Handler = req => (200, JsonSerializer.Serialize(new
            {
                v = 2, mode = "challenge", tee = "tdx", quote = Base64Url.Encode(TdxQuoteWith(Rep(1, 64))), gpu_evidence = (string?)null,
                quote_time = DateTime.UtcNow.ToString(RaTlsAttest.QuoteTimeLayout, System.Globalization.CultureInfo.InvariantCulture), client_evidence = "none",
            })),
        })
        {
            server.Start();
            using var client = Client(server, chain);
            Assert.Contains("mode \"challenge\", requested \"deterministic\"", Assert.Throws<RaTlsException>(() => client.Connect()).Message);
        }

        using (var server = new FakeServer(chain) { Handler = _ => (503, "{\"v\":2,\"error\":\"quote provider unavailable\"}") })
        {
            server.Start();
            using var client = Client(server, chain);
            Assert.Contains("attest failed (503)", Assert.Throws<RaTlsException>(() => client.Connect()).Message);
        }
    }

    [Fact]
    public void WrongReportDataFailsVerification()
    {
        using var chain = EnclaveChain();
        // A server that answers with a quote minted for another key.
        using var server = new FakeServer(chain)
        {
            Handler = req => (200, JsonSerializer.Serialize(new
            {
                v = 2, mode = "deterministic", tee = "tdx", quote = Base64Url.Encode(TdxQuoteWith(Rep(1, 64))), gpu_evidence = (string?)null,
                quote_time = DateTime.UtcNow.ToString(RaTlsAttest.QuoteTimeLayout, System.Globalization.CultureInfo.InvariantCulture), client_evidence = "none",
            })),
        };
        server.Start();
        using var client = Client(server, chain);
        client.Connect();
        Assert.Contains("report_data mismatch", Assert.Throws<RaTlsException>(() => client.VerifyCertificate(TdxPolicy)).Message);
    }

    [Fact]
    public void UntrustedChainFailsTheHandshake()
    {
        using var chain = EnclaveChain();
        using var otherFleet = MakeChain();
        using var server = new FakeServer(chain);
        server.Start();
        using var client = new RaTlsClient("127.0.0.1", server.Port, new RaTlsClientOptions { TrustAnchors = otherFleet.Anchors });
        var e = Assert.Throws<RaTlsException>(() => client.Connect());
        Assert.Contains("fleet anchor", e.Message);
        Assert.Equal(0, server.AttestCount);
    }

    // -- trust modes: fleet, public, auto ----------------------------------------

    /// <summary>Connects to a fresh server with the given options and returns the handshake failure.</summary>
    private static RaTlsException RefusedAtHandshake(Chain serverChain, RaTlsClientOptions options)
    {
        using var server = new FakeServer(serverChain);
        server.Start();
        using var client = new RaTlsClient("127.0.0.1", server.Port, options);
        var e = Assert.Throws<RaTlsException>(() => client.Connect());
        Assert.Null(client.TrustResolved);
        Assert.Equal(0, server.AttestCount);
        return e;
    }

    // -- development fleet ---------------------------------------------------------

    [Fact]
    public void DevelopmentFleetIsAcceptedOnlyOnRequest()
    {
        using var chain = EnclaveChain();
        using var other = MakeChain();
        RaTlsClient Dial(FakeServer server, X509Certificate2Collection production, X509Certificate2Collection development, bool accept = false, X509Certificate2Collection? own = null)
            => new("127.0.0.1", server.Port, new RaTlsClientOptions { AcceptDevelopmentFleet = accept, TrustAnchors = own }) { AnchorSets = (production, development) };

        // The server is on the test platform: refused by default, and the error says so.
        using (var server = new FakeServer(chain))
        {
            server.Start();
            using var client = Dial(server, other.Anchors, chain.Anchors);
            var e = Assert.Throws<TestPlatformException>(() => client.Connect());
            Assert.Equal("RA-TLS: this server is on the Privasys test platform, and this client accepts production only. To accept the test platform, set AcceptDevelopmentFleet.", e.Message);
            Assert.Null(client.TrustResolved);
            Assert.Equal(0, server.AttestCount);
        }
        // Accepted with the option, which the result shows; the option keeps production.
        foreach (var (production, development) in new[] { (other.Anchors, chain.Anchors), (chain.Anchors, other.Anchors) })
        {
            using var server = new FakeServer(chain);
            server.Start();
            using var client = Dial(server, production, development, accept: true);
            client.Connect();
            Assert.True(client.TestPlatformAccepted);
            Assert.True(client.VerifyCertificate(TdxPolicy).TestPlatformAccepted);
        }
        // A production client does not carry the mark.
        using (var server = new FakeServer(chain))
        {
            server.Start();
            using var client = Dial(server, chain.Anchors, other.Anchors);
            client.Connect();
            Assert.False(client.TestPlatformAccepted);
            Assert.False(client.VerifyCertificate(TdxPolicy).TestPlatformAccepted);
        }
        // Any other chain keeps its ordinary error, with the option too, and so does a caller's CA.
        foreach (var (development, accept, own) in new[] { (other.Anchors, false, null), (other.Anchors, true, null), (chain.Anchors, false, other.Anchors) })
        {
            using var server = new FakeServer(chain);
            server.Start();
            using var client = Dial(server, other.Anchors, development, accept, own);
            var e = Assert.Throws<RaTlsException>(() => client.Connect());
            Assert.Contains("fleet anchor", e.Message);
        }
    }

    [Fact]
    public void AcceptDevelopmentFleetIsNotCombinedWithOtherAnchors()
    {
        using var chain = EnclaveChain();
        foreach (var options in new[]
        {
            new RaTlsClientOptions { AcceptDevelopmentFleet = true, TrustAnchors = chain.Anchors },
            new RaTlsClientOptions { AcceptDevelopmentFleet = true, CaCertPath = "anchor.pem" },
        })
            Assert.Contains("AcceptDevelopmentFleet", Assert.Throws<ArgumentException>(() => new RaTlsClient("127.0.0.1", 1, options)).Message);
    }

    [Fact]
    public void PublicTrustNeverCarriesAnAttestedModeOrFleetAnchors()
    {
        using var chain = EnclaveChain();
        // Deterministic is the default mode: Public alone is already a downgrade.
        Assert.Contains("attestation mode Deterministic", Assert.Throws<ArgumentException>(
            () => new RaTlsClient("127.0.0.1", 1, new RaTlsClientOptions { Trust = TrustMode.Public })).Message);
        Assert.Contains("attestation mode Challenge", Assert.Throws<ArgumentException>(
            () => new RaTlsClient("127.0.0.1", 1, new RaTlsClientOptions { Trust = TrustMode.Public, Attestation = AttestationMode.Challenge, Exporter = StubExporter })).Message);
        foreach (var options in new[]
        {
            new RaTlsClientOptions { TrustAnchors = chain.Anchors }, new RaTlsClientOptions { CaCertPath = "anchor.pem" },
            new RaTlsClientOptions { Trust = TrustMode.Fleet }, new RaTlsClientOptions { AcceptDevelopmentFleet = true },
            new RaTlsClientOptions { Trust = TrustMode.Public, TrustAnchors = chain.Anchors },
        })
        {
            options.Attestation = AttestationMode.None;
            Assert.Contains("needs an attested mode", Assert.Throws<ArgumentException>(() => new RaTlsClient("127.0.0.1", 1, options)).Message);
        }

        using var ok = new RaTlsClient("127.0.0.1", 1, new RaTlsClientOptions { Trust = TrustMode.Public, Attestation = AttestationMode.None });
        Assert.Equal(TrustMode.Public, ok.TrustMode);
        Assert.Null(ok.TrustResolved);
        Assert.Equal(TrustMode.Auto, new RaTlsClient("127.0.0.1", 1).TrustMode);
        // Options are mutable: Connect re-checks them.
        ok.Options.Attestation = AttestationMode.Deterministic;
        Assert.Throws<ArgumentException>(() => ok.Connect());
    }

    [Fact]
    public void WithoutEvidenceThePublicPkiDecides()
    {
        using var chain = EnclaveChain();
        using var other = MakeChain();
        RaTlsClient Dial(FakeServer server, TrustMode trust, string? name = null)
        {
            var options = new RaTlsClientOptions { Attestation = AttestationMode.None, Trust = trust, ServerName = name };
            var inner = options.Transport ?? SslStreamTransport.Create;
            options.Transport = () => new PublicRootTransport(inner(), chain.Root);
            return new("127.0.0.1", server.Port, options);
        }
        foreach (var trust in new[] { TrustMode.Auto, TrustMode.Public })
        {
            using (var server = new FakeServer(chain))
            {
                server.Start();
                using var client = Dial(server, trust);
                client.Connect();
                Assert.Null(server.Error);
                Assert.Equal(trust, client.TrustMode);
                Assert.Equal(TrustMode.Public, client.TrustResolved);
                Assert.Equal("none", client.Healthz()["attestation"].GetString());
                Assert.Equal(0, server.AttestCount);
            }
            using (var server = new FakeServer(chain))
            {
                server.Start();
                using var client = Dial(server, trust, "other.test");
                Assert.Contains("RemoteCertificateNameMismatch", Assert.Throws<RaTlsException>(() => client.Connect()).Message);
            }
            // A fleet certificate is refused, of either platform.
            foreach (var (production, development) in new[] { (chain.Anchors, other.Anchors), (other.Anchors, chain.Anchors) })
            {
                using var server = new FakeServer(chain);
                server.Start();
                using var client = new RaTlsClient("127.0.0.1", server.Port, new RaTlsClientOptions { Attestation = AttestationMode.None, Trust = trust }) { AnchorSets = (production, development) };
                Assert.StartsWith("RA-TLS: this server is a Privasys enclave", Assert.Throws<FleetWithoutEvidenceException>(() => client.Connect()).Message);
                Assert.Null(client.TrustResolved);
                Assert.Equal(0, server.AttestCount);
            }
        }
    }

    [Fact]
    public void SelfSignedServerIsRefusedInEveryMode()
    {
        using var fleet = EnclaveChain();
        using var selfSigned = MakeSelfSigned();
        var fleetCases = new Func<RaTlsClientOptions>[]
        {
            () => new RaTlsClientOptions(),                                                     // deterministic, embedded anchors
            () => new RaTlsClientOptions { Attestation = AttestationMode.Challenge, Exporter = StubExporter },
            () => new RaTlsClientOptions { TrustAnchors = fleet.Anchors },                       // deterministic, caller anchors
            () => new RaTlsClientOptions { Trust = TrustMode.Fleet },
        };
        foreach (var make in fleetCases)
            Assert.Contains("fleet anchor", RefusedAtHandshake(selfSigned, make()).Message);
        // Without evidence: the system verdict alone.
        foreach (var trust in new[] { TrustMode.Auto, TrustMode.Public })
            Assert.Contains("public PKI verification failed", RefusedAtHandshake(selfSigned, new RaTlsClientOptions { Attestation = AttestationMode.None, Trust = trust }).Message);
    }

    [Fact]
    public void V1LeafIsRejectedByTheVerifier()
    {
        using var chain = MakeChain(new[] { PrivasysExt(Oids.TDXQuote, Encoding.ASCII.GetBytes("  old evidence")) });
        using var server = new FakeServer(chain);
        server.Start();
        using var client = Client(server, chain);
        client.Connect();
        Assert.True(client.InspectCertificate().V1Leaf);
        Assert.Contains("v1", Assert.Throws<RaTlsException>(() => client.VerifyCertificate(new VerificationPolicy(TeeType.Tdx))).Message);
    }
}
