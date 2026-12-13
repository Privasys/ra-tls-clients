// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

using System.Net;
using System.Text;
using Xunit;
using static Privasys.RaTls.Tests.TestSupport;

namespace Privasys.RaTls.Tests;

/// <summary>A debug enclave or TD is refused locally, before any attestation server is asked.</summary>
public class DebugTests
{
    private static byte[] Set(byte[] b, int off, byte v)
    {
        var c = (byte[])b.Clone();
        c[off] = v;
        return c;
    }

    private static byte[] RawReport()
    {
        var r = new byte[SgxQuoteLayout.ReportSize];
        r[0] = 1;
        return r;
    }

    [Fact]
    public void TheDebugBitIsReadWhereEachFormatKeepsIt()
    {
        var sgx = SgxQuoteWith(new byte[64]);
        var tdx = TdxQuoteWith(new byte[64]);
        var accepted = new (TeeType, byte[])[]
        {
            (TeeType.Sgx, sgx),
            (TeeType.Sgx, Set(sgx, SgxQuoteLayout.AttributesFlagsOff, 0x01)), // INIT
            (TeeType.Sgx, RawReport()),
            (TeeType.Sgx, Set(RawReport(), SgxQuoteLayout.ReportAttributesFlagsOff, 0x01)),
            (TeeType.Tdx, tdx),
            (TeeType.Tdx, Set(tdx, TdxQuoteLayout.TdAttributesOff, 0x02)),
            (TeeType.SevSnp, Rep(0xFF, 16)),
        };
        foreach (var (tee, raw) in accepted)
            RaTlsVerifier.RefuseDebug(tee, raw);

        var refused = new (TeeType, byte[])[]
        {
            (TeeType.Sgx, Set(sgx, SgxQuoteLayout.AttributesFlagsOff, 0x03)),
            (TeeType.Sgx, Set(RawReport(), SgxQuoteLayout.ReportAttributesFlagsOff, 0x02)),
            (TeeType.Tdx, Set(tdx, TdxQuoteLayout.TdAttributesOff, 0x01)),
            (TeeType.Sgx, new byte[] { 3, 0, 0, 0, 0, 0 }),
            (TeeType.Tdx, Rep(4, 100)),
        };
        foreach (var (tee, raw) in refused)
            Assert.Throws<RaTlsException>(() => RaTlsVerifier.RefuseDebug(tee, raw));
    }

    /// <summary>An attestation server that answers OK and counts the requests.</summary>
    private sealed class CountingServer : IDisposable
    {
        private readonly HttpListener _listener = new();
        private int _hits;
        public int Hits => Volatile.Read(ref _hits);
        public string Url { get; }

        public CountingServer()
        {
            var l = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            Url = $"http://127.0.0.1:{port}/api/verify";
            _listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            _listener.Start();
            _ = Task.Run(Loop);
        }

        private async Task Loop()
        {
            while (_listener.IsListening)
            {
                HttpListenerContext ctx;
                try { ctx = await _listener.GetContextAsync(); } catch (Exception) { return; }
                Interlocked.Increment(ref _hits);
                var bytes = Encoding.UTF8.GetBytes("{\"status\":\"OK\"}");
                ctx.Response.ContentType = "application/json";
                ctx.Response.ContentLength64 = bytes.Length;
                await ctx.Response.OutputStream.WriteAsync(bytes);
                ctx.Response.Close();
            }
        }

        public void Dispose() { try { _listener.Stop(); } catch (Exception) { } }
    }

    [Theory]
    [InlineData("sgx")]
    [InlineData("tdx")]
    public void VerifyEvidenceRefusesADebugEnclaveBeforeAnyServer(string family)
    {
        using var server = new CountingServer();
        using var chain = MakeChain(new[] { PrivasysExt(Oids.ImageProfile, "production") });
        var spki = chain.Leaf.PublicKey.ExportSubjectPublicKeyInfo();
        var quoteTime = DateTime.UtcNow.ToString(RaTlsAttest.QuoteTimeLayout, System.Globalization.CultureInfo.InvariantCulture);
        var ev = new Evidence { Mode = AttestationMode.Deterministic, Tee = family, QuoteTimeRaw = quoteTime, QuoteTime = DateTime.UtcNow };
        var rd = RaTlsVerifier.ExpectedReportData(spki, ev);
        var sgx = family == "sgx";
        ev.Quote = sgx ? SgxQuoteWith(rd) : TdxQuoteWith(rd);
        var (off, bit) = sgx ? (SgxQuoteLayout.AttributesFlagsOff, (byte)0x02) : (TdxQuoteLayout.TdAttributesOff, (byte)0x01);
        var policy = new VerificationPolicy(sgx ? TeeType.Sgx : TeeType.Tdx, QuoteVerification: new QuoteVerificationConfig(server.Url));

        RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, policy);
        Assert.Equal(1, server.Hits);

        var dbg = new Evidence { Mode = ev.Mode, Tee = ev.Tee, QuoteTimeRaw = ev.QuoteTimeRaw, QuoteTime = ev.QuoteTime, Quote = Set(ev.Quote, off, (byte)(ev.Quote[off] | bit)) };
        var e = Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, dbg, policy));
        Assert.Contains("debug", e.Message);
        Assert.Equal(1, server.Hits);
    }

    [Fact]
    public void ADebugDependencyPeerIsRefused()
    {
        var raw = new byte[SgxQuoteLayout.ReportSize];
        raw.AsSpan(SgxQuoteLayout.ReportMrEnclaveOff, 32).Fill(0xB2);
        var entry = new DependencyEntry("B", new[] { new DepMeasurement(Sgx: ToHex(Rep(0xB2, 32))) }, Array.Empty<ExpectedOid>());
        var peer = new CertInfo { Quote = new QuoteInfo(Oids.SGXQuote, "SGX Quote", false, raw) };
        DependencySets.MatchDependency(peer, TeeType.Sgx, entry);

        var debug = peer with { Quote = peer.Quote with { Raw = Set(raw, SgxQuoteLayout.ReportAttributesFlagsOff, 0x02) } };
        var e = Assert.Throws<RaTlsException>(() => DependencySets.MatchDependency(debug, TeeType.Sgx, entry));
        Assert.Contains("debug SGX enclave", e.Message);
    }
}
