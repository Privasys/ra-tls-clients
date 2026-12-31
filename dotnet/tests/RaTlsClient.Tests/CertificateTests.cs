// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;
using static Privasys.RaTls.Tests.TestSupport;

namespace Privasys.RaTls.Tests;

/// <summary>Certificate inspection, policy verification, the fleet chain check and dependency sets.</summary>
public class CertificateTests
{
    private static readonly byte[] AppId = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();

    private static Evidence ChallengeEvidence(X509Certificate2 leaf, string tee = "tdx", byte[]? hctx = null)
    {
        var ev = new Evidence
        {
            Mode = AttestationMode.Challenge, Tee = tee, Context = Rep(7, 32), Hctx = hctx ?? Rep(9, 32), QuoteTimeRaw = "2026-09-04T10:15Z",
        };
        ev.Quote = TdxQuoteWith(RaTlsVerifier.ExpectedReportData(RaTlsCertInspector.SpkiDerOf(leaf), ev));
        return ev;
    }

    [Fact]
    public void InspectMarksV1LeafAndCollectsPrivasysArc()
    {
        foreach (var oid in new[] { Oids.TDXQuote, Oids.SGXQuote })
        {
            using var chain = MakeChain(new[] { PrivasysExt(oid, Encoding.ASCII.GetBytes("\u0004\u0000 evidence")) });
            var info = RaTlsCertInspector.Inspect(chain.Leaf);
            Assert.True(info.V1Leaf);
            Assert.NotNull(info.Quote);
            Assert.Contains("v1", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyCertificateExtensions(chain.Leaf, new VerificationPolicy(TeeType.Tdx))).Message);
        }

        using var v2 = MakeChain(new[]
        {
            PrivasysExt(Oids.WorkloadAppID, AppId),
            PrivasysExt(Oids.WorkloadModelDigest, Rep(0x5A, 32)),
            PrivasysExt(Oids.ImageProfile, "production"),
        });
        var v2Info = RaTlsCertInspector.Inspect(v2.Leaf);
        Assert.False(v2Info.V1Leaf);
        Assert.Null(v2Info.Quote);
        Assert.Equal(AttestationMode.None, v2Info.Attestation);
        Assert.Equal(3, v2Info.CustomOids.Count);
        var app = v2Info.CustomOids.Single(o => o.Oid == Oids.WorkloadAppID);
        Assert.Equal("Workload App ID", app.Label);
        Assert.Equal(AppId, app.Value);
        Assert.Equal("Model Digest", v2Info.CustomOids.Single(o => o.Oid == Oids.WorkloadModelDigest).Label);
        Assert.Equal("Policy Digest", Oids.Label(Oids.WorkloadPolicyDigest));
        Assert.Equal("App-defined extension 99", Oids.Label(Oids.AppExtensionArcPrefix + "99"));
        Assert.Equal(ToHex(SHA256.HashData(v2.Leaf.PublicKey.ExportSubjectPublicKeyInfo())), v2Info.PubKeySha256);
        Assert.Contains(Oids.WorkloadAppID, v2Info.Extensions);
        var ok = RaTlsVerifier.VerifyCertificateExtensions(v2.Leaf, new VerificationPolicy(TeeType.Tdx, ExpectedOids: new[] { new ExpectedOid(Oids.WorkloadAppID, AppId) }));
        Assert.Null(ok.Evidence);
    }

    [Fact]
    public void VerifyEvidencePredictsReportData()
    {
        using var chain = MakeChain(new[] { PrivasysExt(Oids.ImageProfile, "production"), PrivasysExt(Oids.WorkloadAppID, AppId) });
        var ev = ChallengeEvidence(chain.Leaf);
        var policy = new VerificationPolicy(TeeType.Tdx, MrTd: Rep(0xAA, 48), Rtmr1: Rep(0xB1, 48), Rtmr2: Rep(0xB2, 48),
            ExpectedOids: new[] { new ExpectedOid(Oids.WorkloadAppID, AppId) });

        var info = RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, policy);
        Assert.Equal(AttestationMode.Challenge, info.Attestation);
        Assert.Same(ev, info.Evidence);
        Assert.NotNull(info.Quote);
        Assert.Equal(Oids.TDXQuote, info.Quote!.Oid);
        Assert.Equal((ushort)4, info.Quote.Version);
        Assert.Equal(RaTlsVerifier.QuoteReportData("tdx", ev.Quote), info.Quote.ReportData);

        // A quote minted for another connection (other exporter value) fails.
        var other = ChallengeEvidence(chain.Leaf, hctx: Rep(10, 32));
        other.Hctx = Rep(9, 32);
        Assert.Contains("report_data mismatch", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, other, policy)).Message);
        // Wrong family against the policy.
        Assert.Contains("expected sgx evidence", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, new VerificationPolicy(TeeType.Sgx))).Message);
        // No evidence at all.
        Assert.Contains("mode none", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, null, policy)).Message);
        // tdx-gpu needs gpu_evidence.
        var gpuless = ChallengeEvidence(chain.Leaf, tee: "tdx-gpu");
        Assert.Contains("without gpu_evidence", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, gpuless, policy)).Message);
        // NvidiaGpu is not a primary family.
        Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, new VerificationPolicy(TeeType.NvidiaGpu)));
        // Measurement pins.
        Assert.Contains("MRTD mismatch", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, policy with { MrTd = Rep(0xAB, 48) })).Message);
        Assert.Contains("RTMR2 mismatch", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, policy with { Rtmr2 = Rep(0, 48) })).Message);
        // Expected OID mismatch and absence.
        Assert.Contains("mismatch", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, policy with { ExpectedOids = new[] { new ExpectedOid(Oids.WorkloadAppID, Rep(0, 16)) } })).Message);
        Assert.Contains("not found", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, policy with { ExpectedOids = new[] { new ExpectedOid(Oids.WorkloadCodeHash, Rep(0, 32)) } })).Message);
        // Mock quotes never verify.
        var mock = ChallengeEvidence(chain.Leaf);
        mock.Quote = Encoding.ASCII.GetBytes("MOCK_QUOTE:").Concat(mock.Quote).ToArray();
        Assert.Contains("MOCK", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, mock, policy)).Message);
    }

    [Fact]
    public void DeterministicEvidenceAndGpuFoldVerify()
    {
        using var chain = MakeChain();
        var spki = RaTlsCertInspector.SpkiDerOf(chain.Leaf);
        var ev = new Evidence { Mode = AttestationMode.Deterministic, Tee = "tdx-gpu", QuoteTimeRaw = "2026-09-04T10:15Z", GpuEvidence = Encoding.ASCII.GetBytes("gpu") };
        ev.Quote = TdxQuoteWith(RaTlsVerifier.ExpectedReportData(spki, ev));
        var info = RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, new VerificationPolicy(TeeType.Tdx));
        Assert.Equal(AttestationMode.Deterministic, info.Attestation);
        Assert.Equal(ev.GpuEvidence, info.GpuEvidence);
        // Dropping the GPU fold changes report_data.
        ev.GpuEvidence = null;
        Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, new VerificationPolicy(TeeType.Tdx)));
    }

    [Fact]
    public void ImageProfilePolicy()
    {
        using var dev = MakeChain(new[] { PrivasysExt(Oids.ImageProfile, "dev") });
        var ev = ChallengeEvidence(dev.Leaf);
        Assert.Contains("\"dev\" image", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyEvidence(dev.Leaf, ev, new VerificationPolicy(TeeType.Tdx))).Message);
        RaTlsVerifier.VerifyEvidence(dev.Leaf, ev, new VerificationPolicy(TeeType.Tdx, AllowDebugImages: true));
        Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyCertificateExtensions(dev.Leaf, new VerificationPolicy(TeeType.Tdx)));
        RaTlsVerifier.VerifyCertificateExtensions(dev.Leaf, new VerificationPolicy(TeeType.Tdx, AllowDebugImages: true));
        // No extension: accepted either way.
        using var plain = MakeChain();
        RaTlsVerifier.VerifyCertificateExtensions(plain.Leaf, new VerificationPolicy(TeeType.Tdx));
    }

    [Fact]
    public void SgxMeasurementsAndFormats()
    {
        var rd = Rep(1, 64);
        var quote = SgxQuoteWith(rd);
        RaTlsVerifier.VerifyMeasurements(quote, new VerificationPolicy(TeeType.Sgx, MrEnclave: Rep(0xA1, 32), MrSigner: Rep(0xA2, 32)));
        Assert.Contains("MRSIGNER mismatch", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyMeasurements(quote, new VerificationPolicy(TeeType.Sgx, MrSigner: Rep(0, 32)))).Message);
        var report = new byte[432];
        report.AsSpan(SgxQuoteLayout.ReportMrEnclaveOff, 32).Fill(0xC1);
        RaTlsVerifier.VerifyMeasurements(report, new VerificationPolicy(TeeType.Sgx, MrEnclave: Rep(0xC1, 32)));
        Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyMeasurements(new byte[100], new VerificationPolicy(TeeType.Sgx)));
        var snp = new byte[SevSnpReportLayout.MinSize];
        snp.AsSpan(SevSnpReportLayout.HostDataOff, 32).Fill(0x33);
        RaTlsVerifier.VerifyMeasurements(snp, new VerificationPolicy(TeeType.SevSnp, HostData: Rep(0x33, 32)));
        Assert.Contains("MEASUREMENT mismatch", Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyMeasurements(snp, new VerificationPolicy(TeeType.SevSnp, Measurement: Rep(1, 48)))).Message);
    }

    [Fact]
    public void TcbStatusFloor()
    {
        TcbStatuses.CheckAcceptable(null, null);
        TcbStatuses.CheckAcceptable(TcbStatuses.UpToDate, null);
        TcbStatuses.CheckAcceptable(TcbStatuses.SwHardeningNeeded, null);
        Assert.Throws<RaTlsException>(() => TcbStatuses.CheckAcceptable(TcbStatuses.ConfigurationAndSwHardeningNeeded, null));
        TcbStatuses.CheckAcceptable(TcbStatuses.ConfigurationAndSwHardeningNeeded, new[] { TcbStatuses.ConfigurationAndSwHardeningNeeded });
        Assert.Throws<RaTlsException>(() => TcbStatuses.CheckAcceptable(TcbStatuses.Revoked, new[] { TcbStatuses.Revoked }));
    }

    [Fact]
    public void FleetChainReachesAnIntermediateAnchor()
    {
        using var chain = MakeChain();
        var anchors = chain.Anchors;
        // Intermediate presented by the server, or found among the anchors only.
        RaTlsVerifier.VerifyFleetChain(chain.Leaf, new X509Certificate2Collection(chain.Intermediate), anchors);
        RaTlsVerifier.VerifyFleetChain(chain.Leaf, null, anchors);
        // A self-signed root as the anchor also works when the intermediate is presented.
        RaTlsVerifier.VerifyFleetChain(chain.Leaf, new X509Certificate2Collection(chain.Intermediate), new X509Certificate2Collection(chain.Root));
        // Another fleet's leaf never reaches these anchors.
        using var other = MakeChain();
        var e = Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyFleetChain(other.Leaf, new X509Certificate2Collection(other.Intermediate), anchors));
        Assert.Contains("fleet anchor", e.Message);
        // The embedded anchors: production by default, the test platform's on their own. Told
        // apart by certificate, not by name; the same two in every language.
        var embedded = PrivasysTrustAnchors.Load();
        Assert.Equal("d716dee7cf4b779c2cc8d4ee3496f40edb4ace1bc114dc304f6152333fb372a4",
            Assert.Single(embedded).GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant());
        Assert.Equal("cd86514f1aeade29d1121f44bcf21650c6a9a9d1e203606f69865b1e2149009b",
            Assert.Single(PrivasysTrustAnchors.LoadDevelopment()).GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant());
        Assert.Throws<RaTlsException>(() => RaTlsVerifier.VerifyFleetChain(chain.Leaf, new X509Certificate2Collection(chain.Intermediate), embedded));
    }

    [Fact]
    public void AnchorsFromPemFile()
    {
        using var chain = MakeChain();
        var path = Path.Combine(Path.GetTempPath(), "ratls-anchors-" + Guid.NewGuid().ToString("N") + ".pem");
        try
        {
            File.WriteAllText(path, chain.Intermediate.ExportCertificatePem() + "\n" + chain.Root.ExportCertificatePem() + "\n");
            var anchors = PrivasysTrustAnchors.FromPemFile(path);
            Assert.Equal(2, anchors.Count);
            RaTlsVerifier.VerifyFleetChain(chain.Leaf, null, anchors);
            File.WriteAllText(path, "no certificates here");
            Assert.Throws<RaTlsException>(() => PrivasysTrustAnchors.FromPemFile(path));
        }
        finally { File.Delete(path); }
    }

    // -- dependency sets (vectors from go/ratls: EncodeDependencySet, FoldIdentityHex) --

    private static DependencySet SampleSet() => new(new[]
    {
        new DependencyEntry("b", new[]
        {
            new DepMeasurement(Tdx: new DepTdxMeasurement(ToHex(Rep(0xAA, 48)), ToHex(Rep(0xBB, 48)), ToHex(Rep(0xCC, 48)))),
            new DepMeasurement(Sgx: ToHex(Rep(0x11, 32))),
        }, new[] { new ExpectedOid(Oids.WorkloadAppID, AppId) }, ToHex(Rep(0xFF, 32))),
        new DependencyEntry("a", new[] { new DepMeasurement(Sgx: ToHex(Rep(0x22, 32))) }),
    });

    [Fact]
    public void DependencySetEncodingMatchesGo()
    {
        var enc = DependencySets.Encode(SampleSet());
        // Verbatim output of go/ratls EncodeDependencySet for the same set (DependencyVector.cs).
        Assert.Equal(DependencyVector.EncodedHex, ToHex(enc));
        // Declaration order does not matter.
        var reversed = new DependencySet(SampleSet().Entries.Reverse().ToList());
        Assert.Equal(enc, DependencySets.Encode(reversed));

        var own = new[] { "sgx:" + ToHex(Rep(0x33, 32)) };
        var oids = new[] { new ExpectedOid(Oids.WorkloadCodeHash, Rep(0x44, 32)) };
        Assert.Equal(DependencyVector.FoldHex, DependencySets.FoldIdentityHex(own, oids, SampleSet()));
        Assert.Equal(DependencyVector.FoldEmptyHex, DependencySets.FoldIdentityHex(Array.Empty<string>(), Array.Empty<ExpectedOid>(), DependencySet.Empty));
    }

    [Fact]
    public void DependencySetRoundTripAndTruncation()
    {
        var enc = DependencySets.Encode(SampleSet());
        var decoded = DependencySets.Decode(enc);
        Assert.Equal(enc, DependencySets.Encode(decoded));
        Assert.Equal("a", decoded.Entries[0].AppId);
        Assert.Equal("b", decoded.Entries[1].AppId);
        Assert.Equal(2, decoded.Entries[1].Measurements.Count);
        Assert.NotNull(decoded.Entries[1].Measurements.Single(m => m.Tdx is not null).Tdx);
        Assert.Throws<RaTlsException>(() => DependencySets.Decode(enc[..(enc.Length - 3)]));
        Assert.Throws<RaTlsException>(() => DependencySets.Decode(enc.Append((byte)0).ToArray()));
    }

    [Fact]
    public void DependencyMatchingFailsClosed()
    {
        using var chain = MakeChain(new[] { PrivasysExt(Oids.WorkloadAppID, AppId), PrivasysExt(Oids.WorkloadCodeHash, Rep(0x44, 32)) });
        var ev = ChallengeEvidence(chain.Leaf);
        var peer = RaTlsVerifier.VerifyEvidence(chain.Leaf, ev, new VerificationPolicy(TeeType.Tdx));
        var appIdHex = ToHex(AppId);
        Assert.Equal(appIdHex, DependencySets.AppIdFromCert(peer));

        var tdx = new DepMeasurement(Tdx: new DepTdxMeasurement(ToHex(Rep(0xAA, 48)), ToHex(Rep(0xB1, 48)), ToHex(Rep(0xB2, 48))));
        var good = new DependencyEntry(appIdHex, new[] { tdx }, new[] { new ExpectedOid(Oids.WorkloadCodeHash, Rep(0x44, 32)) });
        DependencySets.MatchDependency(peer, TeeType.Tdx, good);
        DependencySets.VerifyPeerIsDependency(peer, TeeType.Tdx, new DependencySet(new[] { good }));

        // Any-of: a wrong measurement alongside the right one still matches.
        var wrongTdx = new DepMeasurement(Tdx: new DepTdxMeasurement(ToHex(Rep(0x00, 48)), ToHex(Rep(0xB1, 48)), ToHex(Rep(0xB2, 48))));
        DependencySets.MatchDependency(peer, TeeType.Tdx, good with { Measurements = new[] { wrongTdx, tdx } });
        // Measurement mismatch, missing OID, no quote, undeclared app id.
        Assert.Contains("no pinned measurement", Assert.Throws<RaTlsException>(() => DependencySets.MatchDependency(peer, TeeType.Tdx, good with { Measurements = new[] { wrongTdx } })).Message);
        Assert.Contains("not found", Assert.Throws<RaTlsException>(() => DependencySets.MatchDependency(peer, TeeType.Tdx, good with { RequiredOids = new[] { new ExpectedOid(Oids.WorkloadImageRef, Rep(1, 4)) } })).Message);
        Assert.Contains("no quote", Assert.Throws<RaTlsException>(() => DependencySets.MatchDependency(peer with { Quote = null }, TeeType.Tdx, good)).Message);
        Assert.Contains("not a declared dependency", Assert.Throws<RaTlsException>(() => DependencySets.VerifyPeerIsDependency(peer, TeeType.Tdx, new DependencySet(new[] { good with { AppId = "other" } }))).Message);
        Assert.Contains("no app id", Assert.Throws<RaTlsException>(() => DependencySets.VerifyPeerIsDependency(peer with { CustomOids = Array.Empty<OidExtension>() }, TeeType.Tdx, new DependencySet(new[] { good }))).Message);
        // A TDX entry must pin the full triple.
        Assert.Throws<RaTlsException>(() => DependencySets.MatchDependency(peer, TeeType.Tdx, good with { Measurements = new[] { new DepMeasurement(Tdx: new DepTdxMeasurement(ToHex(Rep(0xAA, 48)), "", "")) } }));
    }
}
