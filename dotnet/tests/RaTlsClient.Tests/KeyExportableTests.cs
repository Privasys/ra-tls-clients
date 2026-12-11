// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

using System.Text;
using Xunit;

namespace Privasys.RaTls.Tests;

/// <summary>OID 6.2 (Workload Key Exportable) is read strictly.</summary>
public class KeyExportableTests
{
    private static OidExtension Ext(byte[] v) => new(Oids.WorkloadKeyExportable, "", v);

    [Fact]
    public void ReadsOid62Strictly()
    {
        Assert.Equal(KeyExportability.Unknown, WorkloadKey.Exportable(new[] { Ext(Encoding.UTF8.GetBytes("volume,holder-folders")) }));
        Assert.Equal(KeyExportability.Unknown, WorkloadKey.Exportable(new[] { new OidExtension(Oids.WorkloadKeySource, "", Encoding.UTF8.GetBytes("vault:x")) }));
        Assert.Equal(KeyExportability.Exportable, WorkloadKey.Exportable(new[] { Ext(new byte[] { 0x01, 0x01, 0xFF }) }));
        Assert.Equal(KeyExportability.NotExportable, WorkloadKey.Exportable(new[] { Ext(new byte[] { 0x01, 0x01, 0x00 }) }));
        Assert.Equal(KeyExportability.Unknown, WorkloadKey.Exportable(new[] { Ext(new byte[] { 0x01, 0x01, 0x01 }) }));
        Assert.Equal(KeyExportability.Unknown, WorkloadKey.Exportable(new[] { Ext(new byte[] { 0x01, 0x01, 0xFF, 0x00 }) }));
        Assert.Equal(KeyExportability.Unknown, WorkloadKey.Exportable(new[] { Ext(new byte[] { 0x01, 0x01, 0xFF }), Ext(new byte[] { 0x01, 0x01, 0x00 }) }));
    }
}
