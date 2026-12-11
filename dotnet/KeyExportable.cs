// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

namespace Privasys.RaTls;

/// <summary>Who may export the workload key, from OID 6.2 (Workload Key Exportable).</summary>
public enum KeyExportability
{
    /// <summary>The certificate does not say: the extension is absent, repeated, or not exactly one
    /// of the two DER BOOLEAN encodings (older container runtimes published a UTF-8 storage list at
    /// 6.2). Never read it as not exportable.</summary>
    Unknown,
    /// <summary>No person can export the key; only the app's own enclave reads it.</summary>
    NotExportable,
    /// <summary>The key's owner and holders of the app's export role can export it, each with a
    /// bound passkey approval.</summary>
    Exportable,
}

public static class WorkloadKey
{
    /// <summary>Reads OID 6.2 strictly: DER BOOLEAN 01 01 FF or 01 01 00, nothing else.</summary>
    public static KeyExportability Exportable(IReadOnlyList<OidExtension> exts)
    {
        var found = exts.Where(e => e.Oid == Oids.WorkloadKeyExportable).ToList();
        if (found.Count != 1) return KeyExportability.Unknown;
        var v = found[0].Value;
        if (v.Length == 3 && v[0] == 0x01 && v[1] == 0x01)
        {
            if (v[2] == 0xFF) return KeyExportability.Exportable;
            if (v[2] == 0x00) return KeyExportability.NotExportable;
        }
        return KeyExportability.Unknown;
    }
}
