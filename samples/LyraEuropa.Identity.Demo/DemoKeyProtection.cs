using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;

namespace LyraEuropa.Identity.Demo;

/// <summary>
/// Encrypts the Data Protection keys the demo writes to disk, since they open the authenticator secrets of the demo database. What
/// decrypts them stays with the operating system account that runs the demo, never in the App_Data folder: DPAPI on Windows, elsewhere a
/// certificate made at the first start and kept in the personal certificate store of that account. A real host uses the certificate
/// or the key vault its operator manages.
/// </summary>
internal static class DemoKeyProtection
{
    private const string CertificateSubject = "CN=LyraEuropa.Identity.Demo data protection";

    public static IDataProtectionBuilder ProtectDemoKeys(this IDataProtectionBuilder builder) =>
        OperatingSystem.IsWindows() ? builder.ProtectKeysWithDpapi() : builder.ProtectKeysWithCertificate(GetOrCreateCertificate());

    private static X509Certificate2 GetOrCreateCertificate()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        var existing = store.Certificates.FirstOrDefault(certificate => certificate.Subject == CertificateSubject && certificate.HasPrivateKey);
        if (existing is not null)
        {
            return existing;
        }

        using var key = RSA.Create(3072);
        var request = new CertificateRequest(CertificateSubject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var created = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(10));

        // Read back from its exported form, so that the store keeps the private key too.
        var certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
        store.Add(certificate);
        return certificate;
    }
}
