using Microsoft.AspNetCore.Identity;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity;

/// <summary>Default password hasher: the PBKDF2 format of ASP.NET Core, which reports hashes made with weaker settings as needing a rehash.</summary>
public sealed class IdentityPasswordHasher : IIdentityPasswordHasher
{
    private static readonly OmniUser HashingUser = new();
    private readonly PasswordHasher<OmniUser> inner = new();

    /// <inheritdoc />
    public string HashPassword(string password) => inner.HashPassword(HashingUser, password);

    /// <inheritdoc />
    public PasswordVerificationResult VerifyHashedPassword(string hashedPassword, string providedPassword)
    {
        ArgumentNullException.ThrowIfNull(hashedPassword);
        ArgumentNullException.ThrowIfNull(providedPassword);
        return inner.VerifyHashedPassword(HashingUser, hashedPassword, providedPassword);
    }
}
