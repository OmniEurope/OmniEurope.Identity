using Microsoft.AspNetCore.Identity;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Re-checks the password of a signed-in user before a sensitive change.</summary>
internal static class PasswordChecks
{
    public static bool Matches(IIdentityPasswordHasher hasher, OmniUser user, string? password) =>
        user.PasswordHash is not null
        && !string.IsNullOrEmpty(password)
        && password.Length <= IdentityPasswordOptions.MaximumLength
        && hasher.VerifyHashedPassword(user.PasswordHash, password) != PasswordVerificationResult.Failed;
}
