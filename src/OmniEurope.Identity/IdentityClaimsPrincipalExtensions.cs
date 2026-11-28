using System.Security.Claims;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity;

/// <summary>Reads the identity claims of a signed-in user.</summary>
public static class IdentityClaimsPrincipalExtensions
{
    /// <summary>User identifier of the access token, or null when the principal is anonymous or not issued by this server.</summary>
    /// <param name="principal">Current user.</param>
    /// <returns>The user identifier, or null.</returns>
    public static Guid? GetIdentityUserId(this ClaimsPrincipal principal) => ReadGuid(principal, IdentityClaimTypes.UserId);

    /// <summary>Session identifier of the access token, or null.</summary>
    /// <param name="principal">Current user.</param>
    /// <returns>The session identifier, or null.</returns>
    public static Guid? GetIdentitySessionId(this ClaimsPrincipal principal) => ReadGuid(principal, IdentityClaimTypes.SessionId);

    private static Guid? ReadGuid(ClaimsPrincipal principal, string claimType)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (principal.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        return Guid.TryParse(principal.FindFirst(claimType)?.Value, out var value) ? value : null;
    }
}
