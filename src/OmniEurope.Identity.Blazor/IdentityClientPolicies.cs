using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor;

/// <summary>Authorization policies registered by <see cref="IdentityClientServiceCollectionExtensions.AddOmniIdentityClient"/>.</summary>
/// <remarks>They only decide what the interface shows; the server checks every call again.</remarks>
public static class IdentityClientPolicies
{
    /// <summary>The access token carries the administrator claim.</summary>
    public const string Administrator = "OmniIdentity.Administrator";

    internal const string AdministratorClaimValue = "true";

    internal static string ClaimType => IdentityClaimTypes.Administrator;
}
