namespace LyraEuropa.Identity.Contracts;

/// <summary>The signed-in user.</summary>
/// <param name="Id">User identifier.</param>
/// <param name="Email">E-mail address.</param>
/// <param name="DisplayName">Display name.</param>
/// <param name="EmailConfirmed">True once the address is confirmed.</param>
/// <param name="TwoFactorEnabled">True when an authenticator is required at sign-in.</param>
/// <param name="IsAdministrator">True for an administrator of the whole application.</param>
/// <param name="Organizations">Organizations the user belongs to; empty when organizations are disabled.</param>
public sealed record UserProfile(Guid Id, string Email, string DisplayName, bool EmailConfirmed, bool TwoFactorEnabled, bool IsAdministrator, IReadOnlyList<OrganizationMembership> Organizations)
{
    /// <summary>
    /// True when organizations are on and the user may create one: an administrator, or a user an administrator gave the organization
    /// creator role. False otherwise. The server checks every creation again.
    /// </summary>
    public bool CanCreateOrganizations { get; init; }
}
