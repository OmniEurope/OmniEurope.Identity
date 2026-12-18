namespace OmniEurope.Identity.Contracts;

/// <summary>What the server offers, so the client shows only what works.</summary>
/// <param name="RegistrationOpen">True when anyone can create an account.</param>
/// <param name="EmailConfirmationRequired">True when an account must confirm its address before signing in.</param>
/// <param name="PasswordResetAvailable">True when an e-mail sender is registered, so reset links can be sent.</param>
/// <param name="OrganizationsEnabled">True when users belong to organizations.</param>
/// <param name="AuthorizationMode">How access rights are decided.</param>
/// <param name="TwoFactorAvailable">True when users can turn an authenticator on.</param>
/// <param name="MinimumPasswordLength">Minimum number of characters of a password.</param>
/// <param name="ImpersonationEnabled">True when administrators and organization managers can view the application as another user.</param>
public sealed record IdentityFeatures(
    bool RegistrationOpen,
    bool EmailConfirmationRequired,
    bool PasswordResetAvailable,
    bool OrganizationsEnabled,
    IdentityAuthorizationMode AuthorizationMode,
    bool TwoFactorAvailable,
    int MinimumPasswordLength,
    bool ImpersonationEnabled = false);
