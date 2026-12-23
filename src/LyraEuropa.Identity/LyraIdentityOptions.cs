using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity;

/// <summary>Settings of the identity server. Every nested section can be bound from configuration.</summary>
public sealed class LyraIdentityOptions
{
    /// <summary>Default prefix of the identity table names, shared with the model mapping.</summary>
    internal const string DefaultTablePrefix = "identity_";

    /// <summary>Access token signing and validation.</summary>
    public IdentityJwtOptions Jwt { get; } = new();

    /// <summary>Session lifetime and refresh cookie.</summary>
    public IdentitySessionOptions Sessions { get; } = new();

    /// <summary>Password rules.</summary>
    public IdentityPasswordOptions Passwords { get; } = new();

    /// <summary>Lockout after failed sign-in attempts.</summary>
    public IdentityLockoutOptions Lockout { get; } = new();

    /// <summary>E-mail confirmation and reset links.</summary>
    public IdentityEmailOptions Email { get; } = new();

    /// <summary>Authenticator (TOTP) second factor.</summary>
    public IdentityTwoFactorOptions TwoFactor { get; } = new();

    /// <summary>Optional organizations.</summary>
    public IdentityOrganizationOptions Organizations { get; } = new();

    /// <summary>Viewing the application as another user (impersonation); off by default.</summary>
    public IdentityImpersonationOptions Impersonation { get; } = new();

    /// <summary>Rate limiting of the anonymous sensitive endpoints.</summary>
    public IdentityRateLimitOptions RateLimiting { get; } = new();

    /// <summary>Permission keys the application declares; only declared keys can be granted.</summary>
    public IdentityPermissionRegistry Permissions { get; } = new();

    /// <summary>How access rights are decided. Default: <see cref="IdentityAuthorizationMode.None"/>.</summary>
    public IdentityAuthorizationMode AuthorizationMode { get; set; } = IdentityAuthorizationMode.None;

    /// <summary>True when anyone can create an account. Default: true.</summary>
    public bool RegistrationOpen { get; set; } = true;

    /// <summary>
    /// E-mail addresses whose accounts are administrators: at startup for an account that exists, otherwise when its owner registers.
    /// The list never creates an account, and an address removed from it takes nothing away. When e-mail confirmation is required, the
    /// address must be confirmed first (checked at confirmation, password reset, sign-in and startup). When it is not, there is no other
    /// condition: whoever registers a listed address first is administrator. A listed account that lost the flag
    /// gets it back at its next sign-in or at the next startup: to remove an administrator for good, take the address off the list first. Blank entries are ignored; the
    /// startup logs a warning, without the address, for an entry that is not a valid address. The address of the account must be the listed one, case ignored: letters
    /// that only share an upper case (the Greek final sigma and sigma) are different. In capitals, a letter stands for its ordinary small form.
    /// </summary>
    public IList<string> BootstrapAdministrators { get; } = [];

    /// <summary>Prefix of the identity table names, used by <see cref="LyraIdentityDbContext"/>. Default: <c>identity_</c>.</summary>
    public string TablePrefix { get; set; } = DefaultTablePrefix;
}
