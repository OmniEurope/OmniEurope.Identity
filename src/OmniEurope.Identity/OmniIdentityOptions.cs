using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity;

/// <summary>Settings of the identity server. Every nested section can be bound from configuration.</summary>
public sealed class OmniIdentityOptions
{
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

    /// <summary>Rate limiting of the anonymous sensitive endpoints.</summary>
    public IdentityRateLimitOptions RateLimiting { get; } = new();

    /// <summary>Permission keys the application declares; only declared keys can be granted.</summary>
    public IdentityPermissionRegistry Permissions { get; } = new();

    /// <summary>How access rights are decided. Default: <see cref="IdentityAuthorizationMode.None"/>.</summary>
    public IdentityAuthorizationMode AuthorizationMode { get; set; } = IdentityAuthorizationMode.None;

    /// <summary>True when anyone can create an account. Default: true.</summary>
    public bool RegistrationOpen { get; set; } = true;

    /// <summary>
    /// E-mail addresses that become administrators when their account exists and its address is confirmed
    /// (or confirmation is not required), checked at registration, confirmation, sign-in and startup.
    /// </summary>
    public IList<string> BootstrapAdministrators { get; } = [];

    /// <summary>Prefix of the identity table names, used by <see cref="OmniIdentityDbContext"/>. Default: <c>identity_</c>.</summary>
    public string TablePrefix { get; set; } = OmniIdentityModelBuilderExtensions.DefaultTablePrefix;
}
