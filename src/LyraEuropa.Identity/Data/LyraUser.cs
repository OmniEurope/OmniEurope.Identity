namespace LyraEuropa.Identity.Data;

/// <summary>An account of the application.</summary>
public sealed class LyraUser
{
    /// <summary>User identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>E-mail address as the user typed it, used to sign in.</summary>
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// <see cref="Email"/> trimmed, in invariant upper case, unique; a character outside ASCII whose upper case is an ASCII letter (the long
    /// s, U+017F) is kept as it is. Every lookup compares it exactly, so an application that writes it itself writes this very form.
    /// </summary>
    public string NormalizedEmail { get; set; } = string.Empty;

    /// <summary>Name shown to other users.</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Password hash; null for an account that signs in another way.</summary>
    public string? PasswordHash { get; set; }

    /// <summary>True once the user proved they own the address.</summary>
    public bool EmailConfirmed { get; set; }

    /// <summary>True when an administrator turned the account off.</summary>
    public bool IsDisabled { get; set; }

    /// <summary>True for an administrator of the whole application.</summary>
    public bool IsAdministrator { get; set; }

    /// <summary>
    /// When the bootstrap administrator list promoted this account for the first time (UTC), null if never. For information only: the
    /// list gives the flag again to an account that lost it while its address is listed, and this date then does not change.
    /// </summary>
    public DateTime? BootstrapAppliedAt { get; set; }

    /// <summary>True when an authenticator code is required at sign-in.</summary>
    public bool TwoFactorEnabled { get; set; }

    /// <summary>Authenticator secret, encrypted with ASP.NET Core Data Protection; null when no authenticator was set up.</summary>
    public string? TwoFactorSecret { get; set; }

    /// <summary>
    /// Key of the recovery code hashes (32 random bytes drawn each time codes are issued), encrypted with ASP.NET Core Data Protection;
    /// null while the user has no recovery codes.
    /// </summary>
    public string? RecoveryCodeKey { get; set; }

    /// <summary>Last accepted authenticator time step, so a code cannot be replayed.</summary>
    public long LastTwoFactorStep { get; set; }

    /// <summary>Failed sign-in attempts since the last success or lockout.</summary>
    public int FailedLoginCount { get; set; }

    /// <summary>End of the current lockout (UTC), null when not locked.</summary>
    public DateTime? LockoutEndsAt { get; set; }

    /// <summary>Creation date (UTC).</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Last successful sign-in (UTC), null if never.</summary>
    public DateTime? LastLoginAt { get; set; }
}
