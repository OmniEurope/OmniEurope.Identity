namespace OmniEurope.Identity;

/// <summary>Viewing the application as another user (impersonation), for support.</summary>
public sealed class IdentityImpersonationOptions
{
    /// <summary>Longest accepted <see cref="Duration"/>.</summary>
    public static TimeSpan MaximumDuration { get; } = TimeSpan.FromHours(8);

    /// <summary>
    /// True when an administrator of the whole application, or an organization manager within the limits of the organizations it manages,
    /// can view the application as another user. Default: false.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// How long an impersonation lasts before it ends on its own, never beyond the end of the session it started from. Between one minute
    /// and <see cref="MaximumDuration"/>. Default: 30 minutes.
    /// </summary>
    public TimeSpan Duration { get; set; } = TimeSpan.FromMinutes(30);
}
