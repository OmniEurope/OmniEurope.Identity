namespace OmniEurope.Identity;

/// <summary>Session lifetime and refresh cookie.</summary>
public sealed class IdentitySessionOptions
{
    /// <summary>Largest accepted <see cref="ReuseGrace"/>.</summary>
    public static TimeSpan MaximumReuseGrace { get; } = TimeSpan.FromMinutes(2);

    /// <summary>Name of the HttpOnly refresh cookie.</summary>
    public string CookieName { get; set; } = "oe_identity_session";

    /// <summary>Lifetime of one refresh token: a session unused for that long ends. Default: 14 days.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromDays(14);

    /// <summary>
    /// How long a just-exchanged refresh token may come back and still get an access token, without a new refresh token and without
    /// touching the cookie, provided its successor is still unused: two tabs refreshing at the same moment, or a response lost on the
    /// network, do not sign the user out. Past it, or once the successor was used, a second use revokes the session. Between zero (turns
    /// the grace off) and <see cref="MaximumReuseGrace"/>. Default: 20 seconds.
    /// </summary>
    public TimeSpan ReuseGrace { get; set; } = TimeSpan.FromSeconds(20);

    /// <summary>Maximum lifetime of a session whatever its activity. Default: 30 days.</summary>
    public TimeSpan AbsoluteLifetime { get; set; } = TimeSpan.FromDays(30);

    /// <summary>True to run the background cleanup of expired and revoked sessions. Default: true.</summary>
    public bool CleanupEnabled { get; set; } = true;

    /// <summary>Interval between two cleanups. Default: 1 hour.</summary>
    public TimeSpan CleanupInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long ended sessions and used tokens are kept before the cleanup deletes them. Default: 7 days.</summary>
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(7);
}
