namespace OmniEurope.Identity.Data;

/// <summary>One refresh token of a session, stored only as a hash. Each token is used once.</summary>
public sealed class OmniRefreshToken
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Session the token belongs to.</summary>
    public Guid SessionId { get; set; }

    /// <summary>SHA-256 of the token, hexadecimal; the token itself is never stored.</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>Issue date (UTC).</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Expiry (UTC).</summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>Date (UTC) the token was exchanged for a new one; a second use revokes the session.</summary>
    public DateTime? UsedAt { get; set; }
}
