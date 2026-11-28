namespace OmniEurope.Identity.Data;

/// <summary>One refresh token of a session, stored only as a hash. Each token is exchanged once.</summary>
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

    /// <summary>
    /// Date (UTC) the token was exchanged for a new one. A second use within <see cref="IdentitySessionOptions.ReuseGrace"/>, while the
    /// successor is still unused, only gets an access token; any other second use revokes the session.
    /// </summary>
    public DateTime? UsedAt { get; set; }

    /// <summary>Identifier of the token issued in exchange for this one; null while the token is unused.</summary>
    public Guid? ReplacedByTokenId { get; set; }
}
