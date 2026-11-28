namespace OmniEurope.Identity.Contracts;

/// <summary>Claims carried by an access token.</summary>
public static class IdentityClaimTypes
{
    /// <summary>User identifier.</summary>
    public const string UserId = "sub";

    /// <summary>E-mail address.</summary>
    public const string Email = "email";

    /// <summary>Display name.</summary>
    public const string Name = "name";

    /// <summary>Present with the value <c>true</c> for an administrator of the whole application.</summary>
    public const string Administrator = "oe_admin";

    /// <summary>Session identifier; revoking the session invalidates the refresh cookie.</summary>
    public const string SessionId = "sid";
}
