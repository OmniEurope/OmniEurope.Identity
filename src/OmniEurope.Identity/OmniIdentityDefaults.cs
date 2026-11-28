namespace OmniEurope.Identity;

/// <summary>Names registered by the identity server.</summary>
public static class OmniIdentityDefaults
{
    /// <summary>Authentication scheme of the access tokens; also set as default scheme unless the application chose another.</summary>
    public const string AuthenticationScheme = "OmniIdentity";

    /// <summary>Authorization policy: a signed-in user with an active session.</summary>
    public const string SignedInPolicy = "OmniIdentity.SignedIn";

    /// <summary>Authorization policy: an enabled administrator of the whole application.</summary>
    public const string AdministratorPolicy = "OmniIdentity.Administrator";
}
