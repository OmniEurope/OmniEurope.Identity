namespace LyraEuropa.Identity;

/// <summary>Names registered by the identity server.</summary>
public static class LyraIdentityDefaults
{
    /// <summary>Authentication scheme of the access tokens; also set as default scheme unless the application chose another.</summary>
    public const string AuthenticationScheme = "LyraIdentity";

    /// <summary>Authorization policy: a signed-in user with an active session.</summary>
    public const string SignedInPolicy = "LyraIdentity.SignedIn";

    /// <summary>Authorization policy: an enabled administrator of the whole application.</summary>
    public const string AdministratorPolicy = "LyraIdentity.Administrator";

    /// <summary>
    /// Authorization policy: an enabled user who may create organizations, that is an administrator or a user holding, application-wide,
    /// a role that carries <see cref="IdentityPermissions.CreateOrganization"/> (the organization creator role), whatever the
    /// authorization mode.
    /// </summary>
    public const string OrganizationCreatorPolicy = "LyraIdentity.OrganizationCreator";
}
