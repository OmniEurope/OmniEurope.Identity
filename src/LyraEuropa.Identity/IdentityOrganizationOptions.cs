namespace LyraEuropa.Identity;

/// <summary>Optional organizations.</summary>
public sealed class IdentityOrganizationOptions
{
    /// <summary>True when users belong to organizations and requests name one with the organization header. Default: false.</summary>
    public bool Enabled { get; set; }

    /// <summary>Name of the owner role created at startup and given to the creator of an organization. Default: <c>Owner</c>.</summary>
    public string OwnerRoleName { get; set; } = "Owner";

    /// <summary>
    /// Name of the organization creator role created at startup when organizations are on and no role uses that name yet. It carries
    /// <see cref="IdentityPermissions.CreateOrganization"/>; an administrator gives it application-wide (not inside an organization) to
    /// the users who may create organizations. Only administrators and the users holding such a role create organizations: a user who
    /// creates one manages it at once and can add any account to it by its address. Default: <c>OrganizationCreator</c>.
    /// </summary>
    public string CreatorRoleName { get; set; } = "OrganizationCreator";
}
