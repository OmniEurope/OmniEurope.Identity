namespace LyraEuropa.Identity;

/// <summary>Built-in permission keys, always declared.</summary>
public static class IdentityPermissions
{
    /// <summary>Manages the members of an organization (add, remove, give roles).</summary>
    public const string ManageOrganization = "identity.organization.manage";

    /// <summary>
    /// Creates organizations. Only counted when held through a role given application-wide (not inside an organization), and whatever the
    /// authorization mode: in <see cref="Contracts.IdentityAuthorizationMode.None"/> every user holds every permission, yet only the users
    /// given such a role, and the administrators, create organizations. The built-in organization creator role carries it; see
    /// <see cref="IdentityOrganizationOptions.CreatorRoleName"/> and <see cref="LyraIdentityDefaults.OrganizationCreatorPolicy"/>.
    /// </summary>
    public const string CreateOrganization = "identity.organization.create";
}
