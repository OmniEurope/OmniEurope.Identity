using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Who owns and who manages an organization, read from the database.</summary>
internal sealed class OrganizationRights(IdentityDb db, IIdentityAuthorization authorization, IOptions<OmniIdentityOptions> options)
{
    /// <summary>
    /// True when the user manages the members of the organization without being an administrator: an owner role in
    /// <see cref="IdentityAuthorizationMode.None"/> (where every member holds every permission), the
    /// <see cref="IdentityPermissions.ManageOrganization"/> permission through the roles held there in the other modes.
    /// </summary>
    public async Task<bool> ManagesAsync(Guid userId, Guid organizationId, bool isOwner, CancellationToken cancellationToken) =>
        options.Value.AuthorizationMode == IdentityAuthorizationMode.None
            ? isOwner && await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false)
            : await authorization.HasPermissionAsync(userId, IdentityPermissions.ManageOrganization, organizationId, null, cancellationToken).ConfigureAwait(false);

    /// <summary><see cref="ManagesAsync(Guid, Guid, bool, CancellationToken)"/>, reading the owner role first.</summary>
    public async Task<bool> ManagesAsync(Guid userId, Guid organizationId, CancellationToken cancellationToken) =>
        await ManagesAsync(userId, organizationId, await HoldsOwnerRoleAsync(userId, organizationId, cancellationToken).ConfigureAwait(false), cancellationToken)
            .ConfigureAwait(false);

    /// <summary>True when the user manages at least one of the organizations it belongs to.</summary>
    public async Task<bool> ManagesAnyAsync(Guid userId, CancellationToken cancellationToken)
    {
        var organizations = await db.Members.AsNoTracking().Where(member => member.UserId == userId).Select(member => member.OrganizationId)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var organizationId in organizations)
        {
            if (await ManagesAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
            {
                return true;
            }
        }

        return false;
    }

    public Task<bool> HoldsOwnerRoleAsync(Guid userId, Guid organizationId, CancellationToken cancellationToken) =>
        OwnerAssignments(organizationId).AnyAsync(assignment => assignment.UserId == userId, cancellationToken);

    public IQueryable<OmniUserRole> OwnerAssignments(Guid organizationId) =>
        db.UserRoles.AsNoTracking().Where(assignment => assignment.OrganizationId == organizationId
            && db.Roles.Any(role => role.Id == assignment.RoleId && role.IsOwnerRole));
}
