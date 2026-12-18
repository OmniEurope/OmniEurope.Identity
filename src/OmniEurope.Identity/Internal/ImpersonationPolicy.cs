using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>
/// Who may view the application as whom, decided on the database at every start and again at every token renewal:
/// <list type="bullet">
/// <item>nobody views as themselves, as a disabled account, or as an administrator of the whole application;</item>
/// <item>an administrator of the whole application views as anyone else; when it names an organization, the target must belong to it;</item>
/// <item>an organization manager names an organization it manages and the target must belong to it. The target must hold no more than the
/// manager: every organization the target belongs to is one the manager manages and the target neither owns nor manages, and, in the modes
/// that read them, every permission the target holds through its roles (per organization and application-wide) and every resource grant of
/// the target is held by the manager too. Viewing as the target therefore never opens anything the manager could not reach itself.</item>
/// </list>
/// </summary>
internal sealed class ImpersonationPolicy(
    IdentityDb db, IIdentityAuthorization authorization, OrganizationRights rights, IOptions<OmniIdentityOptions> options)
{
    public async Task<IdentityError?> CheckAsync(Guid actorId, OmniUser target, Guid? organizationId, CancellationToken cancellationToken)
    {
        if (target.Id == actorId)
        {
            return IdentityErrors.Validation("You cannot view the application as yourself.");
        }

        if (target.IsDisabled)
        {
            return IdentityErrors.Validation("The account is disabled.");
        }

        if (target.IsAdministrator)
        {
            return IdentityErrors.Forbidden;
        }

        if (organizationId is { } named && !await db.Organizations.AnyAsync(organization => organization.Id == named, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such organization.");
        }

        if (await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false))
        {
            return await NotMemberAsync(target.Id, organizationId, cancellationToken).ConfigureAwait(false);
        }

        // Only an administrator works without an organization, and only organizations give a manager any authority over others.
        if (organizationId is not { } scope || !options.Value.Organizations.Enabled
            || !await rights.ManagesAsync(actorId, scope, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Forbidden;
        }

        return await NotMemberAsync(target.Id, scope, cancellationToken).ConfigureAwait(false)
            ?? (await HoldsNoMoreThanAsync(actorId, target.Id, cancellationToken).ConfigureAwait(false) ? null : IdentityErrors.Forbidden);
    }

    private async Task<IdentityError?> NotMemberAsync(Guid targetId, Guid? organizationId, CancellationToken cancellationToken) =>
        organizationId is { } scope && !await authorization.IsMemberAsync(targetId, scope, cancellationToken).ConfigureAwait(false)
            ? IdentityErrors.NotFound("No such member.")
            : null;

    private async Task<bool> HoldsNoMoreThanAsync(Guid actorId, Guid targetId, CancellationToken cancellationToken)
    {
        var organizations = await db.Members.AsNoTracking().Where(member => member.UserId == targetId).Select(member => member.OrganizationId)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var organizationId in organizations)
        {
            if (!await rights.ManagesAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false)
                || await rights.HoldsOwnerRoleAsync(targetId, organizationId, cancellationToken).ConfigureAwait(false)
                || await rights.ManagesAsync(targetId, organizationId, cancellationToken).ConfigureAwait(false))
            {
                return false;
            }
        }

        // Without authorization mode every member holds every permission: membership and ownership are all there is to compare.
        var mode = options.Value.AuthorizationMode;
        if (mode == IdentityAuthorizationMode.None)
        {
            return true;
        }

        var actorPermissions = new Dictionary<Guid, HashSet<string>>();
        foreach (var scope in organizations.Append(Guid.Empty))
        {
            var held = await PermissionsAsync(actorId, scope, actorPermissions, cancellationToken).ConfigureAwait(false);
            if (!(await RolePermissionsAsync(targetId, scope, cancellationToken).ConfigureAwait(false)).IsSubsetOf(held))
            {
                return false;
            }
        }

        return mode != IdentityAuthorizationMode.ResourcePermissions
            || await GrantsHeldAsync(actorId, targetId, actorPermissions, cancellationToken).ConfigureAwait(false);
    }

    // Every resource grant of the target is held by the actor, through a role permission in the same scope or the same grant.
    private async Task<bool> GrantsHeldAsync(Guid actorId, Guid targetId, Dictionary<Guid, HashSet<string>> actorPermissions, CancellationToken cancellationToken)
    {
        var grants = await db.ResourceGrants.AsNoTracking().Where(grant => grant.UserId == targetId).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var grant in grants)
        {
            var scope = grant.OrganizationId ?? Guid.Empty;
            var held = (await PermissionsAsync(actorId, scope, actorPermissions, cancellationToken).ConfigureAwait(false)).Contains(grant.Permission)
                || await db.ResourceGrants.AsNoTracking().AnyAsync(
                    candidate => candidate.UserId == actorId && candidate.OrganizationId == grant.OrganizationId && candidate.Permission == grant.Permission
                        && candidate.ResourceType == grant.ResourceType && candidate.ResourceId == grant.ResourceId,
                    cancellationToken).ConfigureAwait(false);
            if (!held)
            {
                return false;
            }
        }

        return true;
    }

    private async Task<HashSet<string>> PermissionsAsync(Guid userId, Guid scope, Dictionary<Guid, HashSet<string>> cache, CancellationToken cancellationToken)
    {
        if (!cache.TryGetValue(scope, out var permissions))
        {
            permissions = await RolePermissionsAsync(userId, scope, cancellationToken).ConfigureAwait(false);
            cache[scope] = permissions;
        }

        return permissions;
    }

    // Permissions of the roles held in one organization, or application-wide for Guid.Empty.
    private async Task<HashSet<string>> RolePermissionsAsync(Guid userId, Guid scope, CancellationToken cancellationToken)
    {
        Guid? organizationId = scope == Guid.Empty ? null : scope;
        var permissions = await db.UserRoles.AsNoTracking()
            .Where(assignment => assignment.UserId == userId && assignment.OrganizationId == organizationId)
            .Join(db.RolePermissions.AsNoTracking(), assignment => assignment.RoleId, grant => grant.RoleId, (_, grant) => grant.Permission)
            .Distinct().ToListAsync(cancellationToken).ConfigureAwait(false);
        return permissions.ToHashSet(StringComparer.Ordinal);
    }
}
