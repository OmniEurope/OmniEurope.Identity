using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Organizations and their members. Members are listed to members and administrators. Managing members (adding one, replacing
/// its roles, removing one) needs an administrator, or a caller who, in that organization:
/// <list type="bullet">
/// <item>holds an owner role in <see cref="IdentityAuthorizationMode.None"/> (where every member holds every permission, so the
/// management permission alone would let any member manage), or holds the <see cref="IdentityPermissions.ManageOrganization"/>
/// permission through the roles held in that organization in the other modes;</item>
/// <item>gives and takes away only roles it may assign: those whose permissions are all among the permissions of the roles the caller
/// holds in that organization (an owner holds exactly the permissions of the owner role, nothing more), and an owner role only when
/// holding one. A change that would take away or add any other role is refused whole; a role the member holds and keeps is not a
/// change, whoever may assign it;</item>
/// <item>removes or changes the roles of an owner only when holding an owner role.</item>
/// </list>
/// Adding a member by its address also needs an administrator or an organization creator (see
/// <see cref="OrganizationRights.CanCreateAsync"/>): the member listing then tells whether the address has an account, so that question
/// is kept to the people the application trusts. Every other manager changes the roles of members by their identifier.
/// No change may leave the organization without an owner, administrators included: the changes of the members of one organization run
/// one after the other (see <see cref="IdentityDb.SerializedForOrganizationAsync"/>), so two owners removing or demoting each other at
/// the same moment cannot both succeed.
/// </summary>
internal sealed class OrganizationService(
    IdentityDb db,
    IIdentityAuthorization authorization,
    OrganizationRights rights,
    UserProfiles profiles,
    IdentityFeatureState features,
    TimeProvider time)
{
    private const int MaximumRolesPerMember = 50;
    private const int MaximumSlugAttempts = 3;

    public async Task<Outcome<OrganizationSummary>> CreateAsync(Guid userId, CreateOrganizationRequest? request, CancellationToken cancellationToken)
    {
        // Whoever creates an organization manages it and can add any account to it by its address, then read the member listing: that
        // power is kept to administrators and to the users an administrator made organization creators.
        if (!await rights.CanCreateAsync(userId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Forbidden;
        }

        if (!InputRules.IsValidName(request?.Name))
        {
            return IdentityErrors.Validation($"The organization name is required and has at most {InputRules.MaximumNameLength} characters.");
        }

        var now = time.GetUtcNow().UtcDateTime;
        var name = request!.Name.Trim();
        var ownerRoles = await db.Roles.Where(role => role.IsOwnerRole).Select(role => role.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        for (var attempt = 1; ; attempt++)
        {
            var organization = new LyraOrganization { Id = Guid.NewGuid(), Name = name, Slug = await UniqueSlugAsync(name, cancellationToken).ConfigureAwait(false), CreatedAt = now };
            var member = new LyraOrganizationMember { OrganizationId = organization.Id, UserId = userId, JoinedAt = now };
            var assignments = ownerRoles.Select(roleId => new LyraUserRole { Id = Guid.NewGuid(), UserId = userId, RoleId = roleId, OrganizationId = organization.Id }).ToList();
            db.Organizations.Add(organization);
            db.Members.Add(member);
            db.UserRoles.AddRange(assignments);
            try
            {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                return new OrganizationSummary(organization.Id, organization.Name, organization.Slug, UserProfiles.Utc(now));
            }
            catch (DbUpdateException)
            {
                // Another creation of the same name can save the chosen slug between the read and this save; the unique index refuses
                // this one, which then takes the next free slug. Any other refusal is not a taken slug and surfaces as it is.
                db.Detach(organization);
                db.Detach(member);
                assignments.ForEach(db.Detach);
                if (!await db.Organizations.AnyAsync(row => row.Slug == organization.Slug, cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }

                if (attempt == MaximumSlugAttempts)
                {
                    return IdentityErrors.SlugContention;
                }
            }
        }
    }

    public async Task<Outcome<IReadOnlyList<OrganizationMemberSummary>>> ListMembersAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var missing = await OrganizationMissingAsync(organizationId, cancellationToken).ConfigureAwait(false);
        if (missing is not null)
        {
            return missing;
        }

        var allowed = await authorization.IsMemberAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false)
            || await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false);
        return allowed
            ? new Outcome<IReadOnlyList<OrganizationMemberSummary>>(await profiles.MembersAsync(organizationId, cancellationToken).ConfigureAwait(false), null)
            : IdentityErrors.Forbidden;
    }

    /// <summary>
    /// Adds the account that uses an address, or replaces the roles of a member, for an administrator or an organization creator who
    /// manages the organization. The answer is the same whether or not an account uses the address: every refusal that does not depend on
    /// the account (the caller's rights, the address format, unknown roles) comes before the account is looked up; a role the caller may
    /// not assign is refused for every address but those of the members holding it; and an address no account uses (or, when addresses
    /// must be confirmed, whose account has not confirmed it) changes nothing and answers as a success. Only a member's own facts (the
    /// roles it holds, the last owner) make the answer differ, and the member listing shows them already.
    /// </summary>
    public Task<IdentityError?> AddMemberAsync(Guid actorId, Guid organizationId, AddOrganizationMemberRequest? request, CancellationToken cancellationToken) =>
        db.SerializedForOrganizationAsync(organizationId, token => AddMemberSerializedAsync(actorId, organizationId, request, token), cancellationToken);

    /// <summary>Replaces the roles of a member, named by its identifier; 404 when the user is not a member of that organization.</summary>
    public Task<IdentityError?> SetMemberRolesAsync(
        Guid actorId, Guid organizationId, Guid userId, SetOrganizationMemberRolesRequest? request, CancellationToken cancellationToken) =>
        db.SerializedForOrganizationAsync(organizationId, token => SetMemberRolesSerializedAsync(actorId, organizationId, userId, request, token), cancellationToken);

    /// <summary>
    /// The roles a manager needs to change the roles of the members: those it may assign there, with their permissions, and those a member
    /// holds there without the manager being able to assign them, by identifier and name only (the member listing shows these names).
    /// </summary>
    public async Task<Outcome<IReadOnlyList<OrganizationRoleSummary>>> ListRolesAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var manager = await CheckManagerAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (manager.Error is not null)
        {
            return manager.Error;
        }

        var assignable = await (await AssignableRolesAsync(manager.Value!, actorId, organizationId, cancellationToken).ConfigureAwait(false))
            .Select(role => role.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        var roles = await db.Roles.AsNoTracking()
            .Where(role => assignable.Contains(role.Id)
                || db.Members.Any(member => member.OrganizationId == organizationId
                    && db.UserRoles.Any(assignment => assignment.RoleId == role.Id && assignment.UserId == member.UserId && assignment.OrganizationId == organizationId)))
            .OrderBy(role => role.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        var grants = (await db.RolePermissions.AsNoTracking().Where(grant => assignable.Contains(grant.RoleId)).ToListAsync(cancellationToken).ConfigureAwait(false))
            .ToLookup(grant => grant.RoleId, grant => grant.Permission);
        return new Outcome<IReadOnlyList<OrganizationRoleSummary>>(
            [.. roles.Select(role => assignable.Contains(role.Id)
                ? new OrganizationRoleSummary(role.Id, role.Name, Assignable: true, [.. grants[role.Id].Order(StringComparer.Ordinal)])
                : new OrganizationRoleSummary(role.Id, role.Name, Assignable: false, Permissions: null))],
            null);
    }

    /// <summary>Removes the member, its roles and its resource grants in that organization.</summary>
    public Task<IdentityError?> RemoveMemberAsync(Guid actorId, Guid organizationId, Guid userId, CancellationToken cancellationToken) =>
        db.SerializedForOrganizationAsync(organizationId, token => RemoveMemberSerializedAsync(actorId, organizationId, userId, token), cancellationToken);

    // Runs under the organization lock: the rights of the caller and the owners left are read after any concurrent change committed.
    private async Task<IdentityError?> AddMemberSerializedAsync(Guid actorId, Guid organizationId, AddOrganizationMemberRequest? request, CancellationToken cancellationToken)
    {
        var manager = await CheckManagerAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (manager.Error is not null)
        {
            return manager.Error;
        }

        // Before the address is read, so a manager who may not add by address gets the same answer for every address.
        if (!manager.Value!.IsAdministrator && !await rights.CanCreateAsync(actorId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Forbidden;
        }

        var roles = await ReadRolesAsync(request?.RoleIds, cancellationToken).ConfigureAwait(false);
        if (roles.Error is not null)
        {
            return roles.Error;
        }

        if (!InputRules.IsValidEmail(request?.Email))
        {
            return IdentityErrors.Validation("Give the e-mail address of the account to add.");
        }

        // An address no account may join with goes through the same check of the roles as an account that is not a member.
        var user = await FindUserAsync(request!.Email, cancellationToken).ConfigureAwait(false);
        return await ReplaceRolesAsync(manager.Value, actorId, organizationId, user?.Id, roles.Value!, cancellationToken).ConfigureAwait(false);
    }

    // Runs under the organization lock, like AddMemberSerializedAsync.
    private async Task<IdentityError?> SetMemberRolesSerializedAsync(
        Guid actorId, Guid organizationId, Guid userId, SetOrganizationMemberRolesRequest? request, CancellationToken cancellationToken)
    {
        var manager = await CheckManagerAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (manager.Error is not null)
        {
            return manager.Error;
        }

        // A missing body never reads as "take every role away".
        if (request?.RoleIds is null)
        {
            return IdentityErrors.Validation("Give the roles of the member; an empty list takes every role away.");
        }

        var roles = await ReadRolesAsync(request.RoleIds, cancellationToken).ConfigureAwait(false);
        if (roles.Error is not null)
        {
            return roles.Error;
        }

        // Only a member of this organization: a member of another one, or no account at all, is the same 404.
        if (!await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such member.");
        }

        return await ReplaceRolesAsync(manager.Value!, actorId, organizationId, userId, roles.Value!, cancellationToken).ConfigureAwait(false);
    }

    // The roles asked for: at most MaximumRolesPerMember, all existing. Whether the caller may assign them depends on the roles held.
    private async Task<Outcome<RequestedRoles>> ReadRolesAsync(IReadOnlyList<Guid>? requested, CancellationToken cancellationToken)
    {
        var roleIds = (requested ?? []).Distinct().ToList();
        if (roleIds.Count > MaximumRolesPerMember)
        {
            return IdentityErrors.Validation($"A member holds at most {MaximumRolesPerMember} roles.");
        }

        var owners = await db.Roles.AsNoTracking().Where(role => roleIds.Contains(role.Id)).Select(role => role.IsOwnerRole)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        return owners.Count == roleIds.Count ? new RequestedRoles(roleIds, IncludesOwner: owners.Contains(true)) : IdentityErrors.NotFound("No such role.");
    }

    // Applies the difference between the roles held and the roles asked for, once every role taken away or added is one the caller may
    // assign: a role the caller cannot give back is never lost, and a role that stays is left untouched. Without an account (null) nothing
    // is held and nothing changes, but the roles asked for are refused exactly as for an account that is not a member.
    private async Task<IdentityError?> ReplaceRolesAsync(
        Manager manager, Guid actorId, Guid organizationId, Guid? userId, RequestedRoles requested, CancellationToken cancellationToken)
    {
        var held = await db.UserRoles.AsNoTracking().Where(role => role.UserId == userId && role.OrganizationId == organizationId).Select(role => role.RoleId)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var removed = held.Except(requested.RoleIds).ToList();
        var added = requested.RoleIds.Except(held).ToList();
        var assignable = await AssignableRolesAsync(manager, actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (await assignable.CountAsync(role => removed.Contains(role.Id) || added.Contains(role.Id), cancellationToken).ConfigureAwait(false) != removed.Count + added.Count)
        {
            return IdentityErrors.Forbidden;
        }

        if (userId is not { } memberId)
        {
            return null;
        }

        var refused = await CheckOwnerChangeAsync(manager, organizationId, memberId, requested.IncludesOwner, cancellationToken).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        await EnsureMemberAsync(organizationId, memberId, cancellationToken).ConfigureAwait(false);
        await db.UserRoles.Where(role => role.UserId == memberId && role.OrganizationId == organizationId && removed.Contains(role.RoleId))
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        db.UserRoles.AddRange(added.Select(roleId => new LyraUserRole { Id = Guid.NewGuid(), UserId = memberId, RoleId = roleId, OrganizationId = organizationId }));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    // Runs under the organization lock, like SetMemberRolesAsync.
    private async Task<IdentityError?> RemoveMemberSerializedAsync(Guid actorId, Guid organizationId, Guid userId, CancellationToken cancellationToken)
    {
        var manager = await CheckManagerAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (manager.Error is not null)
        {
            return manager.Error;
        }

        var refused = await CheckOwnerChangeAsync(manager.Value!, organizationId, userId, keepsOwner: false, cancellationToken).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        await db.UserRoles.Where(role => role.UserId == userId && role.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        await db.ResourceGrants.Where(grant => grant.UserId == userId && grant.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        var removed = await db.Members.Where(member => member.UserId == userId && member.OrganizationId == organizationId)
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return removed == 0 ? IdentityErrors.NotFound("No such member.") : null;
    }

    private async Task<Outcome<Manager>> CheckManagerAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var missing = await OrganizationMissingAsync(organizationId, cancellationToken).ConfigureAwait(false);
        if (missing is not null)
        {
            return missing;
        }

        if (await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false))
        {
            return new Manager(IsAdministrator: true, IsOwner: false);
        }

        var isOwner = await rights.HoldsOwnerRoleAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        var allowed = await rights.ManagesAsync(actorId, organizationId, isOwner, cancellationToken).ConfigureAwait(false);
        return allowed ? new Manager(IsAdministrator: false, isOwner) : IdentityErrors.Forbidden;
    }

    // The roles the caller may give and take away: every role for an administrator; otherwise those carrying no more than the caller holds
    // in this organization, and an owner role only for an owner.
    private async Task<IQueryable<LyraRole>> AssignableRolesAsync(Manager manager, Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var roles = db.Roles.AsNoTracking();
        if (manager.IsAdministrator)
        {
            return roles;
        }

        var held = await HeldPermissionsAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        return roles.Where(role => (!role.IsOwnerRole || manager.IsOwner)
            && !db.RolePermissions.Any(grant => grant.RoleId == role.Id && !held.Contains(grant.Permission)));
    }

    private Task<List<string>> HeldPermissionsAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken) =>
        db.UserRoles.AsNoTracking()
            .Where(assignment => assignment.UserId == actorId && assignment.OrganizationId == organizationId)
            .Join(db.RolePermissions.AsNoTracking(), assignment => assignment.RoleId, grant => grant.RoleId, (_, grant) => grant.Permission)
            .Distinct().ToListAsync(cancellationToken);

    // Only an owner or an administrator touches an owner, and the organization always keeps at least one owner.
    private async Task<IdentityError?> CheckOwnerChangeAsync(Manager manager, Guid organizationId, Guid userId, bool keepsOwner, CancellationToken cancellationToken)
    {
        if (!await rights.HoldsOwnerRoleAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        if (!manager.IsAdministrator && !manager.IsOwner)
        {
            return IdentityErrors.Forbidden;
        }

        if (keepsOwner)
        {
            return null;
        }

        var otherOwner = await rights.OwnerAssignments(organizationId).AnyAsync(assignment => assignment.UserId != userId, cancellationToken).ConfigureAwait(false);
        return otherOwner ? null : IdentityErrors.LastOwner;
    }

    private async Task<IdentityError?> OrganizationMissingAsync(Guid organizationId, CancellationToken cancellationToken) =>
        await db.Organizations.AnyAsync(organization => organization.Id == organizationId, cancellationToken).ConfigureAwait(false)
            ? null
            : IdentityErrors.NotFound("No such organization.");

    private async Task EnsureMemberAsync(Guid organizationId, Guid userId, CancellationToken cancellationToken)
    {
        if (!await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
        {
            db.Members.Add(new LyraOrganizationMember { OrganizationId = organizationId, UserId = userId, JoinedAt = time.GetUtcNow().UtcDateTime });
        }
    }

    private async Task<LyraUser?> FindUserAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = InputRules.NormalizeEmail(email);
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(candidate => candidate.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
        return user is { EmailConfirmed: false } && features.EmailConfirmationRequired ? null : user;
    }

    // The slug of the name, or the first free "-2", "-3"... after it, read in one statement whatever the number of organizations sharing
    // that slug. A slug has at most 100 characters and the stored slug 120, so a suffix always fits.
    private async Task<string> UniqueSlugAsync(string name, CancellationToken cancellationToken)
    {
        var baseSlug = Slugs.From(name);
        var prefix = baseSlug + "-";
        var taken = (await db.Organizations.AsNoTracking()
            .Where(organization => organization.Slug == baseSlug || organization.Slug.StartsWith(prefix))
            .Select(organization => organization.Slug)
            .ToListAsync(cancellationToken).ConfigureAwait(false)).ToHashSet(StringComparer.Ordinal);
        var slug = baseSlug;
        for (var suffix = 2; taken.Contains(slug); suffix++)
        {
            slug = $"{baseSlug}-{suffix}";
        }

        return slug;
    }

    private sealed record Manager(bool IsAdministrator, bool IsOwner);

    private sealed record RequestedRoles(List<Guid> RoleIds, bool IncludesOwner);
}
