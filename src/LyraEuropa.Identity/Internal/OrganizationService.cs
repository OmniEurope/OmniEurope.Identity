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
/// <item>assigns only roles whose permissions are all among the permissions of the roles the caller holds in that organization
/// (an owner holds exactly the permissions of the owner role, nothing more), and assigns an owner role only when holding one;</item>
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
    /// the account (the caller's rights, the address format, the roles) comes before the account is looked up, and an address no account
    /// uses (or, when addresses must be confirmed, whose account has not confirmed it) changes nothing and answers as a success. Only a
    /// member's own facts (an owner's roles, the last owner) refuse afterwards, and the member listing shows them already.
    /// </summary>
    public Task<IdentityError?> AddMemberAsync(Guid actorId, Guid organizationId, AddOrganizationMemberRequest? request, CancellationToken cancellationToken) =>
        db.SerializedForOrganizationAsync(organizationId, token => AddMemberSerializedAsync(actorId, organizationId, request, token), cancellationToken);

    /// <summary>Replaces the roles of a member, named by its identifier; 404 when the user is not a member of that organization.</summary>
    public Task<IdentityError?> SetMemberRolesAsync(
        Guid actorId, Guid organizationId, Guid userId, SetOrganizationMemberRolesRequest? request, CancellationToken cancellationToken) =>
        db.SerializedForOrganizationAsync(organizationId, token => SetMemberRolesSerializedAsync(actorId, organizationId, userId, request, token), cancellationToken);

    /// <summary>The roles the caller may hand out in that organization: every role for an administrator, else those within its own.</summary>
    public async Task<Outcome<IReadOnlyList<RoleSummary>>> AssignableRolesAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var manager = await CheckManagerAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (manager.Error is not null)
        {
            return manager.Error;
        }

        var roles = await db.Roles.AsNoTracking().OrderBy(role => role.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        var grants = await db.RolePermissions.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        var held = manager.Value!.IsAdministrator ? null : await HeldPermissionsAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        var assignable = roles.Where(role => held is null
            || ((!role.IsOwnerRole || manager.Value.IsOwner) && grants.Where(grant => grant.RoleId == role.Id).All(grant => held.Contains(grant.Permission))));
        return new Outcome<IReadOnlyList<RoleSummary>>(
            [.. assignable.Select(role => new RoleSummary(role.Id, role.Name, [.. grants.Where(grant => grant.RoleId == role.Id).Select(grant => grant.Permission).Order(StringComparer.Ordinal)]))],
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

        var roles = await CheckRolesAsync(manager.Value, actorId, organizationId, request?.RoleIds, cancellationToken).ConfigureAwait(false);
        if (roles.Error is not null)
        {
            return roles.Error;
        }

        if (!InputRules.IsValidEmail(request?.Email))
        {
            return IdentityErrors.Validation("Give the e-mail address of the account to add.");
        }

        // From here on the account decides: an address no account may join with changes nothing and answers as the success below.
        var user = await FindUserAsync(request!.Email, cancellationToken).ConfigureAwait(false);
        return user is null ? null : await ReplaceRolesAsync(manager.Value, organizationId, user.Id, roles.Value!, cancellationToken).ConfigureAwait(false);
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

        var roles = await CheckRolesAsync(manager.Value!, actorId, organizationId, request.RoleIds, cancellationToken).ConfigureAwait(false);
        if (roles.Error is not null)
        {
            return roles.Error;
        }

        // Only a member of this organization: a member of another one, or no account at all, is the same 404.
        if (!await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such member.");
        }

        return await ReplaceRolesAsync(manager.Value!, organizationId, userId, roles.Value!, cancellationToken).ConfigureAwait(false);
    }

    // The roles asked for: at most MaximumRolesPerMember, all existing, all of them the caller may hand out.
    private async Task<Outcome<RoleChange>> CheckRolesAsync(
        Manager manager, Guid actorId, Guid organizationId, IReadOnlyList<Guid>? requested, CancellationToken cancellationToken)
    {
        var roleIds = (requested ?? []).Distinct().ToList();
        if (roleIds.Count > MaximumRolesPerMember)
        {
            return IdentityErrors.Validation($"A member holds at most {MaximumRolesPerMember} roles.");
        }

        var owners = await db.Roles.AsNoTracking().Where(role => roleIds.Contains(role.Id)).Select(role => role.IsOwnerRole)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        if (owners.Count != roleIds.Count)
        {
            return IdentityErrors.NotFound("No such role.");
        }

        var change = new RoleChange(roleIds, KeepsOwner: owners.Contains(true));
        var refused = await CheckAssignableAsync(manager, actorId, organizationId, roleIds, change.KeepsOwner, cancellationToken).ConfigureAwait(false);
        return refused is null ? change : refused;
    }

    private async Task<IdentityError?> ReplaceRolesAsync(Manager manager, Guid organizationId, Guid userId, RoleChange change, CancellationToken cancellationToken)
    {
        var refused = await CheckOwnerChangeAsync(manager, organizationId, userId, change.KeepsOwner, cancellationToken).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        await EnsureMemberAsync(organizationId, userId, cancellationToken).ConfigureAwait(false);
        await db.UserRoles.Where(role => role.UserId == userId && role.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        db.UserRoles.AddRange(change.RoleIds.Select(roleId => new LyraUserRole { Id = Guid.NewGuid(), UserId = userId, RoleId = roleId, OrganizationId = organizationId }));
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

    // A non-administrator never hands out more than it holds in this organization, and never makes an owner without being one.
    private async Task<IdentityError?> CheckAssignableAsync(
        Manager manager, Guid actorId, Guid organizationId, List<Guid> roleIds, bool assignsOwner, CancellationToken cancellationToken)
    {
        if (manager.IsAdministrator)
        {
            return null;
        }

        if (assignsOwner && !manager.IsOwner)
        {
            return IdentityErrors.Forbidden;
        }

        var held = await HeldPermissionsAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        var exceeds = await db.RolePermissions.AsNoTracking()
            .AnyAsync(grant => roleIds.Contains(grant.RoleId) && !held.Contains(grant.Permission), cancellationToken).ConfigureAwait(false);
        return exceeds ? IdentityErrors.Forbidden : null;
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

    private sealed record RoleChange(List<Guid> RoleIds, bool KeepsOwner);
}
