using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Organizations and their members. Members are listed to members; managing them needs the organization management permission.</summary>
internal sealed class OrganizationService(
    IdentityDb db, IIdentityAuthorization authorization, UserProfiles profiles, IOptions<OmniIdentityOptions> options, TimeProvider time)
{
    public async Task<Outcome<OrganizationSummary>> CreateAsync(Guid userId, CreateOrganizationRequest? request, CancellationToken cancellationToken)
    {
        if (!options.Value.Organizations.AnyUserCanCreate && !await authorization.IsAdministratorAsync(userId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Forbidden;
        }

        if (!InputRules.IsValidName(request?.Name))
        {
            return IdentityErrors.Validation($"The organization name is required and has at most {InputRules.MaximumNameLength} characters.");
        }

        var now = time.GetUtcNow().UtcDateTime;
        var name = request!.Name.Trim();
        var organization = new OmniOrganization { Id = Guid.NewGuid(), Name = name, Slug = await UniqueSlugAsync(name, cancellationToken).ConfigureAwait(false), CreatedAt = now };
        db.Organizations.Add(organization);
        db.Members.Add(new OmniOrganizationMember { OrganizationId = organization.Id, UserId = userId, JoinedAt = now });
        var ownerRoles = await db.Roles.Where(role => role.IsOwnerRole).Select(role => role.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        db.UserRoles.AddRange(ownerRoles.Select(roleId => new OmniUserRole { Id = Guid.NewGuid(), UserId = userId, RoleId = roleId, OrganizationId = organization.Id }));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new OrganizationSummary(organization.Id, organization.Name, organization.Slug, UserProfiles.Utc(now));
    }

    public async Task<Outcome<IReadOnlyList<OrganizationMemberSummary>>> ListMembersAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var denied = await CheckAccessAsync(actorId, organizationId, manage: false, cancellationToken).ConfigureAwait(false);
        return denied is not null
            ? denied
            : new Outcome<IReadOnlyList<OrganizationMemberSummary>>(await profiles.MembersAsync(organizationId, cancellationToken).ConfigureAwait(false), null);
    }

    public async Task<Outcome<OrganizationMemberSummary>> AddMemberAsync(Guid actorId, Guid organizationId, AddOrganizationMemberRequest? request, CancellationToken cancellationToken)
    {
        var denied = await CheckAccessAsync(actorId, organizationId, manage: true, cancellationToken).ConfigureAwait(false);
        if (denied is not null)
        {
            return denied;
        }

        var user = await FindUserAsync(request?.Email, cancellationToken).ConfigureAwait(false);
        var roleIds = (request?.RoleIds ?? []).Distinct().ToList();
        var knownRoles = await db.Roles.CountAsync(role => roleIds.Contains(role.Id), cancellationToken).ConfigureAwait(false);
        if (user is null || knownRoles != roleIds.Count)
        {
            return IdentityErrors.NotFound("No such user or role.");
        }

        await EnsureMemberAsync(organizationId, user.Id, cancellationToken).ConfigureAwait(false);
        await db.UserRoles.Where(role => role.UserId == user.Id && role.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        db.UserRoles.AddRange(roleIds.Select(roleId => new OmniUserRole { Id = Guid.NewGuid(), UserId = user.Id, RoleId = roleId, OrganizationId = organizationId }));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        var members = await profiles.MembersAsync(organizationId, cancellationToken).ConfigureAwait(false);
        return members.First(member => member.UserId == user.Id);
    }

    public async Task<IdentityError?> RemoveMemberAsync(Guid actorId, Guid organizationId, Guid userId, CancellationToken cancellationToken)
    {
        var denied = await CheckAccessAsync(actorId, organizationId, manage: true, cancellationToken).ConfigureAwait(false);
        if (denied is not null)
        {
            return denied;
        }

        await db.UserRoles.Where(role => role.UserId == userId && role.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        var removed = await db.Members.Where(member => member.UserId == userId && member.OrganizationId == organizationId)
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return removed == 0 ? IdentityErrors.NotFound("No such member.") : null;
    }

    private async Task<IdentityError?> CheckAccessAsync(Guid actorId, Guid organizationId, bool manage, CancellationToken cancellationToken)
    {
        if (!await db.Organizations.AnyAsync(organization => organization.Id == organizationId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such organization.");
        }

        var allowed = manage
            ? await authorization.HasPermissionAsync(actorId, IdentityPermissions.ManageOrganization, organizationId, null, cancellationToken).ConfigureAwait(false)
            : await authorization.IsMemberAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false)
              || await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false);
        return allowed ? null : IdentityErrors.Forbidden;
    }

    private async Task EnsureMemberAsync(Guid organizationId, Guid userId, CancellationToken cancellationToken)
    {
        if (!await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
        {
            db.Members.Add(new OmniOrganizationMember { OrganizationId = organizationId, UserId = userId, JoinedAt = time.GetUtcNow().UtcDateTime });
        }
    }

    private async Task<OmniUser?> FindUserAsync(string? email, CancellationToken cancellationToken)
    {
        if (!InputRules.IsValidEmail(email))
        {
            return null;
        }

        var normalized = InputRules.NormalizeEmail(email!);
        return await db.Users.AsNoTracking().FirstOrDefaultAsync(user => user.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
    }

    private async Task<string> UniqueSlugAsync(string name, CancellationToken cancellationToken)
    {
        var baseSlug = Slugs.From(name);
        var slug = baseSlug;
        for (var suffix = 2; await db.Organizations.AnyAsync(organization => organization.Slug == slug, cancellationToken).ConfigureAwait(false); suffix++)
        {
            slug = $"{baseSlug}-{suffix}";
        }

        return slug;
    }
}
