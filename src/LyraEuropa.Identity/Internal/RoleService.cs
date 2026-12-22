using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Roles and role assignments. A role only carries declared permission keys. The changes of one role (a save, its deletion, an
/// assignment) run one after the other, and a save is one transaction: nobody ever reads the role with a part of its permissions, which
/// would let a manager assign it, or view as someone who holds it, for that moment. A taken name is a conflict, whether the check or the
/// unique index finds it.
/// </summary>
internal sealed class RoleService(IdentityDb db, OrganizationRights rights, IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    public const int MaximumRoleNameLength = 100;

    public async Task<List<RoleSummary>> ListAsync(CancellationToken cancellationToken)
    {
        var roles = await db.Roles.AsNoTracking().OrderBy(role => role.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        var permissions = await db.RolePermissions.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        return [.. roles.Select(role => ToSummary(role, permissions.Where(grant => grant.RoleId == role.Id).Select(grant => grant.Permission)))];
    }

    public async Task<Outcome<RoleSummary>> CreateAsync(SaveRoleRequest? request, CancellationToken cancellationToken)
    {
        var invalid = await ValidateAsync(request, null, cancellationToken).ConfigureAwait(false);
        if (invalid is not null)
        {
            return invalid;
        }

        return await UnlessNameTakenAsync(
            db.InOneTransactionAsync(token => InsertAsync(request!, token), cancellationToken), request, null, cancellationToken).ConfigureAwait(false);
    }

    public Task<Outcome<RoleSummary>> UpdateAsync(Guid roleId, SaveRoleRequest? request, CancellationToken cancellationToken) =>
        UnlessNameTakenAsync(
            db.SerializedForRoleAsync(roleId, token => UpdateSerializedAsync(roleId, request, token), cancellationToken), request, roleId, cancellationToken);

    private async Task<Outcome<RoleSummary>> InsertAsync(SaveRoleRequest request, CancellationToken cancellationToken)
    {
        var role = new LyraRole { Id = Guid.NewGuid(), Name = request.Name.Trim(), CreatedAt = time.GetUtcNow().UtcDateTime };
        db.Roles.Add(role);
        var permissions = Requested(request);
        AddPermissions(role.Id, permissions);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return ToSummary(role, permissions);
    }

    // Another request can take the name after the check: the unique index then refuses the save, and its transaction is rolled back before
    // the name is looked up again. Any other failure goes through as it is.
    private async Task<Outcome<RoleSummary>> UnlessNameTakenAsync(
        Task<Outcome<RoleSummary>> save, SaveRoleRequest? request, Guid? roleId, CancellationToken cancellationToken)
    {
        try
        {
            return await save.ConfigureAwait(false);
        }
        catch (DbUpdateException)
        {
            if (!await IsNameTakenAsync(request!.Name.Trim(), roleId, cancellationToken).ConfigureAwait(false))
            {
                throw;
            }

            return IdentityErrors.RoleNameTaken;
        }
    }

    public Task<IdentityError?> DeleteAsync(Guid roleId, CancellationToken cancellationToken) =>
        db.SerializedForRoleAsync(roleId, token => DeleteSerializedAsync(roleId, token), cancellationToken);

    // Writes the difference only, in one save: a permission the role keeps is never removed, and a role saved unchanged writes nothing.
    private async Task<Outcome<RoleSummary>> UpdateSerializedAsync(Guid roleId, SaveRoleRequest? request, CancellationToken cancellationToken)
    {
        var role = await db.ReadRoleAsync(roleId, cancellationToken).ConfigureAwait(false);
        if (role is null)
        {
            return RoleNotFound;
        }

        var invalid = await ValidateAsync(request, roleId, cancellationToken).ConfigureAwait(false);
        if (invalid is not null)
        {
            return invalid;
        }

        role.Name = request!.Name.Trim();
        var permissions = Requested(request);
        db.Forget(db.RolePermissions, grant => grant.RoleId == roleId);
        var held = await db.RolePermissions.Where(grant => grant.RoleId == roleId).ToListAsync(cancellationToken).ConfigureAwait(false);
        db.RolePermissions.RemoveRange(held.Where(grant => !permissions.Contains(grant.Permission, StringComparer.Ordinal)));
        AddPermissions(roleId, permissions.Except(held.Select(grant => grant.Permission), StringComparer.Ordinal));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return ToSummary(role, permissions);
    }

    private async Task<IdentityError?> DeleteSerializedAsync(Guid roleId, CancellationToken cancellationToken)
    {
        var role = await db.ReadRoleAsync(roleId, cancellationToken).ConfigureAwait(false);
        if (role is null)
        {
            return RoleNotFound;
        }

        if (role.IsOwnerRole)
        {
            return IdentityErrors.Validation("The organization owner role cannot be deleted.");
        }

        // The database deletes the permissions and the assignments with the role.
        db.Forget(db.RolePermissions, grant => grant.RoleId == roleId);
        db.Forget(db.UserRoles, assignment => assignment.RoleId == roleId);
        db.Roles.Remove(role);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    public async Task<IdentityError?> AssignAsync(AssignRoleRequest? request, CancellationToken cancellationToken)
    {
        if (request is null)
        {
            return IdentityErrors.Validation("The assignment is required.");
        }

        // In an organization, the membership is checked and the role given under the organization lock, like every member change: the role
        // cannot outlive a removal running at the same moment. Everywhere, the role lock keeps one row per assignment.
        Task<IdentityError?> UnderRoleLockAsync(CancellationToken token) =>
            db.SerializedForRoleAsync(request.RoleId, inner => AssignSerializedAsync(request, inner), token);
        return request.OrganizationId is { } organizationId
            ? await db.SerializedForOrganizationAsync(organizationId, UnderRoleLockAsync, cancellationToken).ConfigureAwait(false)
            : await UnderRoleLockAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<IdentityError?> AssignSerializedAsync(AssignRoleRequest request, CancellationToken cancellationToken)
    {
        var invalid = await ValidateAssignmentAsync(request, cancellationToken).ConfigureAwait(false);
        if (invalid is not null)
        {
            return invalid;
        }

        if (!await AssignmentQuery(request).AnyAsync(cancellationToken).ConfigureAwait(false))
        {
            db.UserRoles.Add(new LyraUserRole { Id = Guid.NewGuid(), UserId = request.UserId, RoleId = request.RoleId, OrganizationId = request.OrganizationId });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    public async Task<IdentityError?> UnassignAsync(AssignRoleRequest? request, CancellationToken cancellationToken)
    {
        if (request is null)
        {
            return IdentityErrors.Validation("The assignment is required.");
        }

        // An assignment in an organization may be its last owner: the check and the removal run under the organization lock, so two
        // removals of the two owners at the same moment cannot both pass.
        return request.OrganizationId is { } organizationId
            ? await db.SerializedForOrganizationAsync(organizationId, token => UnassignCheckedAsync(request, token), cancellationToken).ConfigureAwait(false)
            : await UnassignCheckedAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async Task<IdentityError?> UnassignCheckedAsync(AssignRoleRequest request, CancellationToken cancellationToken)
    {
        if (await RemovesLastOwnerAsync(request, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.LastOwner;
        }

        await AssignmentQuery(request).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    // An organization keeps at least one owner, whoever removes the role (administrators included). Only a member is an owner: a row left
    // by someone who is no longer one can always go, and never stands for the last owner.
    private async Task<bool> RemovesLastOwnerAsync(AssignRoleRequest request, CancellationToken cancellationToken)
    {
        if (request.OrganizationId is not { } organizationId)
        {
            return false;
        }

        var owners = await rights.OwnerAssignments(organizationId).Select(assignment => new { assignment.UserId, assignment.RoleId })
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        return owners.Count > 0 && owners.TrueForAll(owner => owner.UserId == request.UserId && owner.RoleId == request.RoleId);
    }

    private IQueryable<LyraUserRole> AssignmentQuery(AssignRoleRequest request) =>
        db.UserRoles.Where(assignment => assignment.UserId == request.UserId && assignment.RoleId == request.RoleId && assignment.OrganizationId == request.OrganizationId);

    private async Task<IdentityError?> ValidateAsync(SaveRoleRequest? request, Guid? roleId, CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > MaximumRoleNameLength)
        {
            return IdentityErrors.Validation($"The role name is required and has at most {MaximumRoleNameLength} characters.");
        }

        var undeclared = (request.Permissions ?? []).Where(permission => !options.Value.Permissions.IsDeclared(permission)).ToList();
        if (undeclared.Count > 0)
        {
            return IdentityErrors.Validation($"The permission '{undeclared[0]}' is not declared by the application.");
        }

        return await IsNameTakenAsync(request.Name.Trim(), roleId, cancellationToken).ConfigureAwait(false) ? IdentityErrors.RoleNameTaken : null;
    }

    // Compared by the database on purpose: its unique index decides which names are free, look-alikes included. A name only ever refuses a
    // save; the rights of a role are its permissions.
    private Task<bool> IsNameTakenAsync(string name, Guid? exceptRoleId, CancellationToken cancellationToken) =>
        db.Roles.AnyAsync(role => role.Name == name && role.Id != exceptRoleId, cancellationToken);

    private async Task<IdentityError?> ValidateAssignmentAsync(AssignRoleRequest request, CancellationToken cancellationToken)
    {
        if (!await db.Users.AnyAsync(user => user.Id == request.UserId, cancellationToken).ConfigureAwait(false)
            || !await db.Roles.AnyAsync(role => role.Id == request.RoleId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such user or role.");
        }

        if (request.OrganizationId is not { } organizationId)
        {
            return null;
        }

        if (!options.Value.Organizations.Enabled)
        {
            return IdentityErrors.FeatureDisabled;
        }

        var member = await db.Members.AnyAsync(candidate => candidate.OrganizationId == organizationId && candidate.UserId == request.UserId, cancellationToken)
            .ConfigureAwait(false);
        return member ? null : IdentityErrors.Validation("The user is not a member of the organization.");
    }

    private static List<string> Requested(SaveRoleRequest request) =>
        [.. (request.Permissions ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    private void AddPermissions(Guid roleId, IEnumerable<string> permissions) =>
        db.RolePermissions.AddRange(permissions.Select(permission => new LyraRolePermission { RoleId = roleId, Permission = permission }));

    private static RoleSummary ToSummary(LyraRole role, IEnumerable<string> permissions) =>
        new(role.Id, role.Name, [.. permissions.Order(StringComparer.Ordinal)]);

    private static IdentityError RoleNotFound => IdentityErrors.NotFound("No such role.");
}
