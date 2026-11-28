using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Internal;

/// <summary>User administration: list, disable, enable, reset link, administrator flag.</summary>
internal sealed class AdminUserService(IdentityDb db, SessionService sessions, EmailFlowService emails)
{
    public const int DefaultPageSize = 20;
    public const int MaximumPageSize = 100;

    public async Task<PagedResult<UserSummary>> ListAsync(int? skip, int? take, string? search, CancellationToken cancellationToken)
    {
        var query = db.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            var upper = term.ToUpperInvariant();
            query = query.Where(user => user.NormalizedEmail.Contains(upper) || user.DisplayName.Contains(term));
        }

        var total = await query.CountAsync(cancellationToken).ConfigureAwait(false);
        var page = await query.OrderBy(user => user.NormalizedEmail)
            .Skip(Math.Max(0, skip ?? 0))
            .Take(Math.Clamp(take ?? DefaultPageSize, 1, MaximumPageSize))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        return new PagedResult<UserSummary>([.. page.Select(UserProfiles.ToSummary)], total);
    }

    public async Task<Outcome<UserSummary>> SetDisabledAsync(Guid actorId, Guid userId, bool disabled, CancellationToken cancellationToken)
    {
        if (disabled && actorId == userId)
        {
            return IdentityErrors.Validation("You cannot disable your own account.");
        }

        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return UserNotFound;
        }

        user.IsDisabled = disabled;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        if (disabled)
        {
            await sessions.RevokeAllAsync(user.Id, null, cancellationToken).ConfigureAwait(false);
        }

        return UserProfiles.ToSummary(user);
    }

    public async Task<Outcome<UserSummary>> SetAdministratorAsync(Guid actorId, Guid userId, bool administrator, CancellationToken cancellationToken)
    {
        if (!administrator && actorId == userId)
        {
            return IdentityErrors.Validation("You cannot remove your own administrator flag.");
        }

        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return UserNotFound;
        }

        // BootstrapAppliedAt is kept as it is: a bootstrap address whose flag is removed here is not promoted again.
        user.IsAdministrator = administrator;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return UserProfiles.ToSummary(user);
    }

    public async Task<IdentityError?> SendResetAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return UserNotFound;
        }

        return await emails.SendResetAsync(user, cancellationToken).ConfigureAwait(false) ? null : IdentityErrors.FeatureDisabled;
    }

    private static IdentityError UserNotFound => IdentityErrors.NotFound("No such user.");
}
