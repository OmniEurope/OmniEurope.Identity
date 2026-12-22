using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// User administration: list, disable, enable, reset link, administrator flag, authenticator reset. The change that would
/// leave no administrator who can sign in is refused, even when administrators act on each other at the same moment.
/// </summary>
internal sealed class AdminUserService(IdentityDb db, SessionService sessions, EmailFlowService emails, TwoFactorService twoFactor)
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

        return await db.SerializedForAdministratorsAsync(
            userId,
            async (administrators, token) =>
            {
                var changed = await ChangeAsync(userId, administrators, disabled, user => user.IsDisabled = disabled, token).ConfigureAwait(false);
                if (disabled && changed.Error is null)
                {
                    await sessions.RevokeAllAsync(userId, null, token).ConfigureAwait(false);
                }

                return changed;
            },
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<UserSummary>> SetAdministratorAsync(Guid actorId, Guid userId, bool administrator, CancellationToken cancellationToken)
    {
        if (!administrator && actorId == userId)
        {
            return IdentityErrors.Validation("You cannot remove your own administrator flag.");
        }

        // BootstrapAppliedAt is kept as it is: a bootstrap address whose flag is removed here is not promoted again.
        return await db.SerializedForAdministratorsAsync(
            userId,
            (administrators, token) => ChangeAsync(userId, administrators, !administrator, user => user.IsAdministrator = administrator, token),
            cancellationToken).ConfigureAwait(false);
    }

    // Refuses to take an enabled administrator away when no other one can sign in. The administrators given are locked: one who can still
    // sign in here can until the commit. One promoted or confirmed since they were read is not counted, so a refusal can only be too careful:
    // the request can be sent again. The one taken away is protected even when it cannot sign in: it may be the only one left to confirm.
    private async Task<Outcome<UserSummary>> ChangeAsync(
        Guid userId, IReadOnlyList<Guid> administrators, bool takesAway, Action<LyraUser> change, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return UserNotFound;
        }

        if (takesAway && user is { IsAdministrator: true, IsDisabled: false }
            && !await db.AdministratorsWhoCanSignIn.AnyAsync(other => other.Id != userId && administrators.Contains(other.Id), cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.LastAdministrator;
        }

        change(user);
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

    /// <summary>
    /// Turns the authenticator of a user who lost it off (secret, recovery codes and their key deleted) and closes the user's sessions.
    /// An administrator turns their own off with their password, like any user.
    /// </summary>
    public async Task<Outcome<UserSummary>> ResetTwoFactorAsync(Guid actorId, Guid userId, CancellationToken cancellationToken)
    {
        if (actorId == userId)
        {
            return IdentityErrors.Validation("Turn your own authenticator off from your account, with your password.");
        }

        return await db.SerializedForUserAsync(userId, token => ResetTwoFactorSerializedAsync(userId, token), cancellationToken).ConfigureAwait(false);
    }

    // Under the lock, a second step running at the same moment opened its session before, and it is closed here, or finds no authenticator.
    private async Task<Outcome<UserSummary>> ResetTwoFactorSerializedAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return UserNotFound;
        }

        await twoFactor.TurnOffAsync(user, cancellationToken).ConfigureAwait(false);
        await sessions.RevokeAllAsync(user.Id, null, cancellationToken).ConfigureAwait(false);
        return UserProfiles.ToSummary(user);
    }

    private static IdentityError UserNotFound => IdentityErrors.NotFound("No such user.");
}
