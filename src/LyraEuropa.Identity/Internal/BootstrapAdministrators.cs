using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Gives the administrator flag to the configured addresses once, and only once the address is confirmed, so registering with
/// someone else's address grants nothing. The promotion is stamped in <see cref="LyraUser.BootstrapAppliedAt"/>: an account the
/// list already promoted is never promoted again, so an administrator flag removed later stays removed. The row decides, in one
/// statement, never the loaded account: a flag removed while a sign-in or a startup was running is not given back by it.
/// The address of the account must be the listed one, case ignored (<see cref="InputRules.IsSameAddress"/>): the normalized form that
/// selects an account is shared by addresses written with other letters, which are the mailboxes of someone else.
/// </summary>
internal sealed class BootstrapAdministrators(IdentityDb db, IOptions<LyraIdentityOptions> options, TimeProvider time, ILogger<BootstrapAdministrators> logger)
{
    /// <summary>
    /// Saves the pending changes of the account, then promotes it when its confirmed address is listed and the list never applied to it.
    /// The loaded account is then read again, so it shows the flag as the database has it.
    /// </summary>
    public async Task ApplyAsync(LyraUser user, CancellationToken cancellationToken)
    {
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        if (user.BootstrapAppliedAt is null && user.EmailConfirmed && IsListed(user, Addresses()))
        {
            await PromoteAsync(user.Id, cancellationToken).ConfigureAwait(false);
            await db.ReloadAsync(user, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Promotes every account whose confirmed address is listed and the list never applied to: one statement per account, in identifier order,
    /// each committed on its own. The startup never holds one account while it waits for another, so it cannot deadlock with a change that
    /// locks several; interrupted, the next startup promotes the rest. The database only narrows the search: its collation may take another
    /// address for a listed one, so each address found is compared here before its account is promoted. An account refused only because
    /// its address is written with other letters than the listed one is named in the log by its identifier, never by its address.
    /// </summary>
    public async Task ApplyToAllAsync(CancellationToken cancellationToken)
    {
        var addresses = Addresses();
        if (addresses.Count > 0)
        {
            var emails = addresses.Select(InputRules.NormalizeEmail).Distinct(StringComparer.Ordinal).ToList();
            var found = await NeverApplied(db.Users.AsNoTracking().Where(user => emails.Contains(user.NormalizedEmail)))
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var user in found.OrderBy(user => user.Id))
            {
                if (IsListed(user, addresses))
                {
                    await PromoteAsync(user.Id, cancellationToken).ConfigureAwait(false);
                }
                else if (!user.IsAdministrator && emails.Exists(email => IdentityDb.UsesAddress(user, email)))
                {
                    logger.LogWarning(
                        "The account {UserId} is not made administrator: its address and the one listed in BootstrapAdministrators have the same upper case but not the same letters.",
                        user.Id);
                }
            }
        }
    }

    private List<string> Addresses() => [.. options.Value.BootstrapAdministrators.Where(InputRules.IsValidEmail)];

    private static bool IsListed(LyraUser user, List<string> addresses) =>
        addresses.Exists(address => IdentityDb.UsesAddress(user, InputRules.NormalizeEmail(address)) && InputRules.IsSameAddress(user.Email, address));

    private static IQueryable<LyraUser> NeverApplied(IQueryable<LyraUser> users) =>
        users.Where(user => user.EmailConfirmed && user.BootstrapAppliedAt == null);

    private Task<int> PromoteAsync(Guid userId, CancellationToken cancellationToken)
    {
        DateTime? now = time.GetUtcNow().UtcDateTime;
        return NeverApplied(db.Users.Where(user => user.Id == userId))
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(user => user.IsAdministrator, true).SetProperty(user => user.BootstrapAppliedAt, now), cancellationToken);
    }
}
