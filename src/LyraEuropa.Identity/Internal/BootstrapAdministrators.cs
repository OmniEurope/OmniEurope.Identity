using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Gives the administrator flag to the configured addresses once, and only once the address is confirmed, so registering with
/// someone else's address grants nothing. The promotion is stamped in <see cref="LyraUser.BootstrapAppliedAt"/>: an account the
/// list already promoted is never promoted again, so an administrator flag removed later stays removed. The row decides, in one
/// statement, never the loaded account: a flag removed while a sign-in or a startup was running is not given back by it.
/// </summary>
internal sealed class BootstrapAdministrators(IdentityDb db, IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    /// <summary>
    /// Saves the pending changes of the account, then promotes it when its confirmed address is listed and the list never applied to it.
    /// The loaded account is then read again, so it shows the flag as the database has it.
    /// </summary>
    public async Task ApplyAsync(LyraUser user, CancellationToken cancellationToken)
    {
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        if (user.BootstrapAppliedAt is null && user.EmailConfirmed && NormalizedEmails().Contains(user.NormalizedEmail, StringComparer.Ordinal))
        {
            await PromoteAsync(user.Id, cancellationToken).ConfigureAwait(false);
            await db.ReloadAsync(user, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Promotes every account whose confirmed address is listed and the list never applied to: one statement per account, in identifier order,
    /// each committed on its own. The startup never holds one account while it waits for another, so it cannot deadlock with a change that
    /// locks several; interrupted, the next startup promotes the rest. The database only narrows the search: its collation may take another
    /// address for a listed one, so each address found is compared here before its account is promoted.
    /// </summary>
    public async Task ApplyToAllAsync(CancellationToken cancellationToken)
    {
        var emails = NormalizedEmails();
        if (emails.Count > 0)
        {
            var found = await NeverApplied(db.Users.Where(user => emails.Contains(user.NormalizedEmail)))
                .Select(user => new { user.Id, user.NormalizedEmail }).ToListAsync(cancellationToken).ConfigureAwait(false);
            var listed = found.Where(user => emails.Contains(user.NormalizedEmail, StringComparer.Ordinal));
            foreach (var id in listed.Select(user => user.Id).Order())
            {
                await PromoteAsync(id, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private List<string> NormalizedEmails() =>
        [.. options.Value.BootstrapAdministrators.Where(InputRules.IsValidEmail).Select(InputRules.NormalizeEmail).Distinct(StringComparer.Ordinal)];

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
