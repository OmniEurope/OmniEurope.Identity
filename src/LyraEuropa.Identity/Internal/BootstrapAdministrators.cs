using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Gives the administrator flag to the accounts of the configured addresses, at every startup and sign-in while they are listed. No account
/// is ever created here, and nobody loses the flag here. When the application requires e-mail confirmation, only a confirmed address counts,
/// so registering with someone else's address grants nothing; when it does not, the account that exists or registers with the address is
/// promoted without any other condition. A flag removed while the address is still listed is therefore given back: the address leaves the
/// list first. An account that has the flag is not written. <see cref="LyraUser.BootstrapAppliedAt"/> keeps the date of the first promotion
/// and decides nothing.
/// The address of the account must be the listed one, case ignored (<see cref="InputRules.IsSameAddress"/>): the normalized form that
/// selects an account is shared by addresses written with other letters, which are the mailboxes of someone else.
/// </summary>
internal sealed class BootstrapAdministrators(
    IdentityDb db, IOptions<LyraIdentityOptions> options, IdentityFeatureState features, TimeProvider time, ILogger<BootstrapAdministrators> logger)
{
    /// <summary>
    /// Saves the pending changes of the account, then promotes it when it is not an administrator and its address is listed, and confirmed
    /// if the application requires it. The loaded account is then read again, so it shows the flag as the database has it.
    /// </summary>
    public async Task ApplyAsync(LyraUser user, CancellationToken cancellationToken)
    {
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        if (!user.IsAdministrator && (user.EmailConfirmed || !features.EmailConfirmationRequired) && IsListed(user, Addresses()))
        {
            await PromoteAsync(user.Id, cancellationToken).ConfigureAwait(false);
            await db.ReloadAsync(user, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Promotes every account that is not an administrator and whose address is listed, and confirmed if the application requires it: one
    /// statement per account, in identifier order, each committed on its own. The startup never holds one account while it waits for another,
    /// so it cannot deadlock with a change that locks several; interrupted, the next startup promotes the rest. The database only narrows
    /// the search: its collation may take another address for a listed one, so each address found is compared here before its account is
    /// promoted. An account refused only because its address is written with other letters than the listed one is named in the log by its
    /// identifier, never by its address. A listed entry that is no address is named by its position.
    /// </summary>
    public async Task ApplyToAllAsync(CancellationToken cancellationToken)
    {
        WarnAboutMalformedEntries();
        var addresses = Addresses();
        if (addresses.Count > 0)
        {
            var emails = addresses.Select(InputRules.NormalizeEmail).Distinct(StringComparer.Ordinal).ToList();
            var found = await Promotable(db.Users.AsNoTracking().Where(user => emails.Contains(user.NormalizedEmail)))
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var user in found.OrderBy(user => user.Id))
            {
                if (IsListed(user, addresses))
                {
                    await PromoteAsync(user.Id, cancellationToken).ConfigureAwait(false);
                }
                else if (emails.Exists(email => IdentityDb.UsesAddress(user, email)))
                {
                    logger.LogWarning(
                        "The account {UserId} is not made administrator: its address and the one listed in BootstrapAdministrators have the same upper case but not the same letters.",
                        user.Id);
                }
            }
        }
    }

    // A blank entry (an unset configuration value) means nobody and is ignored without a word; anything else that is no address is a mistake.
    private void WarnAboutMalformedEntries()
    {
        var entries = options.Value.BootstrapAdministrators;
        for (var index = 0; index < entries.Count; index++)
        {
            if (!string.IsNullOrWhiteSpace(entries[index]) && !InputRules.IsValidEmail(entries[index]))
            {
                logger.LogWarning(
                    "Entry {Position} of BootstrapAdministrators is not a valid e-mail address: it is ignored and makes nobody administrator.", index + 1);
            }
        }
    }

    private List<string> Addresses() => [.. options.Value.BootstrapAdministrators.Where(InputRules.IsValidEmail)];

    private static bool IsListed(LyraUser user, List<string> addresses) =>
        addresses.Exists(address => IdentityDb.UsesAddress(user, InputRules.NormalizeEmail(address)) && InputRules.IsSameAddress(user.Email, address));

    private IQueryable<LyraUser> Promotable(IQueryable<LyraUser> users)
    {
        var others = users.Where(user => !user.IsAdministrator);
        return features.EmailConfirmationRequired ? others.Where(user => user.EmailConfirmed) : others;
    }

    private Task<int> PromoteAsync(Guid userId, CancellationToken cancellationToken)
    {
        DateTime? now = time.GetUtcNow().UtcDateTime;
        return Promotable(db.Users.Where(user => user.Id == userId))
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(user => user.IsAdministrator, true)
                    .SetProperty(user => user.BootstrapAppliedAt, user => user.BootstrapAppliedAt ?? now),
                cancellationToken);
    }
}
