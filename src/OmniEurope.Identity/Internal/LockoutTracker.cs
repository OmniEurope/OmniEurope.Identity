using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Counts failed attempts in the database and locks the account after too many.</summary>
internal sealed class LockoutTracker(IdentityDb db, IOptions<OmniIdentityOptions> options, TimeProvider time)
{
    public bool IsLocked(OmniUser user) => user.LockoutEndsAt is { } end && end > time.GetUtcNow().UtcDateTime;

    public async Task RecordFailureAsync(OmniUser user, CancellationToken cancellationToken)
    {
        var lockout = options.Value.Lockout;
        var now = time.GetUtcNow().UtcDateTime;
        var users = db.Users.Where(candidate => candidate.Id == user.Id);
        if (user.LockoutEndsAt is { } end && end <= now)
        {
            // The previous lockout is over: counting starts again.
            await users.ExecuteUpdateAsync(
                setters => setters.SetProperty(candidate => candidate.FailedLoginCount, 0).SetProperty(candidate => candidate.LockoutEndsAt, (DateTime?)null),
                cancellationToken).ConfigureAwait(false);
        }

        // Incremented in the database so concurrent attempts all count.
        await users.ExecuteUpdateAsync(
            setters => setters.SetProperty(candidate => candidate.FailedLoginCount, candidate => candidate.FailedLoginCount + 1),
            cancellationToken).ConfigureAwait(false);
        var failures = await users.Select(candidate => candidate.FailedLoginCount).FirstAsync(cancellationToken).ConfigureAwait(false);
        if (failures >= lockout.MaxFailedAttempts)
        {
            DateTime? lockedUntil = now + lockout.Duration;
            await users.ExecuteUpdateAsync(
                setters => setters.SetProperty(candidate => candidate.FailedLoginCount, 0).SetProperty(candidate => candidate.LockoutEndsAt, lockedUntil),
                cancellationToken).ConfigureAwait(false);
        }
    }

    public static void Reset(OmniUser user)
    {
        user.FailedLoginCount = 0;
        user.LockoutEndsAt = null;
    }
}
