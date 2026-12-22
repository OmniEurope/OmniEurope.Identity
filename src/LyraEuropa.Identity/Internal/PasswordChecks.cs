using Microsoft.AspNetCore.Identity;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Re-checks the password of a signed-in user before a sensitive change.</summary>
internal static class PasswordChecks
{
    public static bool Matches(IIdentityPasswordHasher hasher, LyraUser user, string? password) =>
        user.PasswordHash is not null
        && !string.IsNullOrEmpty(password)
        && password.Length <= IdentityPasswordOptions.MaximumLength
        && hasher.VerifyHashedPassword(user.PasswordHash, password) != PasswordVerificationResult.Failed;

    /// <summary>
    /// Checks the password under the lockout: a wrong one counts as a failure, a right one resets the counter. Both outcomes are decided on
    /// the row, so a lock written by a parallel request after the user was loaded is honoured. Null when the password is accepted.
    /// </summary>
    public static async Task<IdentityError?> VerifyAsync(
        IIdentityPasswordHasher hasher, LockoutTracker lockout, LyraUser user, string? password, CancellationToken cancellationToken)
    {
        if (lockout.IsLocked(user))
        {
            return IdentityErrors.LockedOut;
        }

        if (!Matches(hasher, user, password))
        {
            return await lockout.RecordFailureAsync(user.Id, cancellationToken).ConfigureAwait(false)
                ? IdentityErrors.WrongCurrentPassword
                : IdentityErrors.LockedOut;
        }

        return await lockout.TryResetAsync(user.Id, cancellationToken).ConfigureAwait(false) ? null : IdentityErrors.LockedOut;
    }

    /// <summary>
    /// Runs a change of an account whose password was just accepted, under the lock of its row and with the account read again. Hashing is
    /// slow, so the password is checked before the lock; when the hash changed since, the password is checked against the new one and the
    /// change is refused if it is no longer the password.
    /// </summary>
    public static Task<Outcome<T>> SerializedAsync<T>(
        IdentityDb db, IIdentityPasswordHasher hasher, LyraUser user, string? password, Func<CancellationToken, Task<Outcome<T>>> change, CancellationToken cancellationToken)
    {
        var acceptedHash = user.PasswordHash;
        return db.SerializedForUserAsync<Outcome<T>>(
            user.Id,
            async token =>
            {
                if (!await db.ReloadAsync(user, token).ConfigureAwait(false))
                {
                    return IdentityErrors.SessionExpired;
                }

                return IsStillAccepted(hasher, user, acceptedHash, password)
                    ? await change(token).ConfigureAwait(false)
                    : IdentityErrors.WrongCurrentPassword;
            },
            cancellationToken);
    }

    /// <summary>True when the account, read again, still has the hash the password was accepted for, or a new one it matches (a rehash).</summary>
    public static bool IsStillAccepted(IIdentityPasswordHasher hasher, LyraUser user, string? acceptedHash, string? password) =>
        string.Equals(user.PasswordHash, acceptedHash, StringComparison.Ordinal) || Matches(hasher, user, password);
}
