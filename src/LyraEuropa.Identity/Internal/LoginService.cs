using System.Collections.Concurrent;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Password step, second step and lockout. Unknown addresses cost the same hashing as known ones. The password is checked first, because
/// hashing is slow; what follows from it (a rehash, a second step, a session) is written under the lock of the account, read again there:
/// a password changed meanwhile refuses the sign-in, and a session opened just before the change is closed by it.
/// </summary>
internal sealed class LoginService(
    IdentityDb db,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    SessionService sessions,
    TwoFactorService twoFactor,
    UserTokenService tokens,
    BootstrapAdministrators bootstrap,
    IdentityFeatureState features,
    IOptions<LyraIdentityOptions> options,
    TimeProvider time)
{
    // Hash of a random password made by the configured hasher (one per hasher type), checked when the account is unknown or locked so
    // the answer takes as long as for a known one and goes through the same code path.
    private static readonly ConcurrentDictionary<Type, string> DummyHashes = new();

    private string DummyHash() => DummyHashes.GetOrAdd(hasher.GetType(), _ => hasher.HashPassword(SecureTokens.Create()));

    public async Task<Outcome<LoginStep>> PasswordStepAsync(LoginRequest? request, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request?.Email) || request.Email.Length > InputRules.MaximumEmailLength || string.IsNullOrEmpty(request.Password)
            || request.Password.Length > IdentityPasswordOptions.MaximumLength)
        {
            return IdentityErrors.InvalidCredentials;
        }

        var normalized = InputRules.NormalizeEmail(request.Email);
        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
        if (user?.PasswordHash is null)
        {
            hasher.VerifyHashedPassword(DummyHash(), request.Password);
            return IdentityErrors.InvalidCredentials;
        }

        if (lockout.IsLocked(user))
        {
            hasher.VerifyHashedPassword(DummyHash(), request.Password);
            return IdentityErrors.LockedOut;
        }

        var check = hasher.VerifyHashedPassword(user.PasswordHash, request.Password);
        if (check == PasswordVerificationResult.Failed)
        {
            return await RefuseAsync(user.Id, IdentityErrors.InvalidCredentials, cancellationToken).ConfigureAwait(false);
        }

        var acceptedHash = user.PasswordHash;
        var currentHash = check == PasswordVerificationResult.SuccessRehashNeeded ? hasher.HashPassword(request.Password) : acceptedHash;
        return await db.SerializedForUserAsync(
            user.Id, token => PasswordAcceptedAsync(user, request.Password, acceptedHash, currentHash, token), cancellationToken).ConfigureAwait(false);
    }

    // The password matched acceptedHash; currentHash is its hash in the current format, the same one when no rehash is needed.
    private async Task<Outcome<LoginStep>> PasswordAcceptedAsync(
        LyraUser user, string password, string acceptedHash, string currentHash, CancellationToken cancellationToken)
    {
        if (!await db.ReloadAsync(user, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.InvalidCredentials;
        }

        if (!PasswordChecks.IsStillAccepted(hasher, user, acceptedHash, password))
        {
            return await RefuseAsync(user.Id, IdentityErrors.InvalidCredentials, cancellationToken).ConfigureAwait(false);
        }

        // Only over the hash the password was checked against: a hash written meanwhile is newer and stays.
        if (string.Equals(user.PasswordHash, acceptedHash, StringComparison.Ordinal))
        {
            user.PasswordHash = currentHash;
        }

        return await AfterPasswordAsync(user, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<LoginStep>> TwoFactorStepAsync(TwoFactorLoginRequest? request, CancellationToken cancellationToken)
    {
        var token = await tokens.FindValidAsync(request?.TwoFactorToken, IdentityTokenPurpose.TwoFactorLogin, cancellationToken).ConfigureAwait(false);
        return token is null
            ? IdentityErrors.InvalidToken
            : await db.SerializedForUserAsync(token.UserId, inner => TwoFactorSerializedAsync(token, request!.Code, inner), cancellationToken).ConfigureAwait(false);
    }

    private async Task<Outcome<LoginStep>> TwoFactorSerializedAsync(LyraUserToken token, string? code, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == token.UserId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return IdentityErrors.InvalidToken;
        }

        if (user.IsDisabled)
        {
            return IdentityErrors.AccountDisabled;
        }

        if (lockout.IsLocked(user))
        {
            return IdentityErrors.LockedOut;
        }

        if (!await twoFactor.VerifyLoginCodeAsync(user, code, cancellationToken).ConfigureAwait(false))
        {
            return await RefuseAsync(user.Id, IdentityErrors.InvalidTwoFactorCode, cancellationToken).ConfigureAwait(false);
        }

        return await tokens.TryConsumeAsync(token.Id, cancellationToken).ConfigureAwait(false)
            ? await CompleteAsync(user, cancellationToken).ConfigureAwait(false)
            : IdentityErrors.InvalidToken;
    }

    // Counts the failure; a lock written by a parallel attempt is answered as a lock.
    private async Task<Outcome<LoginStep>> RefuseAsync(Guid userId, IdentityError refusal, CancellationToken cancellationToken) =>
        await lockout.RecordFailureAsync(userId, cancellationToken).ConfigureAwait(false) ? refusal : IdentityErrors.LockedOut;

    private async Task<Outcome<LoginStep>> AfterPasswordAsync(LyraUser user, CancellationToken cancellationToken)
    {
        if (user.IsDisabled)
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return IdentityErrors.AccountDisabled;
        }

        if (features.EmailConfirmationRequired && !user.EmailConfirmed)
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return IdentityErrors.EmailNotConfirmed;
        }

        if (!user.TwoFactorEnabled)
        {
            return await CompleteAsync(user, cancellationToken).ConfigureAwait(false);
        }

        var secondStep = tokens.Issue(user.Id, IdentityTokenPurpose.TwoFactorLogin, options.Value.TwoFactor.LoginTokenLifetime);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new LoginStep(new LoginResult(null, null, true, secondStep), null);
    }

    private async Task<Outcome<LoginStep>> CompleteAsync(LyraUser user, CancellationToken cancellationToken)
    {
        // Decided on the row: a lock written by a parallel failure since the password was checked still refuses the right password.
        if (!await lockout.TryResetAsync(user.Id, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.LockedOut;
        }

        user.LastLoginAt = time.GetUtcNow().UtcDateTime;
        await bootstrap.ApplyAsync(user, cancellationToken).ConfigureAwait(false);
        var session = await sessions.OpenAsync(user, cancellationToken).ConfigureAwait(false);
        return new LoginStep(new LoginResult(session.AccessToken, session.AccessTokenExpiresAt, false, null), session);
    }
}
