using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Password step, second step and lockout. Unknown addresses cost the same hashing as known ones.</summary>
internal sealed class LoginService(
    IdentityDb db,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    SessionService sessions,
    TwoFactorService twoFactor,
    UserTokenService tokens,
    BootstrapAdministrators bootstrap,
    IdentityFeatureState features,
    IOptions<OmniIdentityOptions> options,
    TimeProvider time)
{
    // Hash of a random password, checked when the account is unknown so the answer takes as long as for a known one.
    private static readonly Lazy<string> DummyHash = new(() => new IdentityPasswordHasher().HashPassword(SecureTokens.Create()));

    public async Task<Outcome<LoginStep>> PasswordStepAsync(LoginRequest? request, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request?.Email) || string.IsNullOrEmpty(request.Password)
            || request.Password.Length > IdentityPasswordOptions.MaximumLength)
        {
            return IdentityErrors.InvalidCredentials;
        }

        var normalized = InputRules.NormalizeEmail(request.Email);
        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
        if (user?.PasswordHash is null)
        {
            hasher.VerifyHashedPassword(DummyHash.Value, request.Password);
            return IdentityErrors.InvalidCredentials;
        }

        if (lockout.IsLocked(user))
        {
            hasher.VerifyHashedPassword(DummyHash.Value, request.Password);
            return IdentityErrors.LockedOut;
        }

        var check = hasher.VerifyHashedPassword(user.PasswordHash, request.Password);
        if (check == PasswordVerificationResult.Failed)
        {
            await lockout.RecordFailureAsync(user, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.InvalidCredentials;
        }

        if (check == PasswordVerificationResult.SuccessRehashNeeded)
        {
            user.PasswordHash = hasher.HashPassword(request.Password);
        }

        return await AfterPasswordAsync(user, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<LoginStep>> TwoFactorStepAsync(TwoFactorLoginRequest? request, CancellationToken cancellationToken)
    {
        var token = await tokens.FindValidAsync(request?.TwoFactorToken, IdentityTokenPurpose.TwoFactorLogin, cancellationToken).ConfigureAwait(false);
        if (token is null)
        {
            return IdentityErrors.InvalidToken;
        }

        var user = await db.Users.FirstAsync(candidate => candidate.Id == token.UserId, cancellationToken).ConfigureAwait(false);
        if (user.IsDisabled)
        {
            return IdentityErrors.AccountDisabled;
        }

        if (lockout.IsLocked(user))
        {
            return IdentityErrors.LockedOut;
        }

        if (!await twoFactor.VerifyLoginCodeAsync(user, request?.Code, cancellationToken).ConfigureAwait(false))
        {
            await lockout.RecordFailureAsync(user, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.InvalidTwoFactorCode;
        }

        return await tokens.TryConsumeAsync(token.Id, cancellationToken).ConfigureAwait(false)
            ? await CompleteAsync(user, cancellationToken).ConfigureAwait(false)
            : IdentityErrors.InvalidToken;
    }

    private async Task<Outcome<LoginStep>> AfterPasswordAsync(OmniUser user, CancellationToken cancellationToken)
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

    private async Task<Outcome<LoginStep>> CompleteAsync(OmniUser user, CancellationToken cancellationToken)
    {
        LockoutTracker.Reset(user);
        user.LastLoginAt = time.GetUtcNow().UtcDateTime;
        bootstrap.Apply(user);
        var session = await sessions.OpenAsync(user, cancellationToken).ConfigureAwait(false);
        return new LoginStep(new LoginResult(session.AccessToken, session.AccessTokenExpiresAt, false, null), session);
    }
}
