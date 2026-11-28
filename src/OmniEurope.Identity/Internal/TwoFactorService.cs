using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Authenticator setup, codes and recovery codes. The secret is stored encrypted with Data Protection.</summary>
internal sealed class TwoFactorService(
    IdentityDb db,
    IDataProtectionProvider protection,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    IOptions<OmniIdentityOptions> options,
    TimeProvider time)
{
    private const int SecretBytes = 20;
    private readonly IDataProtector protector = protection.CreateProtector("OmniEurope.Identity.TwoFactorSecret.v1");

    public async Task<Outcome<TwoFactorSetupResponse>> SetupAsync(Guid userId, CancellationToken cancellationToken)
    {
        if (!options.Value.TwoFactor.Enabled)
        {
            return IdentityErrors.FeatureDisabled;
        }

        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user.TwoFactorEnabled)
        {
            return IdentityErrors.Validation("The authenticator is already on; turn it off first.");
        }

        var secret = Base32.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(SecretBytes));
        user.TwoFactorSecret = protector.Protect(secret);
        user.LastTwoFactorStep = 0;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new TwoFactorSetupResponse(Group(secret), BuildUri(secret, user.Email));
    }

    public async Task<Outcome<RecoveryCodesResponse>> EnableAsync(Guid userId, TwoFactorEnableRequest? request, CancellationToken cancellationToken)
    {
        if (!options.Value.TwoFactor.Enabled)
        {
            return IdentityErrors.FeatureDisabled;
        }

        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user.TwoFactorEnabled || user.TwoFactorSecret is null)
        {
            return IdentityErrors.Validation("Set the authenticator up first.");
        }

        if (!await VerifyTotpAsync(user, request?.Code, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.InvalidTwoFactorCode;
        }

        user.TwoFactorEnabled = true;
        var codes = await ReplaceRecoveryCodesAsync(user.Id, cancellationToken).ConfigureAwait(false);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new RecoveryCodesResponse(codes);
    }

    public async Task<IdentityError?> DisableAsync(Guid userId, TwoFactorDisableRequest? request, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (lockout.IsLocked(user))
        {
            return IdentityErrors.LockedOut;
        }

        if (!PasswordChecks.Matches(hasher, user, request?.Password))
        {
            await lockout.RecordFailureAsync(user, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.WrongCurrentPassword;
        }

        user.TwoFactorEnabled = false;
        user.TwoFactorSecret = null;
        user.LastTwoFactorStep = 0;
        await db.RecoveryCodes.Where(code => code.UserId == user.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    /// <summary>Checks a sign-in code: six digits are an authenticator code, anything else a recovery code.</summary>
    public Task<bool> VerifyLoginCodeAsync(OmniUser user, string? code, CancellationToken cancellationToken)
    {
        var trimmed = code?.Trim() ?? string.Empty;
        return trimmed.Length == TotpAlgorithm.Digits && trimmed.All(char.IsAsciiDigit)
            ? VerifyTotpAsync(user, trimmed, cancellationToken)
            : ConsumeRecoveryCodeAsync(user.Id, trimmed, cancellationToken);
    }

    private async Task<bool> VerifyTotpAsync(OmniUser user, string? code, CancellationToken cancellationToken)
    {
        if (user.TwoFactorSecret is null || string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        var secret = Base32.Decode(protector.Unprotect(user.TwoFactorSecret));
        var step = TotpAlgorithm.MatchStep(secret, code.Trim(), TotpAlgorithm.StepAt(time.GetUtcNow()));
        if (step is null || step <= user.LastTwoFactorStep)
        {
            return false;
        }

        // Records the step only if no other request used it or a later one: a code works once.
        var accepted = await db.Users.Where(candidate => candidate.Id == user.Id && candidate.LastTwoFactorStep < step)
            .ExecuteUpdateAsync(setters => setters.SetProperty(candidate => candidate.LastTwoFactorStep, step.Value), cancellationToken)
            .ConfigureAwait(false);
        return accepted == 1;
    }

    private async Task<bool> ConsumeRecoveryCodeAsync(Guid userId, string code, CancellationToken cancellationToken)
    {
        if (code.Length == 0)
        {
            return false;
        }

        var hash = RecoveryCodes.Hash(code);
        DateTime? now = time.GetUtcNow().UtcDateTime;
        var consumed = await db.RecoveryCodes.Where(candidate => candidate.UserId == userId && candidate.CodeHash == hash && candidate.UsedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(candidate => candidate.UsedAt, now), cancellationToken)
            .ConfigureAwait(false);
        return consumed == 1;
    }

    private async Task<IReadOnlyList<string>> ReplaceRecoveryCodesAsync(Guid userId, CancellationToken cancellationToken)
    {
        await db.RecoveryCodes.Where(code => code.UserId == userId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        var codes = Enumerable.Range(0, RecoveryCodes.Count).Select(_ => RecoveryCodes.Create()).ToList();
        db.RecoveryCodes.AddRange(codes.Select(code => new OmniRecoveryCode { Id = Guid.NewGuid(), UserId = userId, CodeHash = RecoveryCodes.Hash(code) }));
        return codes;
    }

    private string BuildUri(string secret, string email)
    {
        var issuer = Uri.EscapeDataString(options.Value.TwoFactor.Issuer);
        var account = Uri.EscapeDataString(email);
        return $"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={TotpAlgorithm.Digits}&period={TotpAlgorithm.StepSeconds}";
    }

    private static string Group(string secret) =>
        string.Join(' ', Enumerable.Range(0, (secret.Length + 3) / 4).Select(index => secret.Substring(index * 4, Math.Min(4, secret.Length - (index * 4)))));
}
