using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Reset and confirmation links. The anonymous requests never reveal whether an address has an account, a failing e-mail sender included:
/// the failure is logged and the request answers as usual.
/// </summary>
internal sealed class EmailFlowService(
    IdentityDb db,
    UserTokenService tokens,
    SessionService sessions,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    BootstrapAdministrators bootstrap,
    TwoFactorService twoFactor,
    IdentityFeatureState features,
    IServiceProvider services,
    IOptions<LyraIdentityOptions> options,
    ILogger<EmailFlowService> logger)
{
    private IdentityEmailOptions Email => options.Value.Email;

    public async Task ForgotPasswordAsync(ForgotPasswordRequest? request, CancellationToken cancellationToken)
    {
        var user = await FindByEmailAsync(request?.Email, cancellationToken).ConfigureAwait(false);
        if (user is not null && !user.IsDisabled)
        {
            await SendResetAsync(user, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task ResendConfirmationAsync(ResendConfirmationRequest? request, CancellationToken cancellationToken)
    {
        var user = await FindByEmailAsync(request?.Email, cancellationToken).ConfigureAwait(false);
        if (user is not null && !user.IsDisabled && !user.EmailConfirmed)
        {
            await SendConfirmationAsync(user, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Sends a reset link; null once it is handed over, <see cref="IdentityErrors.FeatureDisabled"/> without an e-mail sender,
    /// <see cref="IdentityErrors.EmailNotSent"/> when the sender failed. Only an administrator may be told: it says that the account exists.
    /// </summary>
    public async Task<IdentityError?> SendResetAsync(LyraUser user, CancellationToken cancellationToken)
    {
        if (!features.EmailSenderRegistered)
        {
            return IdentityErrors.FeatureDisabled;
        }

        var token = tokens.IssueLink(user, IdentityTokenPurpose.PasswordReset, Email.ResetTokenLifetime);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        var link = BuildLink(Email.ResetPasswordPath, token);
        return await TrySendAsync(user.Id, "password reset", sender => sender.SendPasswordResetAsync(user.Email, link, cancellationToken), cancellationToken)
            .ConfigureAwait(false) ? null : IdentityErrors.EmailNotSent;
    }

    /// <summary>Sends a confirmation link when an e-mail sender is registered. A failure is only logged: the user can ask for another link.</summary>
    public async Task SendConfirmationAsync(LyraUser user, CancellationToken cancellationToken)
    {
        if (!features.EmailSenderRegistered)
        {
            return;
        }

        var token = tokens.IssueLink(user, IdentityTokenPurpose.EmailConfirmation, Email.ConfirmationTokenLifetime);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        var link = BuildLink(Email.ConfirmEmailPath, token);
        await TrySendAsync(user.Id, "address confirmation", sender => sender.SendEmailConfirmationAsync(user.Email, link, cancellationToken), cancellationToken)
            .ConfigureAwait(false);
    }

    // The sender is created here too, since its constructor can fail like its methods. Only the types of the exception are logged: its message
    // can quote the address or the link. For the same reason nothing the sender throws leaves this method, since the server logs what a request
    // throws: a cancelled request stays cancelled through an exception of its own. A timeout of the mail service, and any other exception
    // once the visitor is gone, are failures.
    private async Task<bool> TrySendAsync(Guid userId, string kind, Func<IIdentityEmailSender, Task> send, CancellationToken cancellationToken)
    {
        try
        {
            await send(services.GetRequiredService<IIdentityEmailSender>()).ConfigureAwait(false);
            return true;
        }
        catch (Exception exception)
        {
            if (exception is OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            logger.LogError(
                "The {Kind} e-mail of user {UserId} could not be sent: the e-mail sender failed with {Failure} (cause: {Cause}).",
                kind, userId, exception.GetType().FullName, exception.GetBaseException().GetType().FullName);
            return false;
        }
    }

    /// <summary>
    /// Sets the password with a reset link, closes every session and ends the other links and the sign-ins waiting for their second step:
    /// all of it, or nothing when the reset is interrupted, and the link then stays usable. When the address was never confirmed before, the
    /// authenticator and the recovery codes go too: someone else may have opened the account and turned them on to keep the owner out.
    /// </summary>
    public async Task<IdentityError?> ResetPasswordAsync(ResetPasswordRequest? request, CancellationToken cancellationToken)
    {
        var weak = InputRules.CheckPassword(request?.NewPassword, options.Value.Passwords.MinimumLength);
        if (weak is not null)
        {
            return weak;
        }

        var link = await tokens.FindValidAsync(request!.Token, IdentityTokenPurpose.PasswordReset, cancellationToken).ConfigureAwait(false);
        if (link is null)
        {
            return IdentityErrors.InvalidToken;
        }

        // Hashing is slow: it runs before the account is locked.
        var newHash = hasher.HashPassword(request.NewPassword);
        return await db.SerializedForUserAsync(link.UserId, token => ResetSerializedAsync(link.UserId, request.Token, newHash, token), cancellationToken).ConfigureAwait(false);
    }

    // The link is used here, under the lock: another use of it, or a password change that ended it, may have come first. An account deleted
    // meanwhile took its links with it, and one whose address changed no longer accepts the links sent to the previous one.
    private async Task<IdentityError?> ResetSerializedAsync(Guid userId, string resetToken, string newHash, CancellationToken cancellationToken)
    {
        var user = await db.ReadUserAsync(userId, cancellationToken).ConfigureAwait(false);
        if (user is null || !UserTokenService.WasSentToAddressOf(user, resetToken)
            || await tokens.ConsumeAsync(resetToken, IdentityTokenPurpose.PasswordReset, cancellationToken).ConfigureAwait(false) is null)
        {
            return IdentityErrors.InvalidToken;
        }

        if (!user.EmailConfirmed)
        {
            await twoFactor.TurnOffAsync(user, cancellationToken).ConfigureAwait(false);
        }

        user.PasswordHash = newHash;
        user.EmailConfirmed = true; // The link reached the inbox: the address is proved.
        LockoutTracker.Reset(user);
        await bootstrap.ApplyAsync(user, cancellationToken).ConfigureAwait(false);
        await tokens.ConsumeAllAsync(user.Id, IdentityTokenPurpose.PasswordReset, cancellationToken).ConfigureAwait(false);
        // A sign-in that passed the old password must not finish with the second step after the password changed.
        await tokens.ConsumeAllAsync(user.Id, IdentityTokenPurpose.TwoFactorLogin, cancellationToken).ConfigureAwait(false);
        await sessions.RevokeAllAsync(user.Id, null, cancellationToken).ConfigureAwait(false);
        return null;
    }

    /// <summary>
    /// Confirms the address with the link and the password of the account, checked under the lockout. The link alone is not enough:
    /// someone who registered another person's address with their own password would otherwise have the account confirmed (and
    /// promoted when the address is a bootstrap administrator) by the owner of the mailbox clicking it, and keep it with their
    /// password. A wrong password counts as a failed attempt and leaves the link usable. Using the link, confirming the address and
    /// promoting a bootstrap address are one change: when it is interrupted nothing is written and the link stays usable.
    /// </summary>
    public async Task<IdentityError?> ConfirmEmailAsync(ConfirmEmailRequest? request, CancellationToken cancellationToken)
    {
        var token = await tokens.FindValidAsync(request?.Token, IdentityTokenPurpose.EmailConfirmation, cancellationToken).ConfigureAwait(false);
        var user = token is null ? null : await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == token.UserId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return IdentityErrors.InvalidToken;
        }

        var wrongPassword = await PasswordChecks.VerifyAsync(hasher, lockout, user, request!.Password, cancellationToken).ConfigureAwait(false);
        if (wrongPassword is not null)
        {
            return wrongPassword;
        }

        var acceptedHash = user.PasswordHash;
        return await db.SerializedForUserAsync(
            user.Id, inner => ConfirmSerializedAsync(token!.Id, user, acceptedHash, request, inner), cancellationToken).ConfigureAwait(false);
    }

    // Under the lock, with the account read again: a password changed since it was checked no longer confirms the address, an account deleted
    // meanwhile took its links with it, and a link sent to another address than the one the account has now proves nothing about it.
    private async Task<IdentityError?> ConfirmSerializedAsync(
        Guid tokenId, LyraUser user, string? acceptedHash, ConfirmEmailRequest request, CancellationToken cancellationToken)
    {
        if (!await db.ReloadAsync(user, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.InvalidToken;
        }

        if (!PasswordChecks.IsStillAccepted(hasher, user, acceptedHash, request.Password))
        {
            return IdentityErrors.WrongCurrentPassword;
        }

        if (!UserTokenService.WasSentToAddressOf(user, request.Token) || !await tokens.TryConsumeAsync(tokenId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.InvalidToken;
        }

        user.EmailConfirmed = true;
        await bootstrap.ApplyAsync(user, cancellationToken).ConfigureAwait(false);
        return null;
    }

    private async Task<LyraUser?> FindByEmailAsync(string? email, CancellationToken cancellationToken)
    {
        if (!InputRules.IsValidEmail(email))
        {
            return null;
        }

        var normalized = InputRules.NormalizeEmail(email!);
        return await IdentityDb.FindByAddressAsync(db.Users, normalized, cancellationToken).ConfigureAwait(false);
    }

    // Built only from the configured public address, never from the request host, so a forged Host header cannot redirect the link.
    private string BuildLink(string path, string token) => Email.PublicBaseUrl!.TrimEnd('/') + path + Uri.EscapeDataString(token);
}
