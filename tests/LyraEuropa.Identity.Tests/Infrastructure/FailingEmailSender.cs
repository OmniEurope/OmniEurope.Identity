namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>A mail service that is down: every e-mail fails with the exception made from its address and link.</summary>
public sealed class FailingEmailSender(Func<string, string, Exception> failure) : IIdentityEmailSender
{
    public Task SendEmailConfirmationAsync(string email, string confirmationLink, CancellationToken cancellationToken) =>
        Task.FromException(failure(email, confirmationLink));

    public Task SendPasswordResetAsync(string email, string resetLink, CancellationToken cancellationToken) =>
        Task.FromException(failure(email, resetLink));
}
