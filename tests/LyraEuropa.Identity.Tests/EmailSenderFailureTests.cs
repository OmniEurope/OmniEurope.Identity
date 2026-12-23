using Microsoft.Extensions.Logging;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// A mail service that fails: the request of a visitor answers as usual and tells nothing about the accounts, the log names the user by its
/// identifier only, and an administrator who asks for an e-mail is told that it was not sent.
/// </summary>
public sealed class EmailSenderFailureTests
{
    private const string Known = "known@example.test";
    private const string Unknown = "unknown@example.test";

    public enum Outage
    {
        Refused,
        TimedOut,
        NotCreated,
    }

    [Theory]
    [InlineData(IdentityRoutes.ForgotPassword, Outage.Refused)]
    [InlineData(IdentityRoutes.ForgotPassword, Outage.TimedOut)]
    [InlineData(IdentityRoutes.ForgotPassword, Outage.NotCreated)]
    [InlineData(IdentityRoutes.ResendConfirmation, Outage.Refused)]
    [InlineData(IdentityRoutes.ResendConfirmation, Outage.TimedOut)]
    [InlineData(IdentityRoutes.ResendConfirmation, Outage.NotCreated)]
    public async Task Asking_for_a_link_answers_the_same_for_a_known_and_an_unknown_address(string route, Outage outage)
    {
        await using var host = await StartAsync(Settings(outage));
        await host.WithDbAsync(db => SeedAsync(db, Known));

        var known = await host.PostAsync(route, new { Email = Known });
        var unknown = await host.PostAsync(route, new { Email = Unknown });

        Assert.Equal(HttpStatusCode.Accepted, unknown.StatusCode);
        Assert.Equal(await DescribeAsync(unknown), await DescribeAsync(known));
    }

    [Fact]
    public async Task Registering_answers_the_same_for_a_new_and_a_known_address_and_the_account_is_created()
    {
        await using var host = await StartAsync(Settings(Outage.Refused));
        await host.WithDbAsync(db => SeedAsync(db, Known));

        var known = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest(Known, Password, "Someone"));
        var fresh = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("fresh@example.test", Password, "Fresh"));

        Assert.Equal(HttpStatusCode.Accepted, fresh.StatusCode);
        Assert.Equal(await DescribeAsync(fresh), await DescribeAsync(known));
        Assert.Equal(2, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Registering_without_required_confirmation_creates_the_account_and_answers_its_profile()
    {
        await using var host = await StartAsync(Settings(Outage.Refused, confirmation: EmailConfirmationMode.Optional));

        var session = await host.SignInAsync("fresh@example.test");

        Assert.NotEqual(Guid.Empty, session.UserId);
    }

    [Theory]
    [InlineData(IdentityRoutes.ForgotPassword)]
    [InlineData(IdentityRoutes.ResendConfirmation)]
    public async Task The_failure_is_logged_once_with_the_user_identifier_and_neither_the_address_nor_the_link(string route)
    {
        using var logs = new CapturingLoggerProvider();
        await using var host = await StartAsync(Settings(Outage.Refused, logs));
        var id = await host.WithDbAsync(db => SeedAsync(db, Known));

        await host.PostAsync(route, new { Email = Known });

        var error = Assert.Single(logs.Entries, entry => entry.Level >= LogLevel.Error);
        Assert.Contains(id.ToString(), error.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(InvalidOperationException), error.Message, StringComparison.Ordinal);
        Assert.Null(error.Exception);
        Assert.All(logs.Entries, entry => Assert.DoesNotContain(Known, $"{entry.Message}{entry.Exception}", StringComparison.OrdinalIgnoreCase));
        Assert.All(logs.Entries, entry => Assert.DoesNotContain("token=", $"{entry.Message}{entry.Exception}", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task An_administrator_who_asks_for_a_reset_link_is_told_it_was_not_sent()
    {
        await using var host = await StartAsync(Settings(Outage.Refused, confirmation: EmailConfirmationMode.Optional));
        var user = await host.WithDbAsync(db => SeedAsync(db, Known));
        var admin = await host.SignInAdministratorAsync();

        var response = await host.PostAsync(IdentityRoutes.UserPasswordReset.Replace("{userId}", user.ToString(), StringComparison.Ordinal), null, admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.ServiceUnavailable, "email_not_sent");
    }

    [Fact]
    public async Task A_request_cancelled_while_the_email_is_sent_stays_cancelled_and_is_not_logged_as_a_failure()
    {
        using var logs = new CapturingLoggerProvider();
        using var aborted = new CancellationTokenSource();
        await using var host = await StartAsync(new HostSettings
        {
            Services = services => services.AddSingleton<ILoggerProvider>(logs).AddSingleton<IIdentityEmailSender>(new FailingEmailSender((_, _) =>
            {
                aborted.Cancel();
                return new OperationCanceledException(aborted.Token);
            })),
        });
        await host.WithDbAsync(db => SeedAsync(db, Known));
        await using var scope = host.App.Services.CreateAsyncScope();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => scope.ServiceProvider.GetRequiredService<EmailFlowService>().ForgotPasswordAsync(new ForgotPasswordRequest(Known), aborted.Token));

        Assert.DoesNotContain(logs.Entries, entry => entry.Category.EndsWith(nameof(EmailFlowService), StringComparison.Ordinal));
    }

    private static HostSettings Settings(Outage outage, CapturingLoggerProvider? logs = null, EmailConfirmationMode confirmation = EmailConfirmationMode.Automatic) => new()
    {
        Identity = options => options.Email.ConfirmationMode = confirmation,
        Services = services =>
        {
            if (logs is not null)
            {
                services.AddSingleton<ILoggerProvider>(logs);
            }

            services.AddScoped<IIdentityEmailSender>(_ => outage switch
            {
                Outage.NotCreated => throw new InvalidOperationException("The mail service is not configured."),
                Outage.TimedOut => new FailingEmailSender((_, _) => new TaskCanceledException("The mail server did not answer in time.")),
                _ => new FailingEmailSender((email, link) => new InvalidOperationException($"Mailbox {email} refused {link}")),
            });
        },
    };

    // An unconfirmed account written directly, so no e-mail is attempted before the request under test.
    private static async Task<Guid> SeedAsync(TestDbContext db, string email)
    {
        var user = new LyraUser
        {
            Id = Guid.NewGuid(), Email = email, NormalizedEmail = email.ToUpperInvariant(), DisplayName = "Seeded",
            PasswordHash = new IdentityPasswordHasher().HashPassword(Password),
        };
        db.Add(user);
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        return user.Id;
    }

    private static async Task<string> DescribeAsync(HttpResponseMessage response)
    {
        var headers = response.Headers.Concat(response.Content.Headers).Select(header => $"{header.Key}: {string.Join(",", header.Value)}").Order(StringComparer.Ordinal);
        return $"{(int)response.StatusCode}\n{string.Join("\n", headers)}\n{await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";
    }
}
