namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The application may change the address of an account in the database itself. A link sent before proves the mailbox it was sent to, never
/// the new address: it confirms nothing, promotes nobody and sets no password.
/// </summary>
public sealed class AddressChangeTests
{
    private const string Email = "someone@example.test";
    private const string Listed = "boss@example.test";
    private const string NewPassword = "another-long-password";

    [Theory]
    [InlineData("confirm", true, true)]
    [InlineData("confirm", true, false)]
    [InlineData("confirm", false, true)]
    [InlineData("reset", true, true)]
    [InlineData("reset", true, false)]
    [InlineData("reset", false, true)]
    public async Task A_link_sent_to_the_previous_address_is_refused(string kind, bool changesTheAddress, bool changesTheNormalizedAddress)
    {
        await using var host = await StartAsync(Settings());
        await host.RegisterAsync(Email);
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(Email));
        await host.WithDbAsync(async db =>
        {
            var user = await db.Set<LyraUser>().SingleAsync(TestContext.Current.CancellationToken);
            user.Email = changesTheAddress ? Listed : user.Email;
            user.NormalizedEmail = changesTheNormalizedAddress ? InputRules.NormalizeEmail(Listed) : user.NormalizedEmail;
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });
        var before = await UserAsync(host);

        var answer = await UseAsync(host, kind, host.Email!.Last(kind, Email).Token);

        await AssertProblemAsync(answer, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        var after = await UserAsync(host);
        Assert.Equal((false, false, before.PasswordHash), (after.EmailConfirmed, after.IsAdministrator, after.PasswordHash));
    }

    [Theory]
    [InlineData("confirm")]
    [InlineData("reset")]
    public async Task A_link_sent_to_the_new_address_works(string kind)
    {
        await using var host = await StartAsync(Settings());
        await host.RegisterAsync(Email);
        await host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.Email, Listed).SetProperty(user => user.NormalizedEmail, InputRules.NormalizeEmail(Listed)),
            TestContext.Current.CancellationToken));
        await host.PostAsync(IdentityRoutes.ResendConfirmation, new ResendConfirmationRequest(Listed));
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(Listed));

        var answer = await UseAsync(host, kind, host.Email!.Last(kind, Listed).Token);

        Assert.Equal(HttpStatusCode.NoContent, answer.StatusCode);
        var user = await UserAsync(host);
        Assert.Equal((true, true), (user.EmailConfirmed, user.IsAdministrator));
    }

    // Version 1.0.0 sent links that do not say which address they were sent to.
    [Theory]
    [InlineData("confirm", IdentityTokenPurpose.EmailConfirmation)]
    [InlineData("reset", IdentityTokenPurpose.PasswordReset)]
    public async Task A_link_that_does_not_name_its_address_is_refused(string kind, IdentityTokenPurpose purpose)
    {
        await using var host = await StartAsync(Settings());
        var registered = await host.RegisterAsync(Email);
        var token = SecureTokens.Create();
        await host.WithDbAsync(db =>
        {
            var now = host.Time.GetUtcNow().UtcDateTime;
            db.Add(new LyraUserToken
            {
                Id = Guid.NewGuid(), UserId = registered.Id, Purpose = purpose, TokenHash = SecureTokens.Hash(token), CreatedAt = now, ExpiresAt = now.AddHours(1),
            });
            return db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });

        var answer = await UseAsync(host, kind, token);

        await AssertProblemAsync(answer, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.False((await UserAsync(host)).EmailConfirmed);
    }

    private static HostSettings Settings() => new() { WithEmailSender = true, Identity = options => options.BootstrapAdministrators.Add(Listed) };

    private static Task<HttpResponseMessage> UseAsync(IdentityTestHost host, string kind, string token) => kind == "confirm"
        ? host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password))
        : host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword));

    private static Task<LyraUser> UserAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
}
