namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Using a confirmation link, confirming the address and promoting a bootstrap address are one change, decided on the committed account.
/// </summary>
public sealed class ConfirmationRaceTests
{
    private const string Email = "boss@example.test";
    private const string NewPassword = "another-long-password";

    [Theory]
    [InlineData("EmailConfirmed")]
    [InlineData("BootstrapAppliedAt")]
    public async Task A_confirmation_interrupted_changes_nothing_and_leaves_the_link_usable(string interruptedAt)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var link = await RegisterForLinkAsync(host);
        hook.Arm(
            command => command.CommandText.StartsWith("UPDATE", StringComparison.Ordinal)
                && command.CommandText.Contains($"\"{interruptedAt}\" = ", StringComparison.Ordinal),
            () => throw new InvalidOperationException("interrupted"));

        var interrupted = await ConfirmAsync(host, link);
        var after = await UserAsync(host);
        var again = await ConfirmAsync(host, link);

        Assert.Equal((1, HttpStatusCode.InternalServerError), (hook.Fired, interrupted.StatusCode));
        Assert.Equal((false, false), (after.EmailConfirmed, after.IsAdministrator));
        Assert.Equal(HttpStatusCode.NoContent, again.StatusCode);
        var confirmed = await UserAsync(host);
        Assert.Equal((true, true), (confirmed.EmailConfirmed, confirmed.IsAdministrator));
    }

    // The mailbox owner takes the account back with a new password while someone confirms it with the old one.
    [Fact]
    public async Task A_confirmation_whose_password_changes_after_it_was_checked_is_refused_and_leaves_the_link_usable()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var link = await RegisterForLinkAsync(host);
        var newHash = new IdentityPasswordHasher().HashPassword(NewPassword);
        hook.Arm(
            CommandHook.Updates("users", "LockoutEndsAt", "FailedLoginCount"),
            () => host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
                setters => setters.SetProperty(user => user.PasswordHash, newHash), TestContext.Current.CancellationToken)));

        var late = await ConfirmAsync(host, link);

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(late, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.False((await UserAsync(host)).EmailConfirmed);
        Assert.Equal(HttpStatusCode.NoContent, (await ConfirmAsync(host, link, NewPassword)).StatusCode);
    }

    [Fact]
    public async Task A_confirmation_whose_account_is_deleted_after_the_check_answers_invalid_token()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var link = await RegisterForLinkAsync(host);
        hook.ArmBeforeTransaction(() => host.WithDbAsync(db => db.Set<LyraUser>().ExecuteDeleteAsync(TestContext.Current.CancellationToken)));

        var late = await ConfirmAsync(host, link);

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(late, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    private static async Task<string> RegisterForLinkAsync(IdentityTestHost host)
    {
        await host.RegisterAsync(Email);
        return host.Email!.Last("confirm", Email).Token;
    }

    private static HostSettings Settings(CommandHook hook) => new()
    {
        ConnectionPerContext = true,
        WithEmailSender = true,
        Services = hook.Register,
        Identity = options => options.BootstrapAdministrators.Add(Email),
    };

    private static Task<HttpResponseMessage> ConfirmAsync(IdentityTestHost host, string link, string password = Password) =>
        host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(link, password));

    private static Task<LyraUser> UserAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
}
