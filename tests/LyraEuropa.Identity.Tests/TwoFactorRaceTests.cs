namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Setting the authenticator up, turning it on and turning it off are decided on the committed account, one after the other: a setup needs
/// no password, so it must never replace the secret of an authenticator the owner turned on at the same moment.
/// </summary>
public sealed class TwoFactorRaceTests
{
    private const string Email = "owner@example.test";
    private const string AlreadyOn = "The authenticator is already on; turn it off first.";

    [Theory]
    [InlineData(false, "Set the authenticator up first.")]
    [InlineData(true, AlreadyOn)]
    public async Task Turning_it_on_says_whether_it_is_already_on_or_not_set_up_yet(bool on, string expected)
    {
        await using var host = await StartAsync();
        var session = on ? (await EnableAsync(host, Email)).Session : await host.SignInAsync(Email);

        var answer = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest("123456", Password), session.AccessToken);

        Assert.Equal(expected, await AssertProblemAsync(answer, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
    }

    [Fact]
    public async Task A_setup_running_while_the_authenticator_is_turned_on_is_refused_and_keeps_its_secret()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(hook.SideBySide());
        var (owner, other, mine) = await TwoSessionsAndASetupAsync(host);
        HttpResponseMessage? enabled = null;
        hook.ArmBeforeFirstWrite(async () => enabled = await TurnOnAsync(host, owner, mine));

        var setup = await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, other.AccessToken);

        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, enabled?.StatusCode));
        // The owner still signs in with the authenticator they turned on.
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var step = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, Email), CodeNow(host, mine)));
        Assert.Equal(HttpStatusCode.OK, step.StatusCode);
        Assert.Equal(AlreadyOn, await AssertProblemAsync(setup, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
    }

    // The setup is stopped just before it writes its secret: the other request runs before it when nothing holds it back, else after it.
    [Fact]
    public async Task An_authenticator_is_only_turned_on_with_a_code_of_the_secret_it_keeps()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(hook.SideBySide());
        var (owner, other, mine) = await TwoSessionsAndASetupAsync(host);
        var rival = new Rival(() => TurnOnAsync(host, owner, mine));
        hook.Arm(
            command => command.CommandText.StartsWith("UPDATE", StringComparison.Ordinal)
                && command.CommandText.Contains("\"TwoFactorSecret\" = ", StringComparison.Ordinal),
            () => rival.RunAgainstAsync(hook));

        var setup = await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, other.AccessToken);
        var enabled = await rival.AnswerAsync();

        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, setup.StatusCode));
        await AssertProblemAsync(enabled, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.False(await IsOnAsync(host));
    }

    // Both requests found the authenticator off. The recovery codes answered to the first one stay the ones that work.
    [Fact]
    public async Task Of_two_requests_that_turn_the_authenticator_on_the_later_one_is_refused()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(hook.SideBySide());
        var owner = await host.SignInAsync(Email);
        var setup = await SetupAsync(host, owner);
        HttpResponseMessage? first = null;
        hook.ArmBeforeTransaction(async () =>
        {
            first = await TurnOnAsync(host, owner, setup);
            // The next code: the later request is not refused for a code already used.
            host.Time.Advance(TimeSpan.FromSeconds(30));
        });
        var nextCode = TotpAlgorithm.Compute(Base32.Decode(setup.SharedKey), TotpAlgorithm.StepAt(host.Time.GetUtcNow()) + 1);

        var late = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(nextCode, Password), owner.AccessToken);

        Assert.Equal(1, hook.Fired);
        var codes = (await ReadAsync<RecoveryCodesResponse>(first!)).Codes;
        Assert.Equal(AlreadyOn, await AssertProblemAsync(late, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
        var step = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, Email), codes[0]));
        Assert.Equal(HttpStatusCode.OK, step.StatusCode);
    }

    [Fact]
    public async Task A_setup_whose_account_is_deleted_meanwhile_is_refused()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(hook.SideBySide());
        var owner = await host.SignInAsync(Email);
        hook.ArmBeforeFirstWrite(() => host.WithDbAsync(db => db.Set<LyraUser>().ExecuteDeleteAsync(TestContext.Current.CancellationToken)));

        var setup = await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, owner.AccessToken);

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(setup, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    // On a server database the row lock makes the requests wait for each other: the account is only read once its row is locked.
    [Fact]
    public async Task A_setup_locks_the_user_row_before_it_reads_the_account()
    {
        var log = new CommandCounter();
        await using var host = await StartAsync(new HostSettings { Services = log.Register });
        var owner = await host.SignInAsync(Email);
        log.Reset();

        await SetupAsync(host, owner);

        var texts = log.Commands;
        var userLock = Assert.Single(Enumerable.Range(0, texts.Count), index => CommandHook.IsUpdate(texts[index], "users", "DisplayName"));
        var secret = Enumerable.Range(0, texts.Count).Where(index => texts[index].Contains("\"TwoFactorSecret\"", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, secret.Count);
        Assert.All(secret, index => Assert.True(index > userLock, texts[index]));
    }

    // Two sessions of one account, the first of which set the authenticator up.
    private static async Task<(TestSession Owner, TestSession Other, TwoFactorSetupResponse Setup)> TwoSessionsAndASetupAsync(IdentityTestHost host)
    {
        var owner = await host.SignInAsync(Email);
        var other = await host.SignInAsync(Email, register: false);
        return (owner, other, await SetupAsync(host, owner));
    }

    private static async Task<TwoFactorSetupResponse> SetupAsync(IdentityTestHost host, TestSession session) =>
        await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));

    private static Task<HttpResponseMessage> TurnOnAsync(IdentityTestHost host, TestSession session, TwoFactorSetupResponse setup) =>
        host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup), Password), session.AccessToken);

    private static Task<bool> IsOnAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.TwoFactorEnabled).SingleAsync(TestContext.Current.CancellationToken));
}
