namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Changing or resetting a password, closing the sessions and ending the pending links and second steps are one change, and nothing
/// checked against the old password lands after it: neither a session, nor a second step, nor a rehash, nor another change. The other
/// request runs exactly between the check of the stopped one and its first write, over its own connection.
/// </summary>
public sealed class PasswordRaceTests
{
    private const string Email = "victim@example.test";
    private const string NewPassword = "another-long-password";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_sign_in_whose_password_changes_after_it_was_checked_opens_nothing(bool byLink)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var current = await host.SignInAsync(Email);
        var renew = await PrepareAsync(host, current, byLink);

        var login = await SignInOvertakenAsync(host, hook, renew);

        Assert.Null(CookieOf(login));
        Assert.Equal(byLink ? 0 : 1, await OpenSessionsAsync(host));
        // Refused like any wrong password, so it counts as one.
        Assert.Equal(1, (await UserAsync(host)).FailedLoginCount);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email, NewPassword)).StatusCode);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_sign_in_whose_password_changes_after_it_was_checked_gets_no_second_step(bool byLink)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (current, _, _) = await EnableAsync(host, Email);
        var renew = await PrepareAsync(host, current, byLink);

        await SignInOvertakenAsync(host, hook, renew);

        Assert.Equal(0, await PendingAsync(host, IdentityTokenPurpose.TwoFactorLogin));
    }

    // The second step is stopped once its code and its token are accepted, just before the session opens.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_second_step_accepted_while_the_password_changes_leaves_no_session_open(bool byLink)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (current, setup, _) = await EnableAsync(host, Email);
        var challenge = await ChallengeAsync(host, Email);
        var rival = new Rival(await PrepareAsync(host, current, byLink));

        var (step, renewed) = await SecondStepAgainstAsync(host, hook, rival, challenge, setup);

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, renewed.StatusCode));
        Assert.Equal(HttpStatusCode.OK, step.StatusCode);
        await AssertProblemAsync(await host.RefreshAsync(CookieOf(step)!.Value), HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(byLink ? 0 : 1, await OpenSessionsAsync(host));
    }

    // Same moment, another reason to close the sessions: an administrator turns the authenticator off.
    [Fact]
    public async Task A_second_step_accepted_while_an_administrator_resets_the_authenticator_leaves_no_session_open()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var admin = await host.SignInAdministratorAsync();
        var (current, setup, _) = await EnableAsync(host, Email);
        var challenge = await ChallengeAsync(host, Email);
        var rival = new Rival(() => host.SendAsync(
            HttpMethod.Delete, IdentityRoutes.UserTwoFactor.Replace("{userId}", current.UserId.ToString(), StringComparison.Ordinal), null, admin.AccessToken));

        var (step, reset) = await SecondStepAgainstAsync(host, hook, rival, challenge, setup);

        Assert.Equal((1, HttpStatusCode.OK, HttpStatusCode.OK), (hook.Fired, step.StatusCode, reset.StatusCode));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraSession>()
            .CountAsync(session => session.UserId == current.UserId && session.RevokedAt == null, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_rehash_at_sign_in_never_puts_the_old_password_back()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook, new LegacyPrefixHasher()));
        var current = await host.SignInAsync(Email);
        await StoreLegacyHashAsync(host);
        var change = await PrepareAsync(host, current, byLink: false);

        await SignInOvertakenAsync(host, hook, change);

        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email, NewPassword)).StatusCode);
        await AssertProblemAsync(await host.LoginAsync(Email), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
    }

    [Fact]
    public async Task Two_sign_ins_that_both_rehash_the_same_password_both_open()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook, new LegacyPrefixHasher()));
        await host.RegisterAsync(Email);
        await StoreLegacyHashAsync(host);
        HttpResponseMessage? other = null;
        hook.ArmBeforeFirstWrite(async () => other = await host.LoginAsync(Email));

        var login = await host.LoginAsync(Email);

        Assert.Equal((1, HttpStatusCode.OK, HttpStatusCode.OK), (hook.Fired, other?.StatusCode, login.StatusCode));
        Assert.DoesNotContain(LegacyPrefixHasher.Prefix, (await UserAsync(host)).PasswordHash, StringComparison.Ordinal);
        Assert.Equal(2, await OpenSessionsAsync(host));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_change_interrupted_before_the_sessions_close_changes_nothing(bool byLink)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var current = await host.SignInAsync(Email);
        var other = await host.SignInAsync(Email, register: false);
        var renew = await PrepareAsync(host, current, byLink);
        hook.Arm(CommandHook.Updates("sessions", "RevokedAt"), () => throw new InvalidOperationException("interrupted"));

        var interrupted = await renew();

        Assert.Equal((1, HttpStatusCode.InternalServerError), (hook.Fired, interrupted.StatusCode));
        await AssertProblemAsync(await host.LoginAsync(Email, NewPassword), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email)).StatusCode);
        // Sent again, it does everything: a reset link was not spent by the interrupted attempt.
        Assert.Equal(HttpStatusCode.NoContent, (await renew()).StatusCode);
        await AssertProblemAsync(await host.RefreshAsync(other.Cookie), HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email, NewPassword)).StatusCode);
    }

    [Fact]
    public async Task Of_two_changes_checked_against_the_same_password_the_later_one_is_refused()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var current = await host.SignInAsync(Email);
        var change = await PrepareAsync(host, current, byLink: false);
        HttpResponseMessage? changed = null;
        hook.ArmBeforeFirstWrite(async () => changed = await change());

        var late = await host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, "set-with-the-old-password"), current.AccessToken);

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, changed?.StatusCode));
        await AssertProblemAsync(late, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email, NewPassword)).StatusCode);
    }

    [Fact]
    public async Task Of_two_uses_of_one_reset_link_the_later_one_is_refused()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        await host.RegisterAsync(Email);
        var token = await ResetTokenAsync(host);
        HttpResponseMessage? first = null;
        hook.ArmBeforeFirstWrite(async () => first = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword)));

        var late = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, "set-by-the-second-use"));

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, first?.StatusCode));
        await AssertProblemAsync(late, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email, NewPassword)).StatusCode);
    }

    // Someone who still has the old password and an open session must not lock the owner out, or weaken the account, just after the change.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_authenticator_is_not_turned_on_or_off_with_a_password_that_changes_after_it_was_checked(bool on)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (owner, other, setup) = await TwoSessionsAsync(host, enabled: !on);
        var change = await PrepareAsync(host, owner, byLink: false);
        host.Time.Advance(TimeSpan.FromSeconds(30));
        HttpResponseMessage? changed = null;
        hook.ArmBeforeFirstWrite(async () => changed = await change());

        var answer = on
            ? await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup), Password), other)
            : await host.PostAsync(IdentityRoutes.TwoFactorDisable, new TwoFactorDisableRequest(Password), other);

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, changed?.StatusCode));
        await AssertProblemAsync(answer, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(!on, (await UserAsync(host)).TwoFactorEnabled);
    }

    [Theory]
    [InlineData("sign-in", HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials)]
    [InlineData("second step", HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken)]
    [InlineData("reset", HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken)]
    [InlineData("change", HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired)]
    public async Task An_account_deleted_after_the_check_is_refused_and_nothing_is_written(string request, HttpStatusCode status, string code)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var send = await PrepareRequestAsync(host, request);
        Task DeleteAsync() => host.WithDbAsync(db => db.Set<LyraUser>().ExecuteDeleteAsync(TestContext.Current.CancellationToken));
        if (request == "change")
        {
            // Its check already writes the failure counter: the account goes just after it.
            hook.ArmBeforeTransaction(DeleteAsync);
        }
        else
        {
            hook.ArmBeforeFirstWrite(DeleteAsync);
        }

        var answer = await send();

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(answer, status, code);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(TestContext.Current.CancellationToken)));
    }

    // On a server database the row lock is what makes these requests wait for each other, so the test reads the statements: the user row is
    // locked, read again, and only then are the password, the sessions and the tokens written.
    [Theory]
    [InlineData("sign-in")]
    [InlineData("change")]
    [InlineData("reset")]
    [InlineData("second step")]
    public async Task The_user_row_is_locked_then_read_again_before_a_password_a_session_or_a_token_is_written(string request)
    {
        var log = new CommandCounter();
        await using var host = await StartAsync(new HostSettings
        {
            Services = log.Register,
            WithEmailSender = true,
            Identity = options => options.Email.ConfirmationMode = EmailConfirmationMode.Optional,
        });
        var send = await PrepareRequestAsync(host, request);
        log.Reset();

        var answer = await send();

        Assert.True(answer.IsSuccessStatusCode);
        var texts = log.Commands;
        var userLock = Assert.Single(Enumerable.Range(0, texts.Count), index => CommandHook.IsUpdate(texts[index], "users", "DisplayName"));
        Assert.StartsWith("SELECT", texts.Skip(userLock + 1).First(text => text.Contains("identity_users", StringComparison.Ordinal)), StringComparison.Ordinal);
        var writes = Enumerable.Range(0, texts.Count).Where(index => Writes(texts[index])).ToList();
        Assert.NotEmpty(writes);
        Assert.All(writes, index => Assert.True(index > userLock, texts[index]));
    }

    private static bool Writes(string text) =>
        !text.StartsWith("SELECT", StringComparison.Ordinal)
        && (text.Contains("\"PasswordHash\" = ", StringComparison.Ordinal) || text.Contains("identity_sessions", StringComparison.Ordinal)
            || text.Contains("identity_user_tokens", StringComparison.Ordinal));

    private static HostSettings Settings(CommandHook hook, IIdentityPasswordHasher? hasher = null) => new()
    {
        ConnectionPerContext = true,
        WithEmailSender = true,
        Identity = options => options.Email.ConfirmationMode = EmailConfirmationMode.Optional,
        Services = services =>
        {
            hook.Register(services);
            if (hasher is not null)
            {
                services.AddSingleton(hasher);
            }
        },
    };

    /// <summary>The request that sets the new password, by the form of the signed-in user or by a reset link sent now.</summary>
    private static async Task<Func<Task<HttpResponseMessage>>> PrepareAsync(IdentityTestHost host, TestSession current, bool byLink)
    {
        if (!byLink)
        {
            return () => host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, NewPassword), current.AccessToken);
        }

        var token = await ResetTokenAsync(host);
        return () => host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword));
    }

    /// <summary>
    /// Signs in while <paramref name="renew"/> sets another password between the check of the old one and the first write: the sign-in is
    /// refused like any wrong password.
    /// </summary>
    private static async Task<HttpResponseMessage> SignInOvertakenAsync(IdentityTestHost host, CommandHook hook, Func<Task<HttpResponseMessage>> renew)
    {
        HttpResponseMessage? renewed = null;
        hook.ArmBeforeFirstWrite(async () => renewed = await renew());

        var login = await host.LoginAsync(Email);

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, renewed?.StatusCode));
        await AssertProblemAsync(login, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        return login;
    }

    /// <summary>Sends the second step, with the rival running just before the session it opens.</summary>
    private static async Task<(HttpResponseMessage Step, HttpResponseMessage Rival)> SecondStepAgainstAsync(
        IdentityTestHost host, CommandHook hook, Rival rival, string challenge, TwoFactorSetupResponse setup)
    {
        host.Time.Advance(TimeSpan.FromSeconds(30));
        hook.Arm(CommandHook.Updates("users", "LockoutEndsAt", "FailedLoginCount"), () => rival.RunAgainstAsync(hook));

        var step = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));
        return (step, await rival.AnswerAsync());
    }

    /// <summary>
    /// Brings an account with its authenticator on up to the named request ("sign-in", "second step", "reset" or "change") and returns what
    /// sends it.
    /// </summary>
    private static async Task<Func<Task<HttpResponseMessage>>> PrepareRequestAsync(IdentityTestHost host, string request)
    {
        var (current, setup, _) = await EnableAsync(host, Email);
        var challenge = await ChallengeAsync(host, Email);
        var renew = await PrepareAsync(host, current, byLink: request == "reset");
        host.Time.Advance(TimeSpan.FromSeconds(30));
        return request switch
        {
            "sign-in" => () => host.LoginAsync(Email),
            "second step" => () => host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup))),
            _ => renew,
        };
    }

    private static async Task<string> ResetTokenAsync(IdentityTestHost host)
    {
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(Email));
        return host.Email!.Last("reset", Email).Token;
    }

    /// <summary>Two sessions of one account, the authenticator set up and, when asked, turned on.</summary>
    private static async Task<(TestSession Owner, string Other, TwoFactorSetupResponse Setup)> TwoSessionsAsync(IdentityTestHost host, bool enabled)
    {
        var owner = await host.SignInAsync(Email);
        var other = await host.SignInAsync(Email, register: false);
        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, other.AccessToken));
        if (enabled)
        {
            var enable = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup), Password), other.AccessToken);
            Assert.Equal(HttpStatusCode.OK, enable.StatusCode);
        }

        return (owner, other.AccessToken, setup);
    }

    private static Task<int> StoreLegacyHashAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.PasswordHash, LegacyPrefixHasher.Prefix + Password), TestContext.Current.CancellationToken));

    private static Task<LyraUser> UserAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));

    private static Task<int> OpenSessionsAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(session => session.RevokedAt == null, TestContext.Current.CancellationToken));

    private static Task<int> PendingAsync(IdentityTestHost host, IdentityTokenPurpose purpose) =>
        host.WithDbAsync(db => db.Set<LyraUserToken>().CountAsync(token => token.Purpose == purpose && token.ConsumedAt == null, TestContext.Current.CancellationToken));
}
