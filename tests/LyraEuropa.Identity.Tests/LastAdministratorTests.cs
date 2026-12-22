namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The application never loses its last administrator who can sign in, whichever of the two
/// changes takes one away and even when two administrators act on each other at the same moment.
/// </summary>
public sealed class LastAdministratorTests
{
    [Theory]
    [InlineData("flag", "flag")]
    [InlineData("disable", "disable")]
    [InlineData("flag", "disable")]
    [InlineData("disable", "flag")]
    public async Task Two_administrators_who_remove_each_other_leave_one(string first, string second)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register });
        var ann = await host.SignInAdministratorAsync("ann@example.test");
        var bob = await host.SignInAdministratorAsync("bob@example.test");
        HttpResponseMessage? other = null;
        hook.ArmBeforeFirstWrite(async () => other = await RemoveAsync(host, second, bob, ann.UserId));

        var answer = await RemoveAsync(host, first, ann, bob.UserId);

        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, other?.StatusCode));
        await AssertProblemAsync(answer, HttpStatusCode.Conflict, IdentityErrorCodes.LastAdministrator);
        Assert.Equal([bob.UserId], await ActiveAdministratorsAsync(host));
        // The refused change left the session of the last administrator open too.
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Users, bob.AccessToken)).StatusCode);
    }

    [Theory]
    [InlineData("flag")]
    [InlineData("disable")]
    public async Task With_a_third_active_administrator_both_changes_pass(string how)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register });
        var ann = await host.SignInAdministratorAsync("ann@example.test");
        var bob = await host.SignInAdministratorAsync("bob@example.test");
        var eve = await host.SignInAdministratorAsync("eve@example.test");
        HttpResponseMessage? other = null;
        hook.ArmBeforeFirstWrite(async () => other = await RemoveAsync(host, how, bob, ann.UserId));

        var answer = await RemoveAsync(host, how, ann, bob.UserId);

        Assert.Equal((1, HttpStatusCode.OK, HttpStatusCode.OK), (hook.Fired, other?.StatusCode, answer.StatusCode));
        Assert.Equal([eve.UserId], await ActiveAdministratorsAsync(host));
    }

    // A disabled administrator does not stand for the last one, and taking its flag away removes no active administrator.
    [Fact]
    public async Task A_disabled_administrator_neither_counts_nor_is_protected()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register });
        var ann = await host.SignInAdministratorAsync("ann@example.test");
        var bob = await host.SignInAdministratorAsync("bob@example.test");
        var eve = await host.SignInAdministratorAsync("eve@example.test");
        Assert.Equal(HttpStatusCode.OK, (await RemoveAsync(host, "disable", ann, eve.UserId)).StatusCode);
        hook.ArmBeforeFirstWrite(() => RemoveAsync(host, "flag", bob, ann.UserId));

        var refused = await RemoveAsync(host, "flag", ann, bob.UserId);
        var disabledOne = await RemoveAsync(host, "flag", bob, eve.UserId);

        await AssertProblemAsync(refused, HttpStatusCode.Conflict, IdentityErrorCodes.LastAdministrator);
        Assert.Equal(HttpStatusCode.OK, disabledOne.StatusCode);
        Assert.Equal([bob.UserId], await ActiveAdministratorsAsync(host));
    }

    // Eve has the flag, is enabled and still has a session, but the sign-in refuses her: she does not stand for the one that stays.
    [Theory]
    [InlineData("flag", "unconfirmed")]
    [InlineData("disable", "unconfirmed")]
    [InlineData("flag", "without a password")]
    public async Task Two_administrators_who_remove_each_other_never_leave_only_one_who_cannot_sign_in(string how, string eveIs)
    {
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, WithEmailSender = true });
        var ann = await SignInConfirmedAdministratorAsync(host, "ann@example.test");
        var bob = await SignInConfirmedAdministratorAsync(host, "bob@example.test");
        var eve = await SignInConfirmedAdministratorAsync(host, "eve@example.test");
        await ChangeUserAsync(host, eve.UserId, user =>
        {
            user.EmailConfirmed = eveIs != "unconfirmed";
            user.PasswordHash = eveIs == "without a password" ? null : user.PasswordHash;
        });
        Assert.NotEqual(HttpStatusCode.OK, (await host.LoginAsync(eve.Email)).StatusCode);

        var first = await RemoveAsync(host, how, eve, ann.UserId);
        var second = await RemoveAsync(host, how, eve, bob.UserId);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        var title = await AssertProblemAsync(second, HttpStatusCode.Conflict, IdentityErrorCodes.LastAdministrator);
        Assert.Equal(
            "The application must keep at least one administrator who can sign in: enabled, with a password and, when confirmation is required, a confirmed address.", title);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(bob.Email)).StatusCode);
    }

    // The same two administrators at the same moment: the first change passes, the second finds only Eve and is refused.
    [Fact]
    public async Task At_the_same_moment_an_unconfirmed_administrator_does_not_count_either()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, WithEmailSender = true, Services = hook.Register });
        var ann = await SignInConfirmedAdministratorAsync(host, "ann@example.test");
        var bob = await SignInConfirmedAdministratorAsync(host, "bob@example.test");
        var eve = await SignInConfirmedAdministratorAsync(host, "eve@example.test");
        await ChangeUserAsync(host, eve.UserId, user => user.EmailConfirmed = false);
        HttpResponseMessage? other = null;
        hook.ArmBeforeFirstWrite(async () => other = await RemoveAsync(host, "flag", bob, ann.UserId));

        var answer = await RemoveAsync(host, "flag", ann, bob.UserId);

        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, other?.StatusCode));
        await AssertProblemAsync(answer, HttpStatusCode.Conflict, IdentityErrorCodes.LastAdministrator);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(bob.Email)).StatusCode);
    }

    [Fact]
    public async Task An_unconfirmed_administrator_counts_when_confirmation_is_not_required()
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = true,
            Identity = options => options.Email.ConfirmationMode = EmailConfirmationMode.Optional,
        });
        var ann = await host.SignInAdministratorAsync("ann@example.test");
        var bob = await host.SignInAdministratorAsync("bob@example.test");

        var answer = await RemoveAsync(host, "flag", ann, bob.UserId);

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Equal([ann.UserId], await ActiveAdministratorsAsync(host));
    }

    // One who cannot sign in may go while another can. When none can (confirmation was turned on over open sessions), the enabled ones stay:
    // each can still confirm its address.
    [Theory]
    [InlineData(true, HttpStatusCode.OK)]
    [InlineData(false, HttpStatusCode.Conflict)]
    public async Task An_unconfirmed_administrator_is_removed_only_while_another_can_sign_in(bool actorConfirmed, HttpStatusCode expected)
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        var ann = await SignInConfirmedAdministratorAsync(host, "ann@example.test");
        var eve = await SignInConfirmedAdministratorAsync(host, "eve@example.test");
        await ChangeUserAsync(host, eve.UserId, user => user.EmailConfirmed = false);
        await ChangeUserAsync(host, ann.UserId, user => user.EmailConfirmed = actorConfirmed);

        var answer = await RemoveAsync(host, "flag", ann, eve.UserId);

        Assert.Equal(expected, answer.StatusCode);
    }

    // On a server database the row locks make the two changes wait for each other: every active administrator and the target, in one order.
    [Theory]
    [InlineData("flag", "IsAdministrator")]
    [InlineData("disable", "IsDisabled")]
    public async Task Removing_an_administrator_locks_every_active_one_before_it_decides(string how, string written)
    {
        var log = new CommandCounter();
        await using var host = await StartAsync(new HostSettings { Services = log.Register });
        var ann = await host.SignInAdministratorAsync("ann@example.test");
        var bob = await host.SignInAdministratorAsync("bob@example.test");
        log.Reset();

        var answer = await RemoveAsync(host, how, ann, bob.UserId);

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        var statements = log.Statements;
        var locks = Enumerable.Range(0, statements.Count).Where(index => CommandHook.IsUpdate(statements[index].Text, "users", "DisplayName")).ToList();
        Assert.Equal(new[] { ann.UserId, bob.UserId }.Order(), locks.Select(index => Assert.Single(statements[index].Identifiers)));
        var write = Assert.Single(Enumerable.Range(0, statements.Count), index => CommandHook.IsUpdate(statements[index].Text, "users", written));
        Assert.True(write > locks[^1] + 1);
        Assert.All([.. locks, write], index => Assert.Same(statements[locks[0]].Transaction, statements[index].Transaction));
        Assert.NotNull(statements[write].Transaction);
    }

    private static async Task<TestSession> SignInConfirmedAdministratorAsync(IdentityTestHost host, string email)
    {
        var profile = await host.RegisterAsync(email);
        await ChangeUserAsync(host, profile.Id, user => (user.IsAdministrator, user.EmailConfirmed) = (true, true));
        return await host.SignInAsync(email, register: false);
    }

    private static Task<int> ChangeUserAsync(IdentityTestHost host, Guid userId, Action<LyraUser> change) =>
        host.WithDbAsync(async db =>
        {
            change(await db.Set<LyraUser>().SingleAsync(user => user.Id == userId, TestContext.Current.CancellationToken));
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });

    private static Task<HttpResponseMessage> RemoveAsync(IdentityTestHost host, string how, TestSession actor, Guid userId) =>
        how == "flag"
            ? host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, userId), null, actor.AccessToken)
            : host.PostAsync(Route(IdentityRoutes.UserDisable, userId), null, actor.AccessToken);

    private static Task<List<Guid>> ActiveAdministratorsAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.IsAdministrator && !user.IsDisabled).Select(user => user.Id)
            .ToListAsync(TestContext.Current.CancellationToken));

    private static string Route(string template, Guid userId) => template.Replace("{userId}", userId.ToString(), StringComparison.Ordinal);
}
