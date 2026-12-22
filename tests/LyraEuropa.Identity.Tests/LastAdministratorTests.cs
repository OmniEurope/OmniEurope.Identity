namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The application never loses its last active administrator (an enabled account with the administrator flag), whichever of the two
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

    // On a server database the row locks make the two changes wait for each other: every active administrator and the target, in one order.
    [Fact]
    public async Task Removing_an_administrator_locks_every_active_one_before_it_decides()
    {
        var log = new CommandCounter();
        await using var host = await StartAsync(new HostSettings { Services = log.Register });
        var ann = await host.SignInAdministratorAsync("ann@example.test");
        var bob = await host.SignInAdministratorAsync("bob@example.test");
        log.Reset();

        var answer = await RemoveAsync(host, "flag", ann, bob.UserId);

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        var statements = log.Statements;
        var locks = Enumerable.Range(0, statements.Count).Where(index => CommandHook.IsUpdate(statements[index].Text, "users", "DisplayName")).ToList();
        Assert.Equal(new[] { ann.UserId, bob.UserId }.Order(), locks.Select(index => Assert.Single(statements[index].Identifiers)));
        var write = Assert.Single(Enumerable.Range(0, statements.Count), index => CommandHook.IsUpdate(statements[index].Text, "users", "IsAdministrator"));
        Assert.True(write > locks[^1] + 1);
    }

    private static Task<HttpResponseMessage> RemoveAsync(IdentityTestHost host, string how, TestSession actor, Guid userId) =>
        how == "flag"
            ? host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, userId), null, actor.AccessToken)
            : host.PostAsync(Route(IdentityRoutes.UserDisable, userId), null, actor.AccessToken);

    private static Task<List<Guid>> ActiveAdministratorsAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.IsAdministrator && !user.IsDisabled).Select(user => user.Id)
            .ToListAsync(TestContext.Current.CancellationToken));

    private static string Route(string template, Guid userId) => template.Replace("{userId}", userId.ToString(), StringComparison.Ordinal);
}
