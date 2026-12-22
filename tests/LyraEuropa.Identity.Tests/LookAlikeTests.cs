namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The database may treat two different addresses, or role names, as the same one (a collation that ignores accents or case). The package
/// compares them itself before one decides a right or selects an account: a look-alike never stands for the other.
/// </summary>
public sealed class LookAlikeTests
{
    private const string Email = "boss@example.test";
    private const string LookAlike = "boss@ex\u00e4mple.test";

    [Fact]
    public async Task A_look_alike_of_a_bootstrap_address_is_never_promoted()
    {
        await using var host = await StartAsync(new HostSettings
        {
            ConnectionPerContext = true,
            WithEmailSender = true,
            Services = LookAlikeCollation.Register,
            Identity = options => options.BootstrapAdministrators.Add(Email),
        });
        var session = await host.ConfirmedSignInAsync(LookAlike);
        await AssertTheDatabaseConfusesThemAsync(host);

        await new IdentityStartupService(host.App.Services.GetRequiredService<IServiceScopeFactory>()).StartAsync(TestContext.Current.CancellationToken);

        var stored = await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
        Assert.Equal((true, false, null), (stored.EmailConfirmed, stored.IsAdministrator, stored.BootstrapAppliedAt));
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync(IdentityRoutes.Users, session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task The_address_of_a_look_alike_does_not_sign_in()
    {
        await using var host = await StartAsync(Settings());
        await host.RegisterAsync(LookAlike);
        await AssertTheDatabaseConfusesThemAsync(host);

        var other = await host.LoginAsync(Email);
        var own = await host.LoginAsync(LookAlike.ToUpperInvariant());

        await AssertProblemAsync(other, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
    }

    [Theory]
    [InlineData(IdentityRoutes.ForgotPassword)]
    [InlineData(IdentityRoutes.ResendConfirmation)]
    [InlineData(IdentityRoutes.Register)]
    public async Task Asking_for_an_address_sends_nothing_to_its_look_alike(string route)
    {
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, WithEmailSender = true, Services = LookAlikeCollation.Register });
        await host.RegisterAsync(LookAlike);
        await AssertTheDatabaseConfusesThemAsync(host);
        var sentBefore = host.Email!.Sent.Count;

        // The unique index refuses the second address: registering it is answered like any known address.
        var response = await host.PostAsync(route, route switch
        {
            IdentityRoutes.ForgotPassword => new ForgotPasswordRequest(Email),
            IdentityRoutes.ResendConfirmation => new ResendConfirmationRequest(Email),
            _ => new RegisterRequest(Email, Password, "Boss"),
        });

        await host.AssertAcceptedSilentlyAsync(response, sentBefore);
        Assert.Equal(1, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Adding_a_member_by_address_never_adds_its_look_alike()
    {
        await using var host = await StartAsync(Settings());
        var admin = await host.SignInAdministratorAsync();
        var other = await host.RegisterAsync(LookAlike);
        await AssertTheDatabaseConfusesThemAsync(host);
        var team = await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Team"), admin.AccessToken));

        var added = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(Email, [await host.OwnerRoleIdAsync()]), admin.AccessToken);

        // The same answer as for any address without an account.
        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        Assert.Empty(await host.RoleIdsAsync(other.Id, team.Id));
        Assert.False(await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().AnyAsync(member => member.UserId == other.Id, TestContext.Current.CancellationToken)));
    }

    // A role name decides no right: rights come from the permissions of the role and from the owner mark. The unique index decides which
    // names are free, so here the look-alike counts as the name, and only to refuse or to leave the role as it is.
    [Fact]
    public async Task A_role_whose_name_looks_like_the_creator_role_is_left_as_it_is_and_gives_nothing()
    {
        var role = new LyraRole { Id = Guid.NewGuid(), Name = "Organiz\u00e4tionCreator" };
        await using var host = await StartAsync(Settings(async db =>
        {
            db.Add(role);
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }));
        var admin = await host.SignInAdministratorAsync();
        var bob = await host.SignInAsync("bob@example.test");
        await host.AssignAsync(admin, bob.UserId, role.Id);

        var created = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Team"), bob.AccessToken);
        var taken = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest("OrganizationCreator", []), admin.AccessToken);

        await AssertProblemAsync(created, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(taken, HttpStatusCode.Conflict, IdentityErrorCodes.RoleNameTaken);
        var roles = await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken));
        Assert.Empty(roles.Single(listed => listed.Id == role.Id).Permissions);
    }

    [Fact]
    public async Task A_role_whose_name_looks_like_the_owner_role_stops_the_startup_and_never_becomes_it() =>
        await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Settings(async db =>
        {
            db.Add(new LyraRole { Id = Guid.NewGuid(), Name = "\u00d6wner" });
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        })));

    private static HostSettings Settings(Func<TestDbContext, Task>? seed = null) => new()
    {
        ConnectionPerContext = true,
        Services = LookAlikeCollation.Register,
        Identity = options => options.Organizations.Enabled = true,
        Seed = seed,
    };

    private static async Task AssertTheDatabaseConfusesThemAsync(IdentityTestHost host)
    {
        var normalized = InputRules.NormalizeEmail(Email);
        Assert.Equal(LookAlike, await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.NormalizedEmail == normalized).Select(user => user.Email)
            .SingleAsync(TestContext.Current.CancellationToken)));
    }
}
