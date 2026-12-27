namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>The people and organizations many tests start from, and the calls they repeat, so a test only spells out what is particular to it.</summary>
public static class TestScenarios
{
    /// <summary>An administrator and a plain user named bob, both signed in.</summary>
    public static async Task<(TestSession Admin, TestSession Bob)> SignInAdministratorAndBobAsync(this IdentityTestHost host)
    {
        var admin = await host.SignInAdministratorAsync();
        var bob = await host.SignInAsync("bob@example.test");
        return (admin, bob);
    }

    /// <summary>An owner and a plain user named bob, both signed in, and the organization "Team" the owner created.</summary>
    public static async Task<(TestSession Owner, TestSession Bob, OrganizationSummary Organization)> SetUpTeamWithoutAdministratorAsync(this IdentityTestHost host)
    {
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        return (owner, bob, organization);
    }

    /// <summary>An administrator, then the team of <see cref="SetUpTeamWithoutAdministratorAsync"/>.</summary>
    public static async Task<(TestSession Admin, TestSession Owner, TestSession Bob, OrganizationSummary Organization)> SetUpTeamAsync(this IdentityTestHost host)
    {
        var admin = await host.SignInAdministratorAsync();
        var (owner, bob, organization) = await host.SetUpTeamWithoutAdministratorAsync();
        return (admin, owner, bob, organization);
    }

    /// <summary>The team of <see cref="SetUpTeamWithoutAdministratorAsync"/>, with bob added to it as a plain member.</summary>
    public static async Task<(TestSession Owner, TestSession Bob, OrganizationSummary Organization)> SetUpMemberTeamWithoutAdministratorAsync(this IdentityTestHost host)
    {
        var (owner, bob, organization) = await host.SetUpTeamWithoutAdministratorAsync();
        await host.AddMemberAsync(owner, organization.Id, bob.Email);
        return (owner, bob, organization);
    }

    /// <summary>The team of <see cref="SetUpTeamAsync"/>, with bob added to it as a plain member.</summary>
    public static async Task<(TestSession Admin, TestSession Owner, TestSession Bob, OrganizationSummary Organization)> SetUpMemberTeamAsync(this IdentityTestHost host)
    {
        var (admin, owner, bob, organization) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, organization.Id, bob.Email);
        return (admin, owner, bob, organization);
    }

    /// <summary>
    /// The team of <see cref="SetUpTeamAsync"/> on a host with roles: bob holds a "Manager" role, which manages the organization, and carol
    /// is a plain member. Neither of them owns it.
    /// </summary>
    public static async Task<(TestSession Owner, TestSession Bob, TestSession Carol, OrganizationSummary Organization)> SetUpTeamWithManagerAsync(this IdentityTestHost host)
    {
        var (admin, owner, bob, organization) = await host.SetUpTeamAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        await host.AddMemberAsync(owner, organization.Id, bob.Email, manager.Id);
        await host.AddMemberAsync(owner, organization.Id, carol.Email);
        return (owner, bob, carol, organization);
    }

    /// <summary>
    /// An organization an administrator created and handed to an owner who is no organization creator, with bob as a plain member: the
    /// case of every owner an administrator appoints, and of every organization created before creation was restricted.
    /// </summary>
    public static async Task<(TestSession Admin, TestSession Owner, TestSession Bob, OrganizationSummary Organization)> SetUpAppointedTeamAsync(this IdentityTestHost host)
    {
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var owner = await host.SignInAsync("owner@example.test");
        var team = await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Team"), admin.AccessToken));
        await host.AddMemberAsync(admin, team.Id, owner.Email, await host.OwnerRoleIdAsync());
        await host.AddMemberAsync(admin, team.Id, bob.Email);
        return (admin, owner, bob, team);
    }

    /// <summary>Registers, confirms through the e-mailed link and signs in.</summary>
    public static async Task<TestSession> ConfirmedSignInAsync(this IdentityTestHost host, string email)
    {
        await host.RegisterAsync(email);
        var confirmed = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", email).Token, Password));
        Assert.Equal(HttpStatusCode.NoContent, confirmed.StatusCode);
        return await host.SignInAsync(email, register: false);
    }

    /// <summary>A host whose requests really run side by side, each on its own connection, with the hook on its database.</summary>
    public static HostSettings SideBySide(this CommandHook hook) => new() { ConnectionPerContext = true, Services = hook.Register };

    /// <summary>Uses the link of an e-mailed token: a confirmation with the account password, or a reset that sets a new one.</summary>
    public static Task<HttpResponseMessage> UseLinkAsync(this IdentityTestHost host, string kind, string token) => kind == "confirm"
        ? host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password))
        : host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, "another-long-password"));

    /// <summary>The only account of the database, as stored.</summary>
    public static Task<LyraUser> SingleUserAsync(this IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));

    /// <summary>A confirmed account that was never promoted: no flag, no promotion date, and its session is refused the administration.</summary>
    public static async Task AssertConfirmedButNeverPromotedAsync(this IdentityTestHost host, LyraUser stored, TestSession session)
    {
        Assert.Equal((true, false, null), (stored.EmailConfirmed, stored.IsAdministrator, stored.BootstrapAppliedAt));
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync(IdentityRoutes.Users, session.AccessToken)).StatusCode);
    }

    /// <summary>Exchanges a refresh cookie, with the anti-forgery guard header the browser client sends.</summary>
    public static Task<HttpResponseMessage> RefreshAsync(this IdentityTestHost host, string? cookie) =>
        host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: cookie, guard: true);

    /// <summary>When the only session of the database was revoked, or null while it is live.</summary>
    public static Task<DateTime?> SessionRevokedAtAsync(this IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraSession>().Select(session => session.RevokedAt).SingleAsync(TestContext.Current.CancellationToken));

    /// <summary>Asserts a 202 with no body and no e-mail sent since <paramref name="sentBefore"/>: the answer for an address that gets nothing.</summary>
    public static async Task AssertAcceptedSilentlyAsync(this IdentityTestHost host, HttpResponseMessage response, int sentBefore)
    {
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(sentBefore, host.Email!.Sent.Count);
    }
}
