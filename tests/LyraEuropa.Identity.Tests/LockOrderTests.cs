using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// SQLite runs one writing transaction at a time whatever the package does; on a server database the row locks are what makes the changes
/// wait for each other. So these tests read the statements of each change: its transaction starts with the locks, before anything is read.
/// The changes that lock every administrator have their own test (see <see cref="LastAdministratorTests"/>), and so have the role locks of
/// a member change (see <see cref="RoleSaveRaceTests"/>).
/// </summary>
public sealed class LockOrderTests
{
    [Theory]
    [InlineData("confirm the address", "users")]
    [InlineData("reset the password", "users")]
    [InlineData("change the password", "users")]
    [InlineData("sign in", "users")]
    [InlineData("second step", "users")]
    [InlineData("set the authenticator up", "users")]
    [InlineData("turn the authenticator on", "users")]
    [InlineData("turn the authenticator off", "users")]
    [InlineData("reset the authenticator of a user", "users")]
    [InlineData("grant a resource", "users")]
    [InlineData("grant a resource in an organization", "organizations")]
    [InlineData("assign a role", "roles")]
    [InlineData("assign a role in an organization", "organizations", "roles")]
    [InlineData("unassign a role in an organization", "organizations")]
    [InlineData("add a member", "organizations")]
    [InlineData("change the roles of a member", "organizations")]
    [InlineData("remove a member", "organizations")]
    [InlineData("save a role", "roles")]
    [InlineData("delete a role", "roles")]
    [InlineData("view as a user", "sessions")]
    public async Task A_change_locks_its_rows_before_it_reads_anything(string change, params string[] locked)
    {
        var log = new CommandCounter();
        await using var host = await StartAsync(new HostSettings
        {
            Services = log.Register,
            WithEmailSender = true,
            Identity = Settings(IdentityAuthorizationMode.ResourcePermissions, options => options.Email.ConfirmationMode = EmailConfirmationMode.Optional).Identity,
        });
        var (admin, _, bob, team) = await host.SetUpAppointedTeamAsync();
        var newcomer = await host.RegisterAsync("newcomer@example.test");
        var role = await host.CreateRoleAsync(admin, "Badge");
        var sessionId = await host.WithDbAsync(db => db.Set<LyraSession>().Where(session => session.UserId == admin.UserId).Select(session => session.Id)
            .SingleAsync(TestContext.Current.CancellationToken));
        var request = await PrepareAsync(host, change, admin, bob, newcomer.Email, role.Id, team.Id);
        log.Reset();

        var answer = await request();

        Assert.True(answer.IsSuccessStatusCode, await answer.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        // The last transaction is the change: starting a "view as" first runs its checks in one of their own.
        var statements = log.Statements.Where(statement => statement.Transaction is not null).ToList();
        var ofTheChange = statements.Where(statement => ReferenceEquals(statement.Transaction, statements[^1].Transaction)).ToList();
        var rows = new Dictionary<string, Guid> { ["users"] = bob.UserId, ["organizations"] = team.Id, ["roles"] = role.Id, ["sessions"] = sessionId };
        Assert.Equal(
            locked.Select(table => (Lock: table, Row: rows[table])),
            ofTheChange.Take(locked.Length).Select(statement => (LockedTable(statement.Text), statement.Identifiers.SingleOrDefault())));
        Assert.True(ofTheChange.Count > locked.Length);
    }

    // The statement each lock is: a column written with its own value.
    private static string LockedTable(string text) => text switch
    {
        _ when CommandHook.IsUpdate(text, "users", "DisplayName") => "users",
        _ when CommandHook.IsUpdate(text, "organizations", "Name") => "organizations",
        _ when CommandHook.IsUpdate(text, "roles", "IsOwnerRole") => "roles",
        _ when CommandHook.IsUpdate(text, "sessions", "UserId") => "sessions",
        _ => text,
    };

    private static async Task<Func<Task<HttpResponseMessage>>> PrepareAsync(
        IdentityTestHost host, string change, TestSession admin, TestSession bob, string newcomer, Guid roleId, Guid teamId)
    {
        var assignment = new AssignRoleRequest(bob.UserId, roleId, change.EndsWith("in an organization", StringComparison.Ordinal) ? teamId : null);
        var grant = new ResourcePermissionGrant(bob.UserId, "project", "p1", TestAppEndpoints.ProjectRead);
        switch (change)
        {
            case "confirm the address":
                return () => host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", bob.Email).Token, Password));
            case "reset the password":
                await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(bob.Email));
                return () => host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(host.Email!.Last("reset", bob.Email).Token, "another-long-password"));
            case "change the password":
                return () => host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, "another-long-password"), bob.AccessToken);
            case "sign in":
                return () => host.LoginAsync(bob.Email);
            case "set the authenticator up":
                return () => host.PostAsync(IdentityRoutes.TwoFactorSetup, null, bob.AccessToken);
            case "grant a resource":
                return () => host.PostAsync(IdentityRoutes.ResourcePermissions, grant, admin.AccessToken);
            case "grant a resource in an organization":
                return () => host.SendAsync(HttpMethod.Post, IdentityRoutes.ResourcePermissions, grant, admin.AccessToken, organization: teamId);
            case "assign a role" or "assign a role in an organization":
                return () => host.PostAsync(IdentityRoutes.RoleAssignments, assignment, admin.AccessToken);
            case "unassign a role in an organization":
                await host.AssignAsync(admin, bob.UserId, roleId, teamId);
                return () => host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, assignment, admin.AccessToken);
            case "view as a user":
                return () => host.StartImpersonationAsync(admin, bob.UserId);
            default:
                return AdministratorChange(host, change, admin, bob, newcomer, roleId, teamId)
                    ?? await PrepareAuthenticatorAsync(host, change, admin, bob);
        }
    }

    // The member and role changes an administrator makes with one request, or null for any other change.
    private static Func<Task<HttpResponseMessage>>? AdministratorChange(
        IdentityTestHost host, string change, TestSession admin, TestSession bob, string newcomer, Guid roleId, Guid teamId)
    {
        var role = IdentityRoutes.Role.Replace("{roleId}", roleId.ToString(), StringComparison.Ordinal);
        return change switch
        {
            "add a member" => () => host.PostAsync(AdminActions.Members(teamId), new AddOrganizationMemberRequest(newcomer, []), admin.AccessToken),
            "change the roles of a member" => () => host.SendAsync(
                HttpMethod.Put, AdminActions.MemberRoles(teamId, bob.UserId), new SetOrganizationMemberRolesRequest([roleId]), admin.AccessToken),
            "remove a member" => () => host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(teamId)}/{bob.UserId}", null, admin.AccessToken),
            "save a role" => () => host.SendAsync(HttpMethod.Put, role, new SaveRoleRequest("Badge", [TestAppEndpoints.ProjectRead]), admin.AccessToken),
            "delete a role" => () => host.SendAsync(HttpMethod.Delete, role, null, admin.AccessToken),
            _ => null,
        };
    }

    // The changes that start from an authenticator already set up, and on for all of them but the one that turns it on.
    private static async Task<Func<Task<HttpResponseMessage>>> PrepareAuthenticatorAsync(IdentityTestHost host, string change, TestSession admin, TestSession bob)
    {
        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, bob.AccessToken));
        Task<HttpResponseMessage> TurnOnAsync() =>
            host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup), Password), bob.AccessToken);
        if (change == "turn the authenticator on")
        {
            return TurnOnAsync;
        }

        Assert.Equal(HttpStatusCode.OK, (await TurnOnAsync()).StatusCode);
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var challenge = await ChallengeAsync(host, bob.Email);
        return change switch
        {
            "second step" => () => host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup))),
            "turn the authenticator off" => () => host.PostAsync(IdentityRoutes.TwoFactorDisable, new TwoFactorDisableRequest(Password), bob.AccessToken),
            "reset the authenticator of a user" => () => host.SendAsync(
                HttpMethod.Delete, IdentityRoutes.UserTwoFactor.Replace("{userId}", bob.UserId.ToString(), StringComparison.Ordinal), null, admin.AccessToken),
            _ => throw new ArgumentOutOfRangeException(nameof(change), change, "No such change."),
        };
    }
}
