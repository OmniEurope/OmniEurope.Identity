using System.Data.Common;
using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Saving a role never lets another request see it with fewer permissions than before and after the save: a role that seems to carry
/// nothing can be assigned by any manager, and an organization creator who seems not to be one can be viewed as. A concurrent request
/// is started exactly while the role is being written, over its own connection.
/// </summary>
public sealed class RoleSaveRaceTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_owner_cannot_take_a_role_while_an_administrator_saves_it(bool changesTheRole)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register, Identity = Settings(IdentityAuthorizationMode.Roles).Identity });
        var (admin, owner, _, team) = await host.SetUpAppointedTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ReportRead);
        var ownerRole = await host.OwnerRoleIdAsync();
        Task<HttpResponseMessage> TakeAsync() =>
            host.SendAsync(HttpMethod.Put, RolesOf(team.Id, owner.UserId), new SetOrganizationMemberRolesRequest([ownerRole, reader.Id]), owner.AccessToken);
        var rival = new Rival(TakeAsync);
        hook.Arm(CommandHook.Inserts("role_permissions"), rival.RunMeanwhileAsync);

        var saved = await SaveAsync(host, admin, reader, changesTheRole ? [TestAppEndpoints.ReportRead, TestAppEndpoints.ProjectRead] : [TestAppEndpoints.ReportRead]);
        var taken = await rival.AnswerAsync();

        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        await AssertProblemAsync(taken, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal([ownerRole], await host.RoleIdsAsync(owner.UserId, team.Id));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_manager_cannot_view_as_an_organization_creator_while_an_administrator_saves_the_creator_role(bool changesTheRole)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register, Identity = Settings().Identity });
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        await host.MakeOrganizationCreatorAsync(bob.UserId);
        var creator = (await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken))).Single(role => role.Name == "OrganizationCreator");
        var rival = new Rival(() => host.StartImpersonationAsync(owner, bob.UserId, team.Id));
        hook.Arm(CommandHook.Inserts("role_permissions"), rival.RunMeanwhileAsync);

        var saved = await SaveAsync(host, admin, creator, changesTheRole ? [.. creator.Permissions, TestAppEndpoints.ProjectRead] : [.. creator.Permissions]);
        var started = await rival.AnswerAsync();

        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        await AssertProblemAsync(started, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Empty(await host.AuditRowsAsync());
    }

    // Bob always holds, in one organization or the other, a permission the owner does not hold there. An administrator moves it from the
    // organization the check has not read yet to the one it has just read: read one after the other, neither would show it.
    [Fact]
    public async Task A_permission_moved_between_two_organizations_during_the_check_does_not_open_the_view_as()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register, Identity = Settings(IdentityAuthorizationMode.Roles).Identity });
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var second = await host.CreateOrganizationAsync(owner, "Second");
        await host.AddMemberAsync(owner, second.Id, bob.Email);
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        var (first, last) = await OrganizationsInReadingOrderAsync(host, bob, team.Id, second.Id);
        await host.AssignAsync(admin, bob.UserId, reader.Id, last);
        var move = new Rival(async () =>
        {
            await host.AssignAsync(admin, bob.UserId, reader.Id, first);
            return await UnassignAsync(host, admin, bob.UserId, reader.Id, last);
        });
        hook.Arm(command => ReadsPermissionsOf(command, bob.UserId, last), move.RunMeanwhileAsync);

        var started = await host.StartImpersonationAsync(owner, bob.UserId, team.Id);
        var moved = await move.AnswerAsync();

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, moved.StatusCode));
        await AssertProblemAsync(started, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task Two_saves_of_one_role_at_the_same_moment_never_add_up()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register });
        var admin = await host.SignInAdministratorAsync();
        var role = await host.CreateRoleAsync(admin, "Reader");
        var rival = new Rival(() => SaveAsync(host, admin, role, TestAppEndpoints.ProjectRead));
        hook.Arm(CommandHook.Inserts("role_permissions"), rival.RunMeanwhileAsync);

        var first = await SaveAsync(host, admin, role, TestAppEndpoints.ReportRead);
        var second = await rival.AnswerAsync();

        // The second save waited for the first one, then replaced what it wrote.
        Assert.Equal((HttpStatusCode.OK, HttpStatusCode.OK), (first.StatusCode, second.StatusCode));
        var listed = await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken));
        Assert.Equal([TestAppEndpoints.ProjectRead], Assert.Single(listed).Permissions);
    }

    // SQLite runs one writing transaction at a time whatever the package does; the row locks are what makes the changes wait for each other
    // on a server database, so the test reads the statements: the organization, then every role the decision reads, in one order.
    [Fact]
    public async Task A_member_change_locks_the_roles_it_decides_on_before_it_reads_them()
    {
        var log = new CommandCounter();
        await using var host = await StartAsync(new HostSettings { Services = log.Register, Identity = Settings(IdentityAuthorizationMode.Roles).Identity });
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var ownerRole = await host.OwnerRoleIdAsync();
        var held = await host.CreateRoleAsync(admin, "Held");
        var asked = await host.CreateRoleAsync(admin, "Asked");
        await host.AssignAsync(admin, bob.UserId, held.Id, team.Id);
        log.Reset();

        var changed = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([asked.Id]), owner.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);
        var statements = log.Statements;
        var organizationLock = Assert.Single(Enumerable.Range(0, statements.Count), index => CommandHook.IsUpdate(statements[index].Text, "organizations", "Name"));
        var roleLocks = Enumerable.Range(0, statements.Count).Where(index => CommandHook.IsUpdate(statements[index].Text, "roles", "IsOwnerRole")).ToList();
        Assert.Equal(new[] { ownerRole, held.Id, asked.Id }.Order(), roleLocks.Select(index => Assert.Single(statements[index].Identifiers)));
        Assert.True(organizationLock < roleLocks[0]);
        Assert.Contains(statements.Skip(roleLocks[^1]), statement => statement.Text.Contains("role_permissions", StringComparison.Ordinal));
    }

    private static Task<HttpResponseMessage> SaveAsync(IdentityTestHost host, TestSession admin, RoleSummary role, params string[] permissions) =>
        host.SendAsync(
            HttpMethod.Put, IdentityRoutes.Role.Replace("{roleId}", role.Id.ToString(), StringComparison.Ordinal), new SaveRoleRequest(role.Name, permissions), admin.AccessToken);

    private static Task<HttpResponseMessage> UnassignAsync(IdentityTestHost host, TestSession admin, Guid userId, Guid roleId, Guid organizationId) =>
        host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(userId, roleId, organizationId), admin.AccessToken);

    // The policy reads the organizations of the target in the order the database returns its memberships.
    private static async Task<(Guid First, Guid Last)> OrganizationsInReadingOrderAsync(IdentityTestHost host, TestSession target, Guid one, Guid other)
    {
        var first = await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().AsNoTracking().Where(member => member.UserId == target.UserId)
            .Select(member => member.OrganizationId).FirstAsync(TestContext.Current.CancellationToken));
        return first == one ? (one, other) : (other, one);
    }

    private static bool ReadsPermissionsOf(DbCommand command, Guid userId, Guid organizationId)
    {
        var identifiers = command.Parameters.Cast<DbParameter>().Select(parameter => parameter.Value).OfType<Guid>().ToList();
        return command.CommandText.StartsWith("SELECT DISTINCT", StringComparison.Ordinal) && identifiers.Contains(userId) && identifiers.Contains(organizationId);
    }

    private static string RolesOf(Guid organizationId, Guid userId) => AdminActions.MemberRoles(organizationId, userId);
}
