using Microsoft.EntityFrameworkCore.Storage;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Role assignments and resource grants of an organization follow the same order as its member changes: none outlives the membership,
/// none is written twice, and only a member counts as an owner. A concurrent request is started exactly while the other one writes.
/// </summary>
public sealed class MembershipRaceTests
{
    [Fact]
    public async Task An_owner_role_given_while_the_member_is_removed_leaves_no_owner_behind_and_the_last_owner_stays()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var ownerRole = await host.OwnerRoleIdAsync();
        await RemoveAsync(host, admin, team.Id, admin.UserId);
        var removal = new Rival(() => RemoveAsync(host, owner, team.Id, bob.UserId));
        hook.Arm(CommandHook.Inserts("user_roles"), removal.RunMeanwhileAsync);

        var assigned = await AssignAsync(host, admin, bob.UserId, ownerRole, team.Id);
        var removed = await removal.AnswerAsync();
        var left = await RemoveAsync(host, owner, team.Id, owner.UserId);

        Assert.Equal(1, hook.Fired);
        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.NoContent), (assigned.StatusCode, removed.StatusCode));
        Assert.Empty(await host.RoleIdsAsync(bob.UserId, team.Id));
        await AssertProblemAsync(left, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
    }

    // A database written by an earlier version may hold such rows already.
    [Fact]
    public async Task An_owner_role_held_by_someone_who_is_no_member_never_counts_as_an_owner()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var ownerRole = await host.OwnerRoleIdAsync();
        await RemoveAsync(host, admin, team.Id, admin.UserId);
        await RemoveAsync(host, admin, team.Id, bob.UserId);
        await AddRowsAsync(host, bob.UserId, ownerRole, team.Id, 1);

        var left = await RemoveAsync(host, owner, team.Id, owner.UserId);
        var unassigned = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(owner.UserId, ownerRole, team.Id), admin.AccessToken);
        var cleaned = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(bob.UserId, ownerRole, team.Id), admin.AccessToken);

        await AssertProblemAsync(left, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        await AssertProblemAsync(unassigned, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        Assert.Equal(HttpStatusCode.NoContent, cleaned.StatusCode);
        Assert.Empty(await host.RoleIdsAsync(bob.UserId, team.Id));
    }

    // The state the race could leave in a database written by an earlier version: no member at all, and an owner role held by nobody there.
    [Fact]
    public async Task An_organization_left_without_a_member_gets_a_new_owner_from_an_administrator()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var ownerRole = await host.OwnerRoleIdAsync();
        await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().ExecuteDeleteAsync(TestContext.Current.CancellationToken));

        var leftBehind = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(owner.UserId, ownerRole, team.Id), admin.AccessToken);
        await host.AddMemberAsync(admin, team.Id, bob.Email, ownerRole);

        Assert.Equal(HttpStatusCode.NoContent, leftBehind.StatusCode);
        await AssertProblemAsync(await RemoveAsync(host, bob, team.Id, bob.UserId), HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
    }

    [Fact]
    public async Task A_role_assigned_and_put_at_the_same_moment_is_held_once()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var role = await host.CreateRoleAsync(admin, "Badge");
        var put = new Rival(() => host.SendAsync(
            HttpMethod.Put, AdminActions.MemberRoles(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([role.Id]), owner.AccessToken));
        hook.Arm(CommandHook.Inserts("user_roles"), put.RunMeanwhileAsync);

        var assigned = await AssignAsync(host, admin, bob.UserId, role.Id, team.Id);
        var replaced = await put.AnswerAsync();

        Assert.Equal(1, hook.Fired);
        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.NoContent), (assigned.StatusCode, replaced.StatusCode));
        Assert.Equal([role.Id], await host.RoleIdsAsync(bob.UserId, team.Id));
    }

    [Fact]
    public async Task An_application_wide_role_assigned_twice_at_the_same_moment_is_held_once()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var role = await host.CreateRoleAsync(admin, "Badge");
        var again = new Rival(() => AssignAsync(host, admin, bob.UserId, role.Id, null));
        hook.Arm(CommandHook.Inserts("user_roles"), again.RunMeanwhileAsync);

        var first = await AssignAsync(host, admin, bob.UserId, role.Id, null);
        var second = await again.AnswerAsync();

        Assert.Equal(1, hook.Fired);
        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.NoContent), (first.StatusCode, second.StatusCode));
        Assert.Equal([role.Id], await host.RoleIdsAsync(bob.UserId, null));
    }

    // Rows an earlier version duplicated do no harm: they read as one role and go together.
    [Fact]
    public async Task Duplicated_rows_read_as_one_role_and_are_removed_together()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var role = await host.CreateRoleAsync(admin, "Badge");
        await AddRowsAsync(host, bob.UserId, role.Id, team.Id, 2);

        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(team.Id), owner.AccessToken));
        var taken = await host.SendAsync(HttpMethod.Put, AdminActions.MemberRoles(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([]), owner.AccessToken);

        Assert.Equal(["Badge"], listed.Single(member => member.UserId == bob.UserId).Roles);
        Assert.Equal(HttpStatusCode.NoContent, taken.StatusCode);
        Assert.Empty(await host.RoleIdsAsync(bob.UserId, team.Id));
    }

    [Fact]
    public async Task A_resource_grant_made_while_the_member_is_removed_does_not_outlive_the_membership()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook, IdentityAuthorizationMode.ResourcePermissions));
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var removal = new Rival(() => RemoveAsync(host, owner, team.Id, bob.UserId));
        hook.Arm(CommandHook.Inserts("resource_grants"), removal.RunMeanwhileAsync);

        var granted = await GrantAsync(host, admin, bob.UserId, team.Id);
        var removed = await removal.AnswerAsync();

        Assert.Equal(1, hook.Fired);
        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.NoContent), (granted.StatusCode, removed.StatusCode));
        Assert.Equal(0, await GrantsAsync(host, bob.UserId));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_resource_grant_made_twice_at_the_same_moment_is_written_once(bool inOrganization)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook, IdentityAuthorizationMode.ResourcePermissions));
        var (admin, _, bob, team) = await host.SetUpAppointedTeamAsync();
        Guid? scope = inOrganization ? team.Id : null;
        var again = new Rival(() => GrantAsync(host, admin, bob.UserId, scope));
        hook.Arm(CommandHook.Inserts("resource_grants"), again.RunMeanwhileAsync);

        var first = await GrantAsync(host, admin, bob.UserId, scope);
        var second = await again.AnswerAsync();

        Assert.Equal(1, hook.Fired);
        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.NoContent), (first.StatusCode, second.StatusCode));
        Assert.Equal(1, await GrantsAsync(host, bob.UserId));
    }

    // A grant an earlier version left behind must not come back with a new membership.
    [Fact]
    public async Task Adding_a_member_again_brings_back_neither_a_role_nor_a_grant_left_behind()
    {
        await using var host = await StartAsync(Settings(mode: IdentityAuthorizationMode.ResourcePermissions));
        var (admin, _, bob, team) = await host.SetUpAppointedTeamAsync();
        var role = await host.CreateRoleAsync(admin, "Badge");
        Assert.Equal(HttpStatusCode.NoContent, (await GrantAsync(host, admin, bob.UserId, team.Id)).StatusCode);
        await AddRowsAsync(host, bob.UserId, role.Id, team.Id, 1);
        await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().Where(member => member.UserId == bob.UserId).ExecuteDeleteAsync(TestContext.Current.CancellationToken));

        var added = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(bob.Email, []), admin.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        Assert.Empty(await host.RoleIdsAsync(bob.UserId, team.Id));
        Assert.Equal(0, await GrantsAsync(host, bob.UserId));
    }

    // The first save of the change fails with an error the execution strategy retries: the second attempt starts from the database again.
    [Fact]
    public async Task A_change_retried_after_a_transient_error_writes_the_role_once()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings
        {
            Identity = Settings().Identity,
            Services = services =>
            {
                hook.Register(services);
                services.ConfigureDbContext<TestDbContext>(options => options.UseSqlite(sqlite => sqlite.ExecutionStrategy(dependencies => new RetryOnTimeout(dependencies))));
            },
        });
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var role = await host.CreateRoleAsync(admin, "Badge");
        hook.Arm(CommandHook.Inserts("user_roles"), () => throw new TimeoutException("a transient error"));

        var changed = await host.SendAsync(HttpMethod.Put, AdminActions.MemberRoles(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([role.Id]), owner.AccessToken);

        Assert.Equal(1, hook.Fired);
        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);
        Assert.Equal([role.Id], await host.RoleIdsAsync(bob.UserId, team.Id));
    }

    // The caller is refused without a lock when it may not manage; one that loses the right just before the lock is refused under it.
    [Fact]
    public async Task A_manager_who_loses_the_right_before_the_change_starts_is_refused()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (_, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var ownerRole = await host.OwnerRoleIdAsync();

        async Task<HttpResponseMessage> AfterLosingTheRightAsync(Func<Task<HttpResponseMessage>> change)
        {
            await host.WithDbAsync(db => db.Set<LyraUserRole>().Where(row => row.UserId == owner.UserId).ExecuteDeleteAsync(TestContext.Current.CancellationToken));
            await AddRowsAsync(host, owner.UserId, ownerRole, team.Id, 1);
            hook.ArmBeforeTransaction(() => host.WithDbAsync(
                db => db.Set<LyraUserRole>().Where(row => row.UserId == owner.UserId).ExecuteDeleteAsync(TestContext.Current.CancellationToken)));
            return await change();
        }

        HttpResponseMessage[] refused =
        [
            await AfterLosingTheRightAsync(() => host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest("x@example.test", []), owner.AccessToken)),
            await AfterLosingTheRightAsync(() => host.SendAsync(HttpMethod.Put, AdminActions.MemberRoles(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([]), owner.AccessToken)),
            await AfterLosingTheRightAsync(() => RemoveAsync(host, owner, team.Id, bob.UserId)),
        ];

        Assert.Equal(3, hook.Fired);
        foreach (var answer in refused)
        {
            await AssertProblemAsync(answer, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        }
    }

    private static HostSettings Settings(CommandHook? hook = null, IdentityAuthorizationMode mode = IdentityAuthorizationMode.Roles) => new()
    {
        ConnectionPerContext = true,
        Services = hook?.Register,
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = mode;
        },
    };

    private static Task<HttpResponseMessage> AssignAsync(IdentityTestHost host, TestSession admin, Guid userId, Guid roleId, Guid? organizationId) =>
        host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(userId, roleId, organizationId), admin.AccessToken);

    private static Task<HttpResponseMessage> RemoveAsync(IdentityTestHost host, TestSession actor, Guid organizationId, Guid userId) =>
        host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(organizationId)}/{userId}", null, actor.AccessToken);

    private static Task<HttpResponseMessage> GrantAsync(IdentityTestHost host, TestSession admin, Guid userId, Guid? organizationId) =>
        host.SendAsync(
            HttpMethod.Post, IdentityRoutes.ResourcePermissions, new ResourcePermissionGrant(userId, "project", "p1", TestAppEndpoints.ProjectRead), admin.AccessToken, organization: organizationId);

    private static Task<int> GrantsAsync(IdentityTestHost host, Guid userId) =>
        host.WithDbAsync(db => db.Set<LyraResourceGrant>().CountAsync(grant => grant.UserId == userId, TestContext.Current.CancellationToken));

    private static Task<int> AddRowsAsync(IdentityTestHost host, Guid userId, Guid roleId, Guid organizationId, int count) =>
        host.WithDbAsync(db =>
        {
            db.Set<LyraUserRole>().AddRange(Enumerable.Range(0, count)
                .Select(_ => new LyraUserRole { Id = Guid.NewGuid(), UserId = userId, RoleId = roleId, OrganizationId = organizationId }));
            return db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });

    private sealed class RetryOnTimeout(ExecutionStrategyDependencies dependencies) : ExecutionStrategy(dependencies, maxRetryCount: 2, maxRetryDelay: TimeSpan.FromMilliseconds(10))
    {
        protected override bool ShouldRetryOn(Exception exception) => exception is TimeoutException;
    }
}
