using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Creating an organization is kept to administrators and to the users an administrator made organization creators: whoever creates
/// one manages it, can add any account to it by its address, then reads the member listing. Ordinary users are refused in every
/// authorization mode, None included, where every user otherwise holds every permission.
/// </summary>
public sealed class OrganizationCreatorTests
{
    private const string CreatorRoute = "/app/organization-creator";

    [Theory]
    [InlineData(IdentityAuthorizationMode.None)]
    [InlineData(IdentityAuthorizationMode.Roles)]
    [InlineData(IdentityAuthorizationMode.ResourcePermissions)]
    public async Task An_ordinary_user_cannot_create_an_organization_in_any_mode(IdentityAuthorizationMode mode)
    {
        await using var host = await StartAsync(Organizations(mode));
        var user = await host.SignInAsync("user@example.test");

        var refused = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Mine"), user.AccessToken);
        var profile = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, user.AccessToken));

        await AssertProblemAsync(refused, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraOrganization>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.False(profile.CanCreateOrganizations);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync(CreatorRoute, user.AccessToken)).StatusCode);
    }

    [Theory]
    [InlineData(IdentityAuthorizationMode.None)]
    [InlineData(IdentityAuthorizationMode.Roles)]
    [InlineData(IdentityAuthorizationMode.ResourcePermissions)]
    public async Task An_administrator_and_an_organization_creator_create_organizations(IdentityAuthorizationMode mode)
    {
        await using var host = await StartAsync(Organizations(mode));
        var (admin, carol) = (await host.SignInAdministratorAsync(), await host.SignInAsync("carol@example.test"));
        await host.AssignAsync(admin, carol.UserId, (await CreatorRoleAsync(host, admin)).Id);

        var byAdmin = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Official"), admin.AccessToken);
        var byCreator = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Carol's"), carol.AccessToken);

        Assert.Equal(HttpStatusCode.Created, byAdmin.StatusCode);
        Assert.Equal(HttpStatusCode.Created, byCreator.StatusCode);
        Assert.Equal(["Owner"], Assert.Single(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, carol.AccessToken))).Roles);
        Assert.True((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, admin.AccessToken))).CanCreateOrganizations);
        Assert.True((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, carol.AccessToken))).CanCreateOrganizations);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(CreatorRoute, admin.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(CreatorRoute, carol.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task An_administrator_grants_and_revokes_the_creator_role_and_nobody_else_can()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles));
        var (admin, carol) = await host.SignInAdministratorAndBobAsync();
        var creator = await CreatorRoleAsync(host, admin);
        var assignment = new AssignRoleRequest(carol.UserId, creator.Id, null);

        var selfGrant = await host.PostAsync(IdentityRoutes.RoleAssignments, assignment, carol.AccessToken);
        var before = await CreateAsync(host, carol, "Before");
        var granted = await host.PostAsync(IdentityRoutes.RoleAssignments, assignment, admin.AccessToken);
        var during = await CreateAsync(host, carol, "During");
        var revoked = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, assignment, admin.AccessToken);
        var after = await CreateAsync(host, carol, "After");

        await AssertProblemAsync(selfGrant, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(before, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.NoContent, granted.StatusCode);
        Assert.Equal(HttpStatusCode.Created, during.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, revoked.StatusCode);
        await AssertProblemAsync(after, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.False((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, carol.AccessToken))).CanCreateOrganizations);
    }

    [Fact]
    public async Task The_creator_role_is_created_at_startup_with_the_creation_permission_alone()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles));
        var admin = await host.SignInAdministratorAsync();

        var roles = await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken));
        var permissions = await ReadAsync<List<string>>(await host.GetAsync(IdentityRoutes.Permissions, admin.AccessToken));

        Assert.Equal(["OrganizationCreator", "Owner"], roles.Select(role => role.Name));
        Assert.Equal([IdentityPermissions.CreateOrganization], roles[0].Permissions);
        Assert.Contains(IdentityPermissions.CreateOrganization, permissions);
    }

    [Fact]
    public async Task The_creator_role_given_inside_an_organization_does_not_let_its_holder_create_one()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        await host.AssignAsync(admin, bob.UserId, (await CreatorRoleAsync(host, admin)).Id, team.Id);

        var refused = await CreateAsync(host, bob, "Mine");

        await AssertProblemAsync(refused, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.False((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, bob.AccessToken))).CanCreateOrganizations);
    }

    [Fact]
    public async Task An_owner_cannot_hand_the_creator_role_to_a_member()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var creator = await CreatorRoleAsync(host, admin);

        var refused = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(bob.Email, [creator.Id]), owner.AccessToken);

        await AssertProblemAsync(refused, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await CreateAsync(host, bob, "Mine"), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task A_disabled_organization_creator_cannot_create_an_organization()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles));
        var (admin, carol) = await host.SignInAdministratorAndBobAsync();
        await host.AssignAsync(admin, carol.UserId, (await CreatorRoleAsync(host, admin)).Id);
        await host.WithDbAsync(async db =>
        {
            var user = await db.Set<LyraUser>().SingleAsync(candidate => candidate.Id == carol.UserId, TestContext.Current.CancellationToken);
            user.IsDisabled = true;
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });

        Assert.False(await host.WithServiceAsync<OrganizationRights, bool>(rights => rights.CanCreateAsync(carol.UserId, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_role_already_using_the_creator_name_is_kept_as_it_is_and_the_startup_warns_when_it_grants_nothing()
    {
        var logs = new CapturingLoggerProvider();
        var existing = Guid.NewGuid();
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.Organizations.Enabled = true;
                options.AuthorizationMode = IdentityAuthorizationMode.Roles;
            },
            Services = services => services.AddSingleton<ILoggerProvider>(logs),
            Seed = db =>
            {
                db.Set<LyraRole>().Add(new LyraRole { Id = existing, Name = "OrganizationCreator", CreatedAt = DateTime.UtcNow });
                return db.SaveChangesAsync(TestContext.Current.CancellationToken);
            },
        });
        var (admin, carol) = await host.SignInAdministratorAndBobAsync();
        await host.AssignAsync(admin, carol.UserId, existing);

        var refused = await CreateAsync(host, carol, "Mine");

        Assert.Equal(existing, (await CreatorRoleAsync(host, admin)).Id);
        await AssertProblemAsync(refused, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning
            && entry.Message.Contains("OrganizationCreator", StringComparison.Ordinal)
            && entry.Message.Contains(IdentityPermissions.CreateOrganization, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_configured_creator_role_name_is_the_one_created()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles, options => options.Organizations.CreatorRoleName = "Founders"));
        var admin = await host.SignInAdministratorAsync();

        var roles = await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken));

        Assert.Equal([IdentityPermissions.CreateOrganization], roles.Single(role => role.Name == "Founders").Permissions);
        Assert.DoesNotContain(roles, role => role.Name == "OrganizationCreator");
    }

    [Fact]
    public async Task Without_organizations_no_creator_role_is_created()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var admin = await host.SignInAdministratorAsync();

        Assert.Empty(await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken)));
        Assert.False((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, admin.AccessToken))).CanCreateOrganizations);
    }

    /// <summary>
    /// D19-ID4, what is left after the change: whoever manages an organization still learns, by adding an address and reading the member
    /// listing, whether that address has an account. The add route itself answers the same in both cases; an ordinary user has no way to
    /// become such a manager on its own any more (no organization of its own, no creator role, no manage right handed out by itself).
    /// </summary>
    [Fact]
    public async Task An_ordinary_user_has_no_route_left_to_probe_addresses()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.None));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.SignInAsync("carol@example.test");
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var members = AdminActions.Members(team.Id);

        // Bob is a plain member of the team, Mallory of nothing; neither may add, whether or not the address has an account.
        var mallory = await host.SignInAsync("mallory@example.test");
        string[] bobAnswers =
        [
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", []), bob.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", []), bob.AccessToken)),
        ];
        string[] malloryAnswers =
        [
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", []), mallory.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", []), mallory.AccessToken)),
            await AnswerAsync(await host.GetAsync(members, mallory.AccessToken)),
        ];
        var malloryCreates = await CreateAsync(host, mallory, "Probe");
        var bobCreates = await CreateAsync(host, bob, "Probe");

        Assert.StartsWith("403 ", Assert.Single(bobAnswers.Distinct(StringComparer.Ordinal)), StringComparison.Ordinal);
        Assert.StartsWith("403 ", Assert.Single(malloryAnswers.Distinct(StringComparer.Ordinal)), StringComparison.Ordinal);
        await AssertProblemAsync(malloryCreates, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(bobCreates, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, admin.AccessToken));
        Assert.Equal(["bob@example.test", "owner@example.test"], listed.Select(member => member.Email));
    }

    private static Task<HttpResponseMessage> CreateAsync(IdentityTestHost host, TestSession user, string name) =>
        host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest(name), user.AccessToken);

    private static async Task<RoleSummary> CreatorRoleAsync(IdentityTestHost host, TestSession admin) =>
        (await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken))).Single(role => role.Name == "OrganizationCreator");

    private static async Task<string> AnswerAsync(HttpResponseMessage response) =>
        $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";

    private static HostSettings Organizations(IdentityAuthorizationMode mode, Action<LyraIdentityOptions>? more = null) => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = mode;
            more?.Invoke(options);
        },
        Map = app => app.MapGet(CreatorRoute, () => Results.Ok()).RequireAuthorization(LyraIdentityDefaults.OrganizationCreatorPolicy),
    };
}
