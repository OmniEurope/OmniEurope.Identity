namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Adding a member by its address is kept to administrators and organization creators, since the member listing then tells whether the
/// address has an account. Every other manager (an owner an administrator appointed, or the owner of an organization created before
/// creation was restricted) changes the roles of the members it already sees, by their identifier, inside its own organization only.
/// </summary>
public sealed class OrganizationMemberRolesTests
{
    [Fact]
    public async Task An_owner_who_is_not_an_organization_creator_gets_the_same_refusal_for_every_address()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, _, team) = await AppointedTeamAsync(host);
        await host.SignInAsync("carol@example.test");
        var members = AdminActions.Members(team.Id);

        string[] answers =
        [
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", []), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", []), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("not an address", []), owner.AccessToken)),
        ];

        var answer = Assert.Single(answers.Distinct(StringComparer.Ordinal));
        Assert.StartsWith("403 ", answer, StringComparison.Ordinal);
        Assert.Contains(IdentityErrorCodes.Forbidden, answer, StringComparison.Ordinal);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, admin.AccessToken));
        Assert.DoesNotContain(listed, member => member.Email == "carol@example.test");
    }

    [Fact]
    public async Task An_organization_creator_and_an_administrator_add_members_by_address()
    {
        await using var host = await StartAsync(Roles());
        var (admin, creator, bob, team) = await host.SetUpTeamAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var members = AdminActions.Members(team.Id);

        var byCreator = await host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, []), creator.AccessToken);
        var byAdmin = await host.PostAsync(members, new AddOrganizationMemberRequest(carol.Email, []), admin.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, byCreator.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, byAdmin.StatusCode);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, creator.AccessToken));
        Assert.Equal(["bob@example.test", "carol@example.test", "owner@example.test"], listed.Select(member => member.Email));
    }

    [Fact]
    public async Task An_organization_creator_who_does_not_manage_the_organization_cannot_add_to_it()
    {
        await using var host = await StartAsync(Roles());
        var (_, _, bob, team) = await host.SetUpTeamAsync();
        await host.MakeOrganizationCreatorAsync(bob.UserId);

        var refused = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest("owner@example.test", []), bob.AccessToken);

        await AssertProblemAsync(refused, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task An_owner_who_is_not_a_creator_changes_the_roles_of_its_members_by_identifier()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await AppointedTeamAsync(host);
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        await GiveOwnerRolePermissionsAsync(host, admin, IdentityPermissions.ManageOrganization, TestAppEndpoints.ProjectRead);

        var given = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([reader.Id]), owner.AccessToken);
        var afterGiven = await RolesOfMemberAsync(host, owner, team.Id, bob.UserId);
        var readsWhileGiven = await host.GetAsync("/app/org-projects", bob.AccessToken, team.Id);
        var taken = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([]), owner.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, given.StatusCode);
        Assert.Equal(["Reader"], afterGiven);
        Assert.Equal(HttpStatusCode.NoContent, taken.StatusCode);
        Assert.Equal(HttpStatusCode.OK, readsWhileGiven.StatusCode);
        Assert.Empty(await RolesOfMemberAsync(host, owner, team.Id, bob.UserId));
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/org-projects", bob.AccessToken, team.Id)).StatusCode);
    }

    [Fact]
    public async Task A_role_change_is_refused_across_organizations()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await AppointedTeamAsync(host);
        var other = await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Other"), admin.AccessToken));
        var dave = await host.SignInAsync("dave@example.test");
        await host.AddMemberAsync(admin, other.Id, dave.Email);
        var ownerRole = await host.OwnerRoleIdAsync();

        // Dave belongs to the other organization only: through the owner's own organization he is no member, and the owner does not
        // manage the other one.
        var throughOwnTeam = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, dave.UserId), new SetOrganizationMemberRolesRequest([]), owner.AccessToken);
        var unknownUser = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, Guid.NewGuid()), new SetOrganizationMemberRolesRequest([]), owner.AccessToken);
        var throughOther = await host.SendAsync(HttpMethod.Put, RolesOf(other.Id, dave.UserId), new SetOrganizationMemberRolesRequest([ownerRole]), owner.AccessToken);
        var bobThroughOther = await host.SendAsync(HttpMethod.Put, RolesOf(other.Id, bob.UserId), new SetOrganizationMemberRolesRequest([]), owner.AccessToken);

        Assert.Equal(await AnswerAsync(throughOwnTeam), await AnswerAsync(unknownUser));
        await AssertProblemAsync(throughOwnTeam, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(throughOther, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(bobThroughOther, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Empty(await RolesOfMemberAsync(host, admin, other.Id, dave.UserId));
    }

    [Fact]
    public async Task A_role_change_by_a_plain_member_or_with_bad_roles_is_refused()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await AppointedTeamAsync(host);
        var outsider = await host.SignInAsync("outsider@example.test");
        var beyond = await host.CreateRoleAsync(admin, "Beyond", TestAppEndpoints.ReportRead);
        var route = RolesOf(team.Id, owner.UserId);

        var byMember = await host.SendAsync(HttpMethod.Put, route, new SetOrganizationMemberRolesRequest([]), bob.AccessToken);
        var byOutsider = await host.SendAsync(HttpMethod.Put, route, new SetOrganizationMemberRolesRequest([]), outsider.AccessToken);
        var unknownRole = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([Guid.NewGuid()]), owner.AccessToken);
        var tooMany = await host.SendAsync(
            HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([.. Enumerable.Range(0, 51).Select(_ => Guid.NewGuid())]), owner.AccessToken);
        var exceeding = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([beyond.Id]), owner.AccessToken);
        var noBody = await host.SendJsonAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), "null", owner.AccessToken);
        var noRoles = await host.SendJsonAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), "{}", owner.AccessToken);
        var unknownOrganization = await host.SendAsync(HttpMethod.Put, RolesOf(Guid.NewGuid(), bob.UserId), new SetOrganizationMemberRolesRequest([]), owner.AccessToken);

        await AssertProblemAsync(byMember, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(byOutsider, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(unknownRole, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(tooMany, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(exceeding, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(noBody, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(noRoles, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(unknownOrganization, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal(["Owner"], await RolesOfMemberAsync(host, owner, team.Id, owner.UserId));
    }

    [Fact]
    public async Task The_assignable_roles_are_those_the_caller_may_hand_out_there()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await AppointedTeamAsync(host);
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        await host.CreateRoleAsync(admin, "Reporter", TestAppEndpoints.ReportRead);
        var route = IdentityRoutes.OrganizationRoles.Replace("{organizationId}", team.Id.ToString(), StringComparison.Ordinal);
        var asMember = await host.GetAsync(route, bob.AccessToken);
        await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([manager.Id]), owner.AccessToken);

        var forAdmin = await ReadAsync<List<RoleSummary>>(await host.GetAsync(route, admin.AccessToken));
        var forOwner = await ReadAsync<List<RoleSummary>>(await host.GetAsync(route, owner.AccessToken));
        var forManager = await ReadAsync<List<RoleSummary>>(await host.GetAsync(route, bob.AccessToken));

        await AssertProblemAsync(asMember, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(["Manager", "OrganizationCreator", "Owner", "Reporter"], forAdmin.Select(role => role.Name));
        Assert.Equal(["Manager", "Owner"], forOwner.Select(role => role.Name));
        Assert.Equal([IdentityPermissions.ManageOrganization], forOwner.Single(role => role.Name == "Owner").Permissions);
        Assert.Equal(["Manager"], forManager.Select(role => role.Name));
    }

    // An organization an administrator created and handed to an owner who is no organization creator, with bob as a plain member: the
    // case of every owner an administrator appoints, and of every organization created before creation was restricted.
    private static async Task<(TestSession Admin, TestSession Owner, TestSession Bob, OrganizationSummary Team)> AppointedTeamAsync(IdentityTestHost host)
    {
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var owner = await host.SignInAsync("owner@example.test");
        var team = await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Team"), admin.AccessToken));
        await host.AddMemberAsync(admin, team.Id, owner.Email, await host.OwnerRoleIdAsync());
        await host.AddMemberAsync(admin, team.Id, bob.Email);
        return (admin, owner, bob, team);
    }

    private static async Task GiveOwnerRolePermissionsAsync(IdentityTestHost host, TestSession admin, params string[] permissions)
    {
        var ownerRoleId = await host.OwnerRoleIdAsync();
        var route = IdentityRoutes.Role.Replace("{roleId}", ownerRoleId.ToString(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest("Owner", permissions), admin.AccessToken)).StatusCode);
    }

    private static async Task<IReadOnlyList<string>> RolesOfMemberAsync(IdentityTestHost host, TestSession reader, Guid organizationId, Guid userId) =>
        (await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(organizationId), reader.AccessToken)))
            .Single(member => member.UserId == userId).Roles;

    private static string RolesOf(Guid organizationId, Guid userId) =>
        IdentityRoutes.OrganizationMemberRoles.Replace("{organizationId}", organizationId.ToString(), StringComparison.Ordinal)
            .Replace("{userId}", userId.ToString(), StringComparison.Ordinal);

    private static async Task<string> AnswerAsync(HttpResponseMessage response) =>
        $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";

    private static HostSettings Roles() => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = IdentityAuthorizationMode.Roles;
        },
    };
}
