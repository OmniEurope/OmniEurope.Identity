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
        var (admin, owner, _, team) = await host.SetUpAppointedTeamAsync();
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

    [Theory]
    [InlineData(IdentityAuthorizationMode.None)]
    [InlineData(IdentityAuthorizationMode.Roles)]
    [InlineData(IdentityAuthorizationMode.ResourcePermissions)]
    public async Task Adding_the_address_of_a_member_is_refused_and_changes_nothing_whoever_adds_it(IdentityAuthorizationMode mode)
    {
        await using var host = await StartAsync(Organizations(mode));
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        var other = await host.CreateRoleAsync(admin, "Other", IdentityPermissions.ManageOrganization);
        var ownerRole = await host.OwnerRoleIdAsync();
        await host.AssignAsync(admin, bob.UserId, manager.Id, team.Id);
        var assignment = await AssignmentIdAsync(host, team.Id, bob.UserId, manager.Id);
        var members = AdminActions.Members(team.Id);

        // The owner is no organization creator yet: the same refusal as for every address, before the address is read.
        await AssertProblemAsync(
            await host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, []), owner.AccessToken), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await host.MakeOrganizationCreatorAsync(owner.UserId);

        foreach (var caller in new[] { admin, owner })
        {
            foreach (var roleIds in new Guid[][] { [], [manager.Id], [other.Id, ownerRole] })
            {
                foreach (var address in new[] { bob.Email, "BOB@example.test", owner.Email })
                {
                    await AssertProblemAsync(
                        await host.PostAsync(members, new AddOrganizationMemberRequest(address, roleIds), caller.AccessToken),
                        HttpStatusCode.Conflict,
                        IdentityErrorCodes.AlreadyMember);
                }
            }
        }

        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, admin.AccessToken));
        Assert.Equal(
            [("admin@example.test", "Owner"), ("bob@example.test", "Manager"), ("owner@example.test", "Owner")],
            listed.Select(member => (member.Email, string.Join(',', member.Roles))));
        Assert.Equal(assignment, await AssignmentIdAsync(host, team.Id, bob.UserId, manager.Id));
    }

    [Fact]
    public async Task Two_simultaneous_additions_of_one_address_add_it_once_with_the_roles_of_the_one_that_succeeds()
    {
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Identity = Roles().Identity });
        var admin = await host.SignInAdministratorAsync();
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);

        // Several rounds, each on a new organization: one round may serialize by chance, many rounds do not.
        for (var round = 0; round < 12; round++)
        {
            var team = await host.CreateOrganizationAsync(owner, $"Team {round}");
            var members = AdminActions.Members(team.Id);

            var answers = await Task.WhenAll(
                Task.Run(() => host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, [manager.Id]), owner.AccessToken)),
                Task.Run(() => host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, []), admin.AccessToken)));

            Assert.Equal([HttpStatusCode.NoContent, HttpStatusCode.Conflict], answers.Select(answer => answer.StatusCode).Order());
            await AssertProblemAsync(answers.Single(answer => !answer.IsSuccessStatusCode), HttpStatusCode.Conflict, IdentityErrorCodes.AlreadyMember);
            Assert.Equal(answers[0].IsSuccessStatusCode ? ["Manager"] : [], await RolesOfMemberAsync(host, owner, team.Id, bob.UserId));
        }
    }

    [Fact]
    public async Task An_owner_who_is_not_a_creator_changes_the_roles_of_its_members_by_identifier()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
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
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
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
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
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

    [Theory]
    [InlineData(IdentityAuthorizationMode.None)]
    [InlineData(IdentityAuthorizationMode.Roles)]
    [InlineData(IdentityAuthorizationMode.ResourcePermissions)]
    public async Task A_change_that_takes_away_a_role_the_caller_may_not_assign_is_refused_and_changes_nothing(IdentityAuthorizationMode mode)
    {
        await using var host = await StartAsync(Organizations(mode));
        var (_, owner, bob, team, _, manager) = await AppointedTeamWhereBobReadsAsync(host);

        // Emptying the roles, and swapping the held role for one the owner may hand out, both take "Reader" away.
        foreach (var roleIds in new Guid[][] { [], [manager.Id] })
        {
            await AssertProblemAsync(
                await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest(roleIds), owner.AccessToken),
                HttpStatusCode.Forbidden,
                IdentityErrorCodes.Forbidden);
        }

        Assert.Equal(["Reader"], await RolesOfMemberAsync(host, owner, team.Id, bob.UserId));
    }

    [Fact]
    public async Task A_held_role_the_caller_may_not_assign_is_kept_as_it_is_when_the_request_keeps_it()
    {
        await using var host = await StartAsync(Roles());
        var (_, owner, bob, team, reader, manager) = await AppointedTeamWhereBobReadsAsync(host);
        var assignment = await AssignmentIdAsync(host, team.Id, bob.UserId, reader.Id);

        var given = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([reader.Id, manager.Id]), owner.AccessToken);
        var afterGiven = await RolesOfMemberAsync(host, owner, team.Id, bob.UserId);
        var taken = await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([reader.Id]), owner.AccessToken);
        var afterTaken = await RolesOfMemberAsync(host, owner, team.Id, bob.UserId);

        Assert.Equal(HttpStatusCode.NoContent, given.StatusCode);
        Assert.Equal(["Manager", "Reader"], afterGiven);
        Assert.Equal(HttpStatusCode.NoContent, taken.StatusCode);
        Assert.Equal(["Reader"], afterTaken);
        Assert.Equal(assignment, await AssignmentIdAsync(host, team.Id, bob.UserId, reader.Id));
    }

    [Fact]
    public async Task A_role_the_caller_may_not_assign_gets_the_same_refusal_for_every_address()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        await host.MakeOrganizationCreatorAsync(owner.UserId);
        await host.SignInAsync("carol@example.test");
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        var members = AdminActions.Members(team.Id);
        var dave = await host.SignInAsync("dave@example.test");
        await host.AddMemberAsync(admin, team.Id, dave.Email, reader.Id);

        // A member who holds the role, a member who does not, an account outside the organization and an address no account uses.
        string[] answers =
        [
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest(dave.Email, [reader.Id]), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, [reader.Id]), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", [reader.Id]), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", [reader.Id]), owner.AccessToken)),
        ];

        Assert.StartsWith("403 ", Assert.Single(answers.Distinct(StringComparer.Ordinal)), StringComparison.Ordinal);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, owner.AccessToken));
        Assert.Equal(["admin@example.test", "bob@example.test", "dave@example.test", "owner@example.test"], listed.Select(member => member.Email));
        Assert.Empty(await RolesOfMemberAsync(host, owner, team.Id, bob.UserId));
    }

    [Fact]
    public async Task An_administrator_gives_and_takes_every_role()
    {
        await using var host = await StartAsync(Roles());
        var (admin, _, bob, team) = await host.SetUpAppointedTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        var reporter = await host.CreateRoleAsync(admin, "Reporter", TestAppEndpoints.ReportRead);
        var route = RolesOf(team.Id, bob.UserId);

        Assert.Equal(HttpStatusCode.NoContent, (await host.SendAsync(HttpMethod.Put, route, new SetOrganizationMemberRolesRequest([reader.Id]), admin.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await host.SendAsync(HttpMethod.Put, route, new SetOrganizationMemberRolesRequest([reporter.Id]), admin.AccessToken)).StatusCode);
        Assert.Equal(["Reporter"], await RolesOfMemberAsync(host, admin, team.Id, bob.UserId));
        Assert.Equal(HttpStatusCode.NoContent, (await host.SendAsync(HttpMethod.Put, route, new SetOrganizationMemberRolesRequest([]), admin.AccessToken)).StatusCode);
        Assert.Empty(await RolesOfMemberAsync(host, admin, team.Id, bob.UserId));
    }

    [Fact]
    public async Task The_last_owner_keeps_its_owner_role_whoever_changes_its_roles_by_identifier()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var ownerRole = await host.OwnerRoleIdAsync();
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);

        // The administrator owns the organization it created: once it left, the appointed owner is the only one.
        var left = await host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(team.Id)}/{admin.UserId}", null, admin.AccessToken);
        Assert.Equal(HttpStatusCode.NoContent, left.StatusCode);

        foreach (var actor in new[] { owner, admin })
        {
            foreach (var roleIds in new Guid[][] { [], [manager.Id] })
            {
                await AssertProblemAsync(
                    await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, owner.UserId), new SetOrganizationMemberRolesRequest(roleIds), actor.AccessToken),
                    HttpStatusCode.Conflict,
                    IdentityErrorCodes.LastOwner);
            }
        }

        Assert.Equal(["Owner"], await RolesOfMemberAsync(host, admin, team.Id, owner.UserId));

        // With a second owner the first one may step down; the second is then the last.
        Assert.Equal(HttpStatusCode.NoContent, (await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([ownerRole]), owner.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, owner.UserId), new SetOrganizationMemberRolesRequest([]), owner.AccessToken)).StatusCode);
        await AssertProblemAsync(
            await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([]), bob.AccessToken),
            HttpStatusCode.Conflict,
            IdentityErrorCodes.LastOwner);
        Assert.Equal(["Owner"], await RolesOfMemberAsync(host, admin, team.Id, bob.UserId));
    }

    [Fact]
    public async Task The_listed_roles_are_those_the_caller_may_assign_and_by_name_only_the_others_the_members_hold_there()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        await host.CreateRoleAsync(admin, "Reporter", TestAppEndpoints.ReportRead);
        var elsewhere = await host.CreateRoleAsync(admin, "Elsewhere", TestAppEndpoints.ReportRead);
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        var other = await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Other"), admin.AccessToken));
        await host.AddMemberAsync(admin, other.Id, bob.Email, elsewhere.Id);
        await host.AssignAsync(admin, bob.UserId, elsewhere.Id);
        await host.AssignAsync(admin, owner.UserId, reader.Id);
        var route = IdentityRoutes.OrganizationRoles.Replace("{organizationId}", team.Id.ToString(), StringComparison.Ordinal);
        var asMember = await host.GetAsync(route, bob.AccessToken);
        var beforeReader = await ReadAsync<List<OrganizationRoleSummary>>(await host.GetAsync(route, owner.AccessToken));
        await host.SendAsync(HttpMethod.Put, RolesOf(team.Id, bob.UserId), new SetOrganizationMemberRolesRequest([manager.Id, reader.Id]), admin.AccessToken);

        var forAdmin = await ReadAsync<List<OrganizationRoleSummary>>(await host.GetAsync(route, admin.AccessToken));
        var forOwner = await ReadAsync<List<OrganizationRoleSummary>>(await host.GetAsync(route, owner.AccessToken));
        var forManager = await ReadAsync<List<OrganizationRoleSummary>>(await host.GetAsync(route, bob.AccessToken));

        await AssertProblemAsync(asMember, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        // A role held in another organization or application-wide only is never listed to an owner.
        Assert.Equal([("Manager", true), ("Owner", true)], beforeReader.Select(role => (role.Name, role.Assignable)));
        Assert.Equal(["Elsewhere", "Manager", "OrganizationCreator", "Owner", "Reader", "Reporter"], forAdmin.Select(role => role.Name));
        Assert.All(forAdmin, role => Assert.True(role.Assignable));
        Assert.Equal([TestAppEndpoints.ProjectRead], forAdmin.Single(role => role.Name == "Reader").Permissions);
        Assert.Equal([("Manager", true), ("Owner", true), ("Reader", false)], forOwner.Select(role => (role.Name, role.Assignable)));
        Assert.Equal([IdentityPermissions.ManageOrganization], forOwner.Single(role => role.Name == "Owner").Permissions);
        var held = forOwner.Single(role => role.Name == "Reader");
        Assert.Equal(reader.Id, held.Id);
        Assert.Null(held.Permissions);

        // Bob holds "Reader" there, so he may assign it, but never "Owner", which he only sees because a member holds it.
        Assert.Equal([("Manager", true), ("Owner", false), ("Reader", true)], forManager.Select(role => (role.Name, role.Assignable)));
        Assert.Null(forManager.Single(role => role.Name == "Owner").Permissions);
    }

    private static async Task GiveOwnerRolePermissionsAsync(IdentityTestHost host, TestSession admin, params string[] permissions)
    {
        var ownerRoleId = await host.OwnerRoleIdAsync();
        var route = IdentityRoutes.Role.Replace("{roleId}", ownerRoleId.ToString(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest("Owner", permissions), admin.AccessToken)).StatusCode);
    }

    // The appointed team, where bob holds the "Reader" role and a "Manager" role exists that nobody was given yet.
    private static async Task<(TestSession Admin, TestSession Owner, TestSession Bob, OrganizationSummary Team, RoleSummary Reader, RoleSummary Manager)>
        AppointedTeamWhereBobReadsAsync(IdentityTestHost host)
    {
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        await host.AssignAsync(admin, bob.UserId, reader.Id, team.Id);
        return (admin, owner, bob, team, reader, manager);
    }

    private static async Task<IReadOnlyList<string>> RolesOfMemberAsync(IdentityTestHost host, TestSession reader, Guid organizationId, Guid userId) =>
        (await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(organizationId), reader.AccessToken)))
            .Single(member => member.UserId == userId).Roles;

    private static string RolesOf(Guid organizationId, Guid userId) =>
        IdentityRoutes.OrganizationMemberRoles.Replace("{organizationId}", organizationId.ToString(), StringComparison.Ordinal)
            .Replace("{userId}", userId.ToString(), StringComparison.Ordinal);

    private static async Task<string> AnswerAsync(HttpResponseMessage response) =>
        $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";

    private static Task<Guid> AssignmentIdAsync(IdentityTestHost host, Guid organizationId, Guid userId, Guid roleId) =>
        host.WithDbAsync(db => db.Set<LyraUserRole>().AsNoTracking()
            .Where(assignment => assignment.OrganizationId == organizationId && assignment.UserId == userId && assignment.RoleId == roleId)
            .Select(assignment => assignment.Id).SingleAsync(TestContext.Current.CancellationToken));

    private static HostSettings Roles() => Organizations(IdentityAuthorizationMode.Roles);

    private static HostSettings Organizations(IdentityAuthorizationMode mode) => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = mode;
        },
    };
}
