using System.Net;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

public sealed class OrganizationManagementTests
{
    [Fact]
    public async Task Organization_endpoints_answer_feature_disabled_when_organizations_are_off()
    {
        await using var host = await StartAsync();
        var user = await host.SignInAsync("off@example.test");

        var response = await host.GetAsync(IdentityRoutes.Organizations, user.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
    }

    [Fact]
    public async Task The_creator_becomes_a_member_with_the_owner_role()
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("owner@example.test");

        var created = await host.CreateOrganizationAsync(owner, "Acme Été Corp");
        var mine = await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, owner.AccessToken));
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, owner.AccessToken));

        Assert.Equal("acme-ete-corp", created.Slug);
        var membership = Assert.Single(mine);
        Assert.Equal(created.Id, membership.OrganizationId);
        Assert.Equal(["Owner"], membership.Roles);
        var fromProfile = Assert.Single(me.Organizations);
        Assert.Equal((membership.OrganizationId, membership.Slug), (fromProfile.OrganizationId, fromProfile.Slug));
        Assert.Equal(membership.Roles, fromProfile.Roles);
    }

    [Fact]
    public async Task Two_organizations_with_the_same_name_get_distinct_slugs()
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("slugs@example.test");

        var first = await host.CreateOrganizationAsync(owner, "Same");
        var second = await host.CreateOrganizationAsync(owner, "Same");

        Assert.Equal("same", first.Slug);
        Assert.Equal("same-2", second.Slug);
    }

    [Fact]
    public async Task The_owner_adds_lists_and_removes_members_while_a_plain_member_cannot_manage()
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var carol = await host.SignInAsync("carol@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var members = AdminActions.Members(organization.Id);

        var added = await ReadAsync<OrganizationMemberSummary>(await host.PostAsync(members, new AddOrganizationMemberRequest("BOB@example.test", []), owner.AccessToken));
        var bobAdds = await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", []), bob.AccessToken);
        var bobLists = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, bob.AccessToken));
        var carolLists = await host.GetAsync(members, carol.AccessToken);
        var unknown = await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", []), owner.AccessToken);
        var removed = await host.SendAsync(HttpMethod.Delete, $"{members}/{bob.UserId}", null, owner.AccessToken);
        var bobAfter = await host.GetAsync(members, bob.AccessToken, organization.Id);

        Assert.Equal(bob.UserId, added.UserId);
        await AssertProblemAsync(bobAdds, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(["bob@example.test", "owner@example.test"], bobLists.Select(member => member.Email));
        await AssertProblemAsync(carolLists, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(unknown, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        await AssertProblemAsync(bobAfter, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task A_member_added_with_roles_holds_them_in_that_organization_only()
    {
        await using var host = await StartAsync(Roles());
        var admin = await host.SignInAdministratorAsync();
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);

        var added = await ReadAsync<OrganizationMemberSummary>(await host.PostAsync(
            AdminActions.Members(organization.Id), new AddOrganizationMemberRequest("bob@example.test", [reader.Id]), owner.AccessToken));

        Assert.Equal(["Reader"], added.Roles);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/app/org-projects", bob.AccessToken, organization.Id)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/org-projects", bob.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Only_administrators_create_organizations_when_creation_is_restricted()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.Organizations.Enabled = true;
                options.Organizations.AnyUserCanCreate = false;
            },
        });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("user@example.test");

        var refused = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Mine"), user.AccessToken);
        var accepted = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Official"), admin.AccessToken);

        await AssertProblemAsync(refused, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);
    }

    [Fact]
    public async Task The_owner_role_cannot_be_deleted()
    {
        await using var host = await StartAsync(Roles());
        var admin = await host.SignInAdministratorAsync();
        var owner = Assert.Single(await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken)));

        var response = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.Role.Replace("{roleId}", owner.Id.ToString(), StringComparison.Ordinal), null, admin.AccessToken);

        Assert.Equal([IdentityPermissions.ManageOrganization], owner.Permissions);
        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    private static HostSettings Roles() => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = IdentityAuthorizationMode.Roles;
        },
    };
}
