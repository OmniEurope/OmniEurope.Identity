using System.Net;
using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

/// <summary>Unknown organizations, malformed requests and the administrator and owner paths of the member management.</summary>
public sealed class OrganizationMemberEdgeTests
{
    [Theory]
    [InlineData("null")]
    [InlineData("""{"name":"   "}""")]
    public async Task Creating_an_organization_without_a_valid_name_is_refused_and_stores_nothing(string json)
    {
        await using var host = await StartAsync(RolesWithOrganizations());
        var owner = await host.SignInAsync("owner@example.test");

        var response = await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.Organizations, json, owner.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Empty(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, owner.AccessToken)));
    }

    [Fact]
    public async Task Every_member_route_answers_not_found_for_an_unknown_organization()
    {
        await using var host = await StartAsync(RolesWithOrganizations());
        var admin = await host.SignInAdministratorAsync();
        var bob = await host.SignInAsync("bob@example.test");
        var members = AdminActions.Members(Guid.NewGuid());

        var listed = await host.GetAsync(members, admin.AccessToken);
        var added = await host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, []), admin.AccessToken);
        var removed = await host.SendAsync(HttpMethod.Delete, $"{members}/{bob.UserId}", null, admin.AccessToken);

        await AssertProblemAsync(listed, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(added, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(removed, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<OmniOrganizationMember>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""{"email":"not-an-address","roleIds":[]}""")]
    [InlineData("""{"roleIds":[]}""")]
    public async Task Adding_a_member_without_a_valid_address_answers_not_found_and_adds_nobody(string json)
    {
        await using var host = await StartAsync(RolesWithOrganizations());
        var owner = await host.SignInAsync("owner@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");

        var response = await host.SendJsonAsync(HttpMethod.Post, AdminActions.Members(organization.Id), json, owner.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal([owner.UserId], await MemberIdsAsync(host, owner, organization.Id));
    }

    [Fact]
    public async Task A_member_added_without_a_role_list_joins_with_no_role()
    {
        await using var host = await StartAsync(RolesWithOrganizations());
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");

        var added = await ReadAsync<OrganizationMemberSummary>(
            await host.SendJsonAsync(HttpMethod.Post, AdminActions.Members(organization.Id), """{"email":"bob@example.test"}""", owner.AccessToken));

        Assert.Equal((bob.UserId, 0), (added.UserId, added.Roles.Count));
        Assert.Contains(bob.UserId, await MemberIdsAsync(host, owner, organization.Id));
    }

    [Fact]
    public async Task Removing_someone_who_is_not_a_member_answers_not_found()
    {
        await using var host = await StartAsync(RolesWithOrganizations());
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");

        var response = await host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(organization.Id)}/{bob.UserId}", null, owner.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal([owner.UserId], await MemberIdsAsync(host, owner, organization.Id));
    }

    [Fact]
    public async Task An_administrator_outside_the_organization_hands_out_any_role_including_owner()
    {
        await using var host = await StartAsync(RolesWithOrganizations());
        var admin = await host.SignInAdministratorAsync();
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var auditor = await host.CreateRoleAsync(admin, "Auditor", TestAppEndpoints.ReportRead);
        var ownerRole = (await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken))).Single(role => role.Name == "Owner");

        var added = await ReadAsync<OrganizationMemberSummary>(await host.PostAsync(
            AdminActions.Members(organization.Id), new AddOrganizationMemberRequest(bob.Email, [auditor.Id, ownerRole.Id]), admin.AccessToken));

        Assert.Equal(["Auditor", "Owner"], added.Roles.Order(StringComparer.Ordinal));
        Assert.DoesNotContain(admin.UserId, await MemberIdsAsync(host, owner, organization.Id));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/app/reports", bob.AccessToken, organization.Id)).StatusCode);
    }

    [Fact]
    public async Task The_last_owner_may_save_its_own_roles_when_it_keeps_the_owner_role()
    {
        await using var host = await StartAsync(RolesWithOrganizations());
        var admin = await host.SignInAdministratorAsync();
        var owner = await host.SignInAsync("owner@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var ownerRole = (await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken))).Single(role => role.Name == "Owner");

        var saved = await ReadAsync<OrganizationMemberSummary>(await host.PostAsync(
            AdminActions.Members(organization.Id), new AddOrganizationMemberRequest(owner.Email, [ownerRole.Id]), owner.AccessToken));

        Assert.Equal(["Owner"], saved.Roles);
        var membership = Assert.Single(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, owner.AccessToken)));
        Assert.Equal(["Owner"], membership.Roles);
    }

    private static async Task<List<Guid>> MemberIdsAsync(IdentityTestHost host, TestSession member, Guid organizationId) =>
        [.. (await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(organizationId), member.AccessToken))).Select(summary => summary.UserId)];

    private static HostSettings RolesWithOrganizations() => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = IdentityAuthorizationMode.Roles;
        },
    };
}
