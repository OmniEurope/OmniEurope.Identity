using Bunit;
using AngleSharp.Dom;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class OrganizationsPageTests : BunitContext
{
    private static readonly OrganizationMembership Acme = new(Guid.NewGuid(), "Acme", "acme", ["owner"]) { Manages = true };
    private static readonly RoleSummary ManagerRole = new(Guid.NewGuid(), "manager", ["identity.organization.manage"]);
    private static readonly RoleSummary OwnerRole = new(Guid.NewGuid(), "owner", ["identity.organization.manage"]);
    private static readonly RoleSummary ReaderRole = new(Guid.NewGuid(), "reader", ["project.read"]);
    private static readonly RoleSummary[] AllRoles = [ManagerRole, OwnerRole, ReaderRole];
    private static readonly OrganizationMembership Globex = new(Guid.NewGuid(), "Globex", "globex", ["reader", "writer"]);
    private static readonly OrganizationMemberSummary Ada = new(Guid.NewGuid(), "ada@example.test", "Ada", ["owner"]);
    private static readonly OrganizationMemberSummary Bob = new(Guid.NewGuid(), "bob@example.test", "Bob", []);

    private readonly List<OrganizationMembership> _mine = [Acme, Globex];
    private readonly List<OrganizationMemberSummary> _members = [Ada];

    // What the signed-in user, an owner of Acme and no administrator, holds there: the owner role as the server creates it.
    private readonly List<string> _held = [.. OwnerRole.Permissions];
    private bool _canCreate = true;

    [Fact]
    public void A_user_without_organization_is_told_so_and_sees_no_table()
    {
        _mine.Clear();
        Serve();
        var page = Render<Organizations>();

        page.WaitForAssertion(() => Assert.Equal("You belong to no organization yet.", page.Find("h1 + p").TextContent));
        Assert.Empty(page.FindAll("table"));
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public void Each_organization_shows_its_roles_and_none_is_current_before_a_choice()
    {
        Serve();
        var page = Render<Organizations>();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        var rows = page.FindAll("tbody tr").Select(row => (row.Children[0].TextContent, row.Children[1].TextContent)).ToList();
        Assert.Equal([("Acme", "owner"), ("Globex", "reader, writer")], rows);
        Assert.All(page.FindAll("tbody tr"), row => Assert.False(row.HasAttribute("aria-current")));
        Assert.All(page.FindAll("tbody tr"), row => Assert.False(Button(row, "Work in it").HasAttribute("disabled")));
        Assert.Empty(page.FindAll("#lyra-identity-members"));
    }

    [Fact]
    public async Task Working_in_an_organization_marks_its_row_and_sends_it_with_the_next_calls()
    {
        var server = Serve();
        var current = Services.GetRequiredService<CurrentOrganization>();
        var page = RenderLoaded();

        await Button(Row(page, "Globex"), "Work in it").ClickAsync(new MouseEventArgs());

        Assert.Equal(Globex.OrganizationId, current.Id);
        Assert.Equal("true", Row(page, "Globex").GetAttribute("aria-current"));
        Assert.True(Button(Row(page, "Globex"), "Work in it").HasAttribute("disabled"));
        Assert.False(Row(page, "Acme").HasAttribute("aria-current"));
        Assert.False(Button(Row(page, "Acme"), "Work in it").HasAttribute("disabled"));

        await OpenMembersOfAcmeAsync(page);

        page.WaitForAssertion(() => Assert.Single(server.On(HttpMethod.Get, MembersRoute(Acme))));
        Assert.Equal(Globex.OrganizationId.ToString(), server.On(HttpMethod.Get, MembersRoute(Acme))[0].Organization);
    }

    [Fact]
    public async Task Members_of_an_organization_are_listed_with_their_roles()
    {
        _members.Add(Bob);
        Serve();
        var page = RenderLoaded();

        await OpenMembersOfAcmeAsync(page);

        page.WaitForAssertion(() => Assert.Equal("Members of Acme", page.Find("#lyra-identity-members").TextContent));
        var members = page.FindAll("li").Select(item => string.Join(' ', item.TextContent.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))).ToList();
        Assert.Equal(["Ada (ada@example.test) owner RemoveChange roles", "Bob (bob@example.test) RemoveChange roles"], members);
    }

    [Fact]
    public async Task Members_the_server_refuses_to_show_give_the_reason_and_no_member_section()
    {
        Serve(members: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = RenderLoaded();

        await OpenMembersOfAcmeAsync(page);

        AssertAlert(page, "You do not have access to this action.");
        Assert.Empty(page.FindAll("#lyra-identity-members"));
        Assert.Empty(page.FindAll("#lyra-identity-member-email"));
    }

    [Fact]
    public async Task Adding_a_member_sends_the_address_clears_the_field_and_reloads_the_members()
    {
        var server = Serve();
        var page = await OpenMembersOfAcme();

        await page.Find("#lyra-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "bob@example.test" });
        await page.Find("#lyra-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li").Count));
        var sent = AdminPageServer.Body<AddOrganizationMemberRequest>(Assert.Single(server.On(HttpMethod.Post, MembersRoute(Acme))));
        Assert.Equal("bob@example.test", sent.Email);
        Assert.Empty(sent.RoleIds);
        Assert.Equal(string.Empty, page.Find("#lyra-identity-member-email").GetAttribute("value"));
        Assert.Equal(2, server.On(HttpMethod.Get, MembersRoute(Acme)).Count);
        Assert.Empty(page.FindAll("[role=alert]"));
        Assert.Equal("If an account uses bob@example.test, it is now a member of Acme.", page.Find("[role=status]").TextContent);
    }

    [Fact]
    public async Task An_address_no_account_uses_gets_the_same_answer_and_the_reloaded_list_shows_nobody_new()
    {
        var server = Serve(add: AdminPageServer.NoContent);
        var page = await OpenMembersOfAcme();

        await page.Find("#lyra-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "nobody@example.test" });
        await page.Find("#lyra-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Equal("If an account uses nobody@example.test, it is now a member of Acme.", page.Find("[role=status]").TextContent));
        Assert.Empty(page.FindAll("[role=alert]"));
        Assert.Single(page.FindAll("li"));
        Assert.Equal(2, server.On(HttpMethod.Get, MembersRoute(Acme)).Count);
    }

    [Fact]
    public async Task A_refused_addition_shows_the_error_keeps_the_address_and_no_status()
    {
        var server = Serve(add: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = await OpenMembersOfAcme();

        await page.Find("#lyra-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "carol@example.test" });
        await page.Find("#lyra-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.NotEmpty(page.FindAll("[role=alert]")));
        Assert.Equal("carol@example.test", page.Find("#lyra-identity-member-email").GetAttribute("value"));
        Assert.Empty(page.FindAll("[role=status]"));
        Assert.Single(page.FindAll("li"));
        Assert.Single(server.On(HttpMethod.Get, MembersRoute(Acme)));
    }

    [Fact]
    public async Task Adding_the_address_of_a_member_says_so_and_leaves_the_members_unchanged()
    {
        _members.Add(Bob with { Roles = ["manager"] });
        var server = Serve();
        var page = await OpenMembersOfAcme();
        var before = page.FindAll("li").Select(item => item.TextContent).ToList();

        await page.Find("#lyra-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "bob@example.test" });
        await page.Find("#lyra-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        AssertAlert(page, "This person is already a member of the organization. Use \"Change roles\" to change their roles.");
        Assert.Empty(page.FindAll("[role=status]"));
        Assert.Equal(before, page.FindAll("li").Select(item => item.TextContent));
        Assert.Contains("(bob@example.test) manager", page.FindAll("li")[1].TextContent, StringComparison.Ordinal);
        Assert.Single(server.On(HttpMethod.Get, MembersRoute(Acme)));
    }

    [Fact]
    public async Task Removing_a_member_calls_its_route_and_reloads_the_members()
    {
        _members.Add(Bob);
        var server = Serve();
        var page = await OpenMembersOfAcme();

        await Button(page.FindAll("li").Single(item => item.TextContent.Contains("Bob", StringComparison.Ordinal)), "Remove").ClickAsync(new MouseEventArgs());

        page.WaitForAssertion(() => Assert.Single(page.FindAll("li")));
        Assert.Single(server.On(HttpMethod.Delete, MemberRoute(Acme, Bob)));
        Assert.Contains("Ada", page.Find("li").TextContent, StringComparison.Ordinal);
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public async Task The_last_owner_cannot_be_removed_and_the_page_says_why()
    {
        var server = Serve(remove: () => FakeIdentityServer.Problem(HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner));
        var page = await OpenMembersOfAcme();

        await Button(page.Find("li"), "Remove").ClickAsync(new MouseEventArgs());

        AssertAlert(page, "An organization keeps at least one owner.");
        Assert.Single(page.FindAll("li"));
        Assert.Single(server.On(HttpMethod.Delete, MemberRoute(Acme, Ada)));
        Assert.Single(server.On(HttpMethod.Get, MembersRoute(Acme)));
        Assert.False(Button(page.Find("li"), "Remove").HasAttribute("disabled"));
    }

    [Fact]
    public async Task While_a_member_is_added_the_member_actions_are_disabled()
    {
        var answer = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Serve(pendingAdd: answer.Task);
        var page = await OpenMembersOfAcme();
        await page.Find("#lyra-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "bob@example.test" });

        var pending = page.Find("#lyra-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.True(Button(page.Find("li"), "Remove").HasAttribute("disabled")));
        Assert.All(page.FindAll("button[type=submit]"), BusyButton.AssertBusy);

        answer.SetResult(AdminPageServer.NoContent());
        await pending;

        page.WaitForAssertion(() => Assert.False(Button(page.Find("li"), "Remove").HasAttribute("disabled")));
        Assert.All(page.FindAll("button[type=submit]"), BusyButton.AssertIdle);
    }

    [Fact]
    public async Task A_manager_who_is_no_organization_creator_changes_roles_but_cannot_add_by_address()
    {
        _canCreate = false;
        Serve();
        var page = RenderLoaded();

        await OpenMembersOfAcmeAsync(page);

        page.WaitForAssertion(() => Assert.NotNull(Button(page.Find("li"), "Change roles")));
        Assert.Empty(page.FindAll("#lyra-identity-member-email"));
    }

    [Fact]
    public async Task A_member_who_does_not_manage_sees_neither_the_role_change_nor_the_address_form()
    {
        _mine[0] = Acme with { Manages = false };
        var server = Serve();
        var page = RenderLoaded();

        await OpenMembersOfAcmeAsync(page);

        page.WaitForAssertion(() => Assert.Equal("Members of Acme", page.Find("#lyra-identity-members").TextContent));
        Assert.Empty(server.On(HttpMethod.Get, RolesRoute(Acme)));
        Assert.DoesNotContain(page.FindAll("li button"), button => button.TextContent == "Change roles");
        Assert.Empty(page.FindAll("#lyra-identity-member-email"));
    }

    [Fact]
    public async Task Changing_the_roles_of_a_member_sends_the_chosen_roles_by_its_identifier_and_reloads_the_members()
    {
        var (server, page) = await OpenRoleChangeOfBobAsync("manager");

        Assert.Equal([("manager", true, false), ("owner", false, false)], RolesOffered(page));
        await RoleBox(page, 0).ChangeAsync(new ChangeEventArgs { Value = false });
        await RoleBox(page, 1).ChangeAsync(new ChangeEventArgs { Value = true });
        await page.Find(".lyra-identity-member-roles").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Contains("(bob@example.test) owner", page.FindAll("li")[1].TextContent, StringComparison.Ordinal));
        var sent = AdminPageServer.Body<SetOrganizationMemberRolesRequest>(Assert.Single(server.On(HttpMethod.Put, MemberRolesRoute(Acme, Bob))));
        Assert.Equal([OwnerRole.Id], sent.RoleIds);
        Assert.Equal(2, server.On(HttpMethod.Get, MembersRoute(Acme)).Count);
        Assert.Empty(page.FindAll(".lyra-identity-member-roles"));
    }

    [Fact]
    public async Task A_held_role_the_manager_may_not_assign_is_shown_read_only_and_sent_back()
    {
        var (server, page) = await OpenRoleChangeOfBobAsync("reader");

        Assert.Equal([("manager", false, false), ("owner", false, false), ("reader (you may not change this role)", true, true)], RolesOffered(page));
        await RoleBox(page, 0).ChangeAsync(new ChangeEventArgs { Value = true });
        await page.Find(".lyra-identity-member-roles").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Contains("(bob@example.test) manager, reader", page.FindAll("li")[1].TextContent, StringComparison.Ordinal));
        var sent = AdminPageServer.Body<SetOrganizationMemberRolesRequest>(Assert.Single(server.On(HttpMethod.Put, MemberRolesRoute(Acme, Bob))));
        Assert.Equal(new[] { ManagerRole.Id, ReaderRole.Id }.Order(), sent.RoleIds.Order());
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public async Task A_role_only_another_member_holds_is_not_offered_unless_the_manager_may_assign_it()
    {
        _members.Add(Bob with { Roles = ["reader"] });
        Serve();
        var page = await OpenMembersOfAcme();

        await Button(page.Find("li"), "Change roles").ClickAsync(new MouseEventArgs());
        Assert.Equal([("manager", false, false), ("owner", true, false)], RolesOffered(page));

        // The administrator adds the permission of "reader" to the owner role: the owner may now hand that role out.
        _held.Add("project.read");
        await OpenMembersOfAcmeAsync(page);
        await Button(page.Find("li"), "Change roles").ClickAsync(new MouseEventArgs());
        Assert.Equal([("manager", false, false), ("owner", true, false), ("reader", false, false)], RolesOffered(page));
    }

    [Fact]
    public async Task The_last_owner_cannot_be_demoted_and_the_page_says_why()
    {
        Serve();
        var page = await OpenMembersOfAcme();
        await Button(page.Find("li"), "Change roles").ClickAsync(new MouseEventArgs());

        await RoleBox(page, 1).ChangeAsync(new ChangeEventArgs { Value = false });
        await page.Find(".lyra-identity-member-roles").SubmitAsync(new EventArgs());

        AssertAlert(page, "An organization keeps at least one owner.");
        Assert.Contains("(ada@example.test) owner", page.Find("li").TextContent, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Showing_another_organization_takes_the_members_and_the_role_editor_of_the_previous_one_away_at_once()
    {
        var globexMembers = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Serve(first: path => path == MembersRoute(Globex) ? globexMembers.Task : null);
        var page = await OpenMembersOfAcme();
        await Button(page.Find("li"), "Change roles").ClickAsync(new MouseEventArgs());
        Assert.Single(page.FindAll(".lyra-identity-member-roles"));

        var opening = Button(Row(page, "Globex"), "Members").ClickAsync(new MouseEventArgs());

        Assert.Empty(page.FindAll(".lyra-identity-member-roles"));
        Assert.Empty(page.FindAll("li"));
        Assert.Empty(page.FindAll("#lyra-identity-members"));

        globexMembers.SetResult(FakeIdentityServer.Json(new List<OrganizationMemberSummary> { Bob }));
        await opening;

        page.WaitForAssertion(() => Assert.Equal("Members of Globex", page.Find("#lyra-identity-members").TextContent));
        Assert.Contains("Bob", Assert.Single(page.FindAll("li")).TextContent, StringComparison.Ordinal);
        Assert.DoesNotContain(page.FindAll("li button"), button => button.TextContent == "Change roles");
        Assert.Empty(page.FindAll(".lyra-identity-member-roles"));
    }

    [Fact]
    public async Task The_late_answers_of_the_previous_organization_are_ignored()
    {
        var acmeMembers = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Serve(first: path => path == MembersRoute(Acme) ? acmeMembers.Task
            : path == MembersRoute(Globex) ? Task.FromResult(FakeIdentityServer.Json(new List<OrganizationMemberSummary> { Bob }))
            : null);
        var page = RenderLoaded();
        var openingAcme = OpenMembersOfAcmeAsync(page);
        await Button(Row(page, "Globex"), "Members").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Contains("Bob", Assert.Single(page.FindAll("li")).TextContent, StringComparison.Ordinal));

        acmeMembers.SetResult(FakeIdentityServer.Json(new List<OrganizationMemberSummary> { Ada }));
        await openingAcme;

        Assert.Equal("Members of Globex", page.Find("#lyra-identity-members").TextContent);
        Assert.Contains("Bob", Assert.Single(page.FindAll("li")).TextContent, StringComparison.Ordinal);
        Assert.DoesNotContain(page.FindAll("li button"), button => button.TextContent == "Change roles");
    }

    [Fact]
    public async Task No_other_organization_is_shown_while_a_role_change_is_saved()
    {
        var saved = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Serve(first: path => path == MemberRolesRoute(Acme, Ada) ? saved.Task : null);
        var page = await OpenMembersOfAcme();
        await Button(page.Find("li"), "Change roles").ClickAsync(new MouseEventArgs());

        var saving = page.Find(".lyra-identity-member-roles").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.All(page.FindAll("tbody tr"), row => Assert.True(Button(row, "Members").HasAttribute("disabled"))));
        saved.SetResult(AdminPageServer.NoContent());
        await saving;
        page.WaitForAssertion(() => Assert.All(page.FindAll("tbody tr"), row => Assert.False(Button(row, "Members").HasAttribute("disabled"))));
        Assert.Empty(page.FindAll(".lyra-identity-member-roles"));
    }

    [Fact]
    public async Task A_refused_role_change_says_why_and_keeps_the_editor_and_cancel_closes_it()
    {
        Serve(roles: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = await OpenMembersOfAcme();
        await Button(page.Find("li"), "Change roles").ClickAsync(new MouseEventArgs());

        await page.Find(".lyra-identity-member-roles").SubmitAsync(new EventArgs());

        AssertAlert(page, IdentityMessages.Describe(IdentityErrorCodes.Forbidden));
        Assert.Single(page.FindAll(".lyra-identity-member-roles"));
        await Button(page.Find(".lyra-identity-member-roles"), "Cancel").ClickAsync(new MouseEventArgs());
        Assert.Empty(page.FindAll(".lyra-identity-member-roles"));
    }

    [Fact]
    public async Task Without_the_assignable_roles_no_role_change_is_offered()
    {
        Serve(assignable: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = await OpenMembersOfAcme();

        Assert.DoesNotContain(page.FindAll("li button"), button => button.TextContent == "Change roles");
    }

    [Fact]
    public void A_user_who_may_not_create_organizations_sees_no_creation_form()
    {
        _canCreate = false;
        var server = Serve();
        var page = RenderLoaded();

        Assert.Single(server.On(HttpMethod.Get, IdentityRoutes.Me));
        Assert.Empty(page.FindAll("#lyra-identity-new-organization"));
        Assert.Empty(page.FindAll("#lyra-identity-organization-name"));
    }

    [Fact]
    public void A_profile_the_server_does_not_give_shows_no_creation_form()
    {
        var server = Serve(me: () => FakeIdentityServer.Problem(HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests));
        var page = RenderLoaded();

        Assert.Single(server.On(HttpMethod.Get, IdentityRoutes.Me));
        Assert.Empty(page.FindAll("#lyra-identity-organization-name"));
    }

    [Fact]
    public void An_organization_creator_sees_the_creation_form()
    {
        Serve();
        var page = RenderLoaded();

        Assert.Equal("New organization", page.Find("#lyra-identity-new-organization").TextContent);
        Assert.NotNull(page.Find("#lyra-identity-organization-name"));
    }

    [Fact]
    public async Task Creating_an_organization_sends_its_name_clears_the_field_and_reloads_the_list()
    {
        _mine.Clear();
        var server = Serve();
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal("You belong to no organization yet.", page.Find("h1 + p").TextContent));

        await page.Find("#lyra-identity-organization-name").ChangeAsync(new ChangeEventArgs { Value = "Initech" });
        await page.Find("#lyra-identity-organization-name").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Single(page.FindAll("tbody tr")));
        Assert.Equal("Initech", AdminPageServer.Body<CreateOrganizationRequest>(Assert.Single(server.On(HttpMethod.Post, IdentityRoutes.Organizations))).Name);
        Assert.Equal(("Initech", "owner"), (page.Find("tbody td").TextContent, page.FindAll("tbody td")[1].TextContent));
        Assert.Equal(string.Empty, page.Find("#lyra-identity-organization-name").GetAttribute("value"));
        Assert.Equal(2, server.Count($"GET {IdentityRoutes.Organizations}"));
    }

    [Fact]
    public async Task A_refused_creation_shows_the_reason_and_keeps_the_name()
    {
        var server = Serve(create: () => FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
        var page = RenderLoaded();

        await page.Find("#lyra-identity-organization-name").ChangeAsync(new ChangeEventArgs { Value = "?" });
        await page.Find("#lyra-identity-organization-name").Closest("form")!.SubmitAsync(new EventArgs());

        AssertAlert(page, "A field is missing or malformed.");
        Assert.Equal("?", page.Find("#lyra-identity-organization-name").GetAttribute("value"));
        Assert.Equal(1, server.Count($"GET {IdentityRoutes.Organizations}"));
    }

    [Fact]
    public async Task A_list_that_fails_after_a_creation_keeps_the_organizations_already_shown()
    {
        var lists = 0;
        Serve(list: () => ++lists == 1 ? null : FakeIdentityServer.Problem(HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests));
        var page = RenderLoaded();

        await page.Find("#lyra-identity-organization-name").ChangeAsync(new ChangeEventArgs { Value = "Initech" });
        await page.Find("#lyra-identity-organization-name").Closest("form")!.SubmitAsync(new EventArgs());

        AssertAlert(page, "Too many requests. Wait a moment and try again.");
        Assert.Equal(["Acme", "Globex"], page.FindAll("tbody tr").Select(row => row.Children[0].TextContent));
    }

    [Fact]
    public void A_refused_list_shows_no_organization_but_says_why()
    {
        Serve(list: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.FeatureDisabled));
        var page = Render<Organizations>();

        AssertAlert(page, "This feature is turned off.");
        Assert.Empty(page.FindAll("table"));
        Assert.DoesNotContain(page.FindAll("p"), paragraph => paragraph.TextContent == "You belong to no organization yet.");
    }

    private IRenderedComponent<Organizations> RenderLoaded()
    {
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        return page;
    }

    private static Task OpenMembersOfAcmeAsync(IRenderedComponent<Organizations> page) =>
        Button(Row(page, "Acme"), "Members").ClickAsync(new MouseEventArgs());

    // Bob holds the given role, and the change of the roles on its row is open.
    private async Task<(AdminPageServer Server, IRenderedComponent<Organizations> Page)> OpenRoleChangeOfBobAsync(string heldRole)
    {
        _members.Add(Bob with { Roles = [heldRole] });
        var server = Serve();
        var page = await OpenMembersOfAcme();
        await Button(page.FindAll("li")[1], "Change roles").ClickAsync(new MouseEventArgs());
        return (server, page);
    }

    private async Task<IRenderedComponent<Organizations>> OpenMembersOfAcme()
    {
        var page = RenderLoaded();
        await OpenMembersOfAcmeAsync(page);
        page.WaitForElement("#lyra-identity-member-email");
        return page;
    }

    private static string MembersRoute(OrganizationMembership organization) =>
        IdentityRoutes.OrganizationMembers.Replace("{organizationId}", organization.OrganizationId.ToString(), StringComparison.Ordinal);

    private static string MemberRoute(OrganizationMembership organization, OrganizationMemberSummary member) =>
        IdentityRoutes.OrganizationMember.Replace("{organizationId}", organization.OrganizationId.ToString(), StringComparison.Ordinal)
            .Replace("{userId}", member.UserId.ToString(), StringComparison.Ordinal);

    private AdminPageServer Serve(
        Func<HttpResponseMessage?>? list = null,
        Func<HttpResponseMessage>? create = null,
        Func<HttpResponseMessage>? members = null,
        Func<HttpResponseMessage>? add = null,
        Func<HttpResponseMessage>? remove = null,
        Task<HttpResponseMessage>? pendingAdd = null,
        Func<HttpResponseMessage>? me = null,
        Func<HttpResponseMessage>? assignable = null,
        Func<HttpResponseMessage>? roles = null,
        Func<string, Task<HttpResponseMessage>?>? first = null)
    {
        AdminPageServer? server = null;
        server = AdminPageServer.Wire(this, (method, path, _) =>
        {
            if (first?.Invoke(path) is { } answer)
            {
                return answer;
            }

            if (path == IdentityRoutes.Me && method == HttpMethod.Get)
            {
                return Task.FromResult(me?.Invoke() ?? FakeIdentityServer.Json(
                    new UserProfile(Guid.NewGuid(), "ada@example.test", "Ada", true, false, false, [.. _mine]) { CanCreateOrganizations = _canCreate }));
            }

            if (path == IdentityRoutes.Organizations)
            {
                return ServeOrganizations(server!, method, list, create);
            }

            if (path == RolesRoute(Acme) && method == HttpMethod.Get)
            {
                return Task.FromResult(assignable?.Invoke() ?? FakeIdentityServer.Json(RolesOfAcme()));
            }

            if (method == HttpMethod.Put && _members.Any(member => path == MemberRolesRoute(Acme, member)))
            {
                return Task.FromResult(roles?.Invoke() ?? RolesSet(server!.On(HttpMethod.Put, path)[^1], path));
            }

            if (path == MembersRoute(Acme))
            {
                return ServeMembers(server!, method, path, members, add, pendingAdd);
            }

            return ServeMember(method, path, remove);
        }, administrator: false);
        return server;
    }

    private Task<HttpResponseMessage> ServeOrganizations(
        AdminPageServer server,
        HttpMethod method,
        Func<HttpResponseMessage?>? list,
        Func<HttpResponseMessage>? create)
    {
        if (method == HttpMethod.Get)
        {
            return Task.FromResult(list?.Invoke() ?? FakeIdentityServer.Json(_mine.ToList()));
        }

        if (method == HttpMethod.Post)
        {
            return Task.FromResult(create?.Invoke() ?? CreatedFrom(server.On(HttpMethod.Post, IdentityRoutes.Organizations)[^1]));
        }

        return Task.FromResult(AdminPageServer.NotFound());
    }

    private Task<HttpResponseMessage> ServeMembers(
        AdminPageServer server,
        HttpMethod method,
        string path,
        Func<HttpResponseMessage>? members,
        Func<HttpResponseMessage>? add,
        Task<HttpResponseMessage>? pendingAdd)
    {
        if (method == HttpMethod.Get)
        {
            return Task.FromResult(members?.Invoke() ?? FakeIdentityServer.Json(_members.ToList()));
        }

        if (method == HttpMethod.Post)
        {
            return pendingAdd ?? Task.FromResult(add?.Invoke() ?? Added(server.On(HttpMethod.Post, path)[^1]));
        }

        return Task.FromResult(AdminPageServer.NotFound());
    }

    private Task<HttpResponseMessage> ServeMember(HttpMethod method, string path, Func<HttpResponseMessage>? remove)
    {
        var member = _members.SingleOrDefault(candidate => path == MemberRoute(Acme, candidate));
        if (member is null || method != HttpMethod.Delete)
        {
            return Task.FromResult(AdminPageServer.NotFound());
        }

        if (remove is not null)
        {
            return Task.FromResult(remove());
        }

        _members.Remove(member);
        return Task.FromResult(AdminPageServer.NoContent());
    }

    private HttpResponseMessage CreatedFrom(RecordedRequest request)
    {
        var name = AdminPageServer.Body<CreateOrganizationRequest>(request).Name;
        var created = new OrganizationSummary(Guid.NewGuid(), name, name.ToLowerInvariant(), DateTimeOffset.UnixEpoch);
        _mine.Add(new OrganizationMembership(created.Id, created.Name, created.Slug, ["owner"]));
        return FakeIdentityServer.Json(created, HttpStatusCode.Created);
    }

    private HttpResponseMessage RolesSet(RecordedRequest request, string path)
    {
        var ids = AdminPageServer.Body<SetOrganizationMemberRolesRequest>(request).RoleIds;
        var index = _members.FindIndex(member => path == MemberRolesRoute(Acme, member));
        return Replaced(index, ids);
    }

    // The roles as the server lists them to this owner: those within what it holds, with their permissions, and the others the members hold,
    // by name only.
    private List<OrganizationRoleSummary> RolesOfAcme() =>
        [.. AllRoles.Where(role => MayAssign(role) || _members.Exists(member => member.Roles.Contains(role.Name)))
            .Select(role => new OrganizationRoleSummary(role.Id, role.Name, MayAssign(role), MayAssign(role) ? role.Permissions : null))];

    private bool MayAssign(RoleSummary role) => role.Permissions.All(_held.Contains);

    // The server's two refusals of a role change: a role taken away or added that the caller may not assign, then the last owner.
    private HttpResponseMessage Replaced(int index, IReadOnlyList<Guid> ids)
    {
        var member = _members[index];
        if (AllRoles.Any(role => member.Roles.Contains(role.Name) != ids.Contains(role.Id) && !MayAssign(role)))
        {
            return FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        }

        if (member.Roles.Contains(OwnerRole.Name) && !ids.Contains(OwnerRole.Id) && _members.Count(other => other.Roles.Contains(OwnerRole.Name)) == 1)
        {
            return FakeIdentityServer.Problem(HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        }

        _members[index] = member with { Roles = [.. AllRoles.Where(role => ids.Contains(role.Id)).Select(role => role.Name)] };
        return AdminPageServer.NoContent();
    }

    private static List<(string Label, bool Checked, bool ReadOnly)> RolesOffered(IRenderedComponent<Organizations> page) =>
        [.. page.FindAll(".lyra-identity-member-roles label").Select(label =>
            (label.TextContent.Trim(), label.QuerySelector("input")!.HasAttribute("checked"), label.QuerySelector("input")!.HasAttribute("disabled")))];

    private static IElement RoleBox(IRenderedComponent<Organizations> page, int index) =>
        page.FindAll(".lyra-identity-member-roles input[type=checkbox]")[index];

    private static string RolesRoute(OrganizationMembership organization) =>
        IdentityRoutes.OrganizationRoles.Replace("{organizationId}", organization.OrganizationId.ToString(), StringComparison.Ordinal);

    private static string MemberRolesRoute(OrganizationMembership organization, OrganizationMemberSummary member) =>
        IdentityRoutes.OrganizationMemberRoles.Replace("{organizationId}", organization.OrganizationId.ToString(), StringComparison.Ordinal)
            .Replace("{userId}", member.UserId.ToString(), StringComparison.Ordinal);

    private HttpResponseMessage Added(RecordedRequest request)
    {
        var email = AdminPageServer.Body<AddOrganizationMemberRequest>(request).Email;
        if (_members.Exists(member => member.Email == email))
        {
            return FakeIdentityServer.Problem(HttpStatusCode.Conflict, IdentityErrorCodes.AlreadyMember);
        }

        _members.Add(new OrganizationMemberSummary(Guid.NewGuid(), email, email.Split('@')[0], []));
        return AdminPageServer.NoContent();
    }
}
