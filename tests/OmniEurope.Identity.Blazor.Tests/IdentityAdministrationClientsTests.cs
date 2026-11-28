using System.Net;
using Microsoft.Extensions.DependencyInjection;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor.Tests;

public sealed class IdentityAdministrationClientsTests
{
    private static readonly string Token = TestTokens.For("u1", "Ada", "ada@example.test", administrator: true);
    private static readonly Guid UserId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid RoleId = Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static readonly Guid OrganizationId = Guid.Parse("33333333-3333-3333-3333-333333333333");

    [Fact]
    public async Task The_admin_client_calls_the_admin_routes_with_the_identifiers_in_place()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent)));
        using var harness = SignedIn(server);
        var admin = harness.Services.CreateScope().ServiceProvider.GetRequiredService<IdentityAdminClient>();
        var cancel = TestContext.Current.CancellationToken;

        await admin.ListUsersAsync(25, 25, "ada lovelace", cancel);
        await admin.SetDisabledAsync(UserId, disabled: true, cancel);
        await admin.SendPasswordResetAsync(UserId, cancel);
        await admin.UpdateRoleAsync(RoleId, new SaveRoleRequest("Reader", ["notes.read"]), cancel);
        await admin.UnassignRoleAsync(new AssignRoleRequest(UserId, RoleId, null), cancel);

        var calls = server.Requests.Select(request => (request.Method.Method, request.Path)).ToArray();
        Assert.Equal(
            [
                ("GET", "/api/identity/admin/users"),
                ("POST", $"/api/identity/admin/users/{UserId}/disable"),
                ("POST", $"/api/identity/admin/users/{UserId}/password-reset"),
                ("PUT", $"/api/identity/admin/roles/{RoleId}"),
                ("DELETE", "/api/identity/admin/role-assignments"),
            ],
            calls);
        Assert.All(server.Requests, request => Assert.Equal(Token, request.Bearer));
        Assert.Contains(RoleId.ToString(), server.Requests.Last().Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_organization_client_addresses_members_of_one_organization()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent)));
        using var harness = SignedIn(server);
        var organizations = harness.Services.CreateScope().ServiceProvider.GetRequiredService<IdentityOrganizationClient>();
        var cancel = TestContext.Current.CancellationToken;

        await organizations.AddMemberAsync(OrganizationId, new AddOrganizationMemberRequest("bob@example.test", [RoleId]), cancel);
        await organizations.RemoveMemberAsync(OrganizationId, UserId, cancel);

        var calls = server.Requests.Select(request => (request.Method.Method, request.Path)).ToArray();
        Assert.Equal(
            [
                ("POST", $"/api/identity/organizations/{OrganizationId}/members"),
                ("DELETE", $"/api/identity/organizations/{OrganizationId}/members/{UserId}"),
            ],
            calls);
        Assert.Contains("bob@example.test", server.Requests.First().Body, StringComparison.Ordinal);
    }

    private static ClientHarness SignedIn(FakeIdentityServer server)
    {
        var harness = new ClientHarness(server);
        harness.Session.SignedIn(Token, harness.Clock.GetUtcNow().AddMinutes(15));
        return harness;
    }
}

public sealed class IdentityTransportFailureTests
{
    [Fact]
    public async Task A_server_that_cannot_be_reached_gives_an_unreachable_result_instead_of_an_exception()
    {
        var server = new FakeIdentityServer((_, _) => throw new HttpRequestException("connection refused"));
        using var harness = new ClientHarness(server);
        var api = harness.Services.CreateScope().ServiceProvider.GetRequiredService<IdentityApiClient>();

        var result = await api.LoginAsync(new LoginRequest("ada@example.test", "correct horse"), TestContext.Current.CancellationToken);

        Assert.False(result.Succeeded);
        Assert.Equal(IdentityCallResult.Unreachable, result.ErrorCode);
        Assert.Equal("The server cannot be reached. Check the connection and try again.", IdentityMessages.Describe(result.ErrorCode));
    }
}

public sealed class IdentityAuthenticationStateFailureTests
{
    [Fact]
    public async Task An_unreachable_server_at_start_gives_an_anonymous_state_instead_of_an_exception()
    {
        var server = new FakeIdentityServer((_, _) => throw new HttpRequestException("connection refused"));
        using var harness = new ClientHarness(server);
        var provider = harness.Services.CreateScope().ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Components.Authorization.AuthenticationStateProvider>();

        var state = await provider.GetAuthenticationStateAsync();

        Assert.False(state.User.Identity?.IsAuthenticated);
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }
}

public sealed class IdentityMessagesTests
{
    [Fact]
    public void A_refused_current_password_is_described_as_the_password_only()
    {
        Assert.Equal("Wrong password.", IdentityMessages.DescribeForCurrentPassword(IdentityErrorCodes.InvalidCredentials));
        Assert.Equal("Wrong e-mail address or password.", IdentityMessages.Describe(IdentityErrorCodes.InvalidCredentials));
        Assert.Equal(IdentityMessages.Describe(IdentityErrorCodes.LockedOut), IdentityMessages.DescribeForCurrentPassword(IdentityErrorCodes.LockedOut));
    }

    [Fact]
    public void Every_error_code_of_the_contracts_has_a_sentence_of_its_own()
    {
        var codes = typeof(IdentityErrorCodes).GetFields().Select(field => (string)field.GetValue(null)!).ToList();

        Assert.NotEmpty(codes);
        Assert.All(codes, code => Assert.NotEqual(IdentityMessages.Fallback, IdentityMessages.Describe(code)));
        Assert.Equal(string.Empty, IdentityMessages.Describe(null));
        Assert.Equal(IdentityMessages.Fallback, IdentityMessages.Describe("http_500"));
    }
}
