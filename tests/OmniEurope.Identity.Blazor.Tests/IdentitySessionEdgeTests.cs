using System.Net;
using System.Text;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor.Tests;

public sealed class IdentitySessionEdgeTests
{
    private static readonly string FirstToken = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly string SecondToken = TestTokens.For("u1", "Ada Lovelace", "ada@example.test");

    [Fact]
    public async Task A_token_that_expires_within_the_renewal_margin_is_renewed_at_once_without_any_caller()
    {
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(SecondToken, clock.GetUtcNow().AddMinutes(15)))));
        using var harness = new ClientHarness(server, clock);
        var context = new IdentitySessionManualContext();

        // 30 seconds left, less than the 60-second renewal margin: the renewal is due now, not in the past.
        context.Capture(() => harness.Session.SignedIn(FirstToken, clock.GetUtcNow().AddSeconds(30)));
        Assert.Equal(1, context.Pending);
        Assert.Empty(server.Requests);
        context.RunPending();

        Assert.Equal(1, server.CountFor("/session/refresh"));
        Assert.Equal(SecondToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public void A_background_renewal_of_an_expired_token_that_cannot_reach_the_server_is_not_retried()
    {
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer((_, _) => throw new HttpRequestException("connection refused"));
        using var harness = new ClientHarness(server, clock);
        var context = new IdentitySessionManualContext();

        context.Capture(() => harness.Session.SignedIn(FirstToken, clock.GetUtcNow().AddSeconds(-1)));
        context.RunPending();
        Assert.Equal(1, server.CountFor("/session/refresh"));

        // A retry would be due 10 seconds later; the expired token is not worth one.
        AdvanceAndRun(harness, context, TimeSpan.FromSeconds(10), steps: 6);
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public void A_background_renewal_that_fails_after_a_sign_out_is_not_retried()
    {
        var release = new TaskCompletionSource();
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer(async (_, _) =>
        {
            await release.Task;
            return FakeIdentityServer.Json(new AccessTokenResponse(SecondToken, clock.GetUtcNow().AddMinutes(15)));
        });
        using var harness = new ClientHarness(server, clock);
        var context = new IdentitySessionManualContext();
        harness.Session.SignedIn(FirstToken, clock.GetUtcNow().AddMinutes(15));

        AdvanceAndRun(harness, context, TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(1), steps: 1);
        Assert.Equal(1, server.CountFor("/session/refresh"));
        harness.Session.SignedOut();
        release.SetException(new HttpRequestException("connection refused"));

        AdvanceAndRun(harness, context, TimeSpan.FromSeconds(10), steps: 6);
        Assert.Equal(1, server.CountFor("/session/refresh"));
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task A_refused_renewal_of_a_held_token_ends_the_session_and_publishes_an_anonymous_user()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Problem(HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired)));
        using var harness = new ClientHarness(server);
        using var scope = harness.Services.CreateScope();
        var provider = scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>();
        harness.Session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));
        Task<AuthenticationState>? published = null;
        provider.AuthenticationStateChanged += state => published = state;
        var changes = 0;
        harness.Session.Changed += () => changes++;

        Assert.False(await harness.Session.RenewAsync());

        Assert.Equal(1, changes);
        Assert.False(harness.Session.HasAccessToken);
        Assert.NotNull(published);
        Assert.False((await published).User.Identity?.IsAuthenticated);
        Assert.Null(await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public async Task A_refused_renewal_ends_a_held_session_even_when_nothing_listens_to_the_session()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.SessionExpired)));
        using var harness = new ClientHarness(server);
        using var session = new IdentitySession(
            harness.Services.GetRequiredService<IHttpClientFactory>(),
            harness.Services.GetRequiredService<IOptions<OmniIdentityClientOptions>>(),
            harness.Clock);
        session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));

        Assert.False(await session.RenewAsync());

        Assert.False(session.HasAccessToken);
        Assert.Null(await session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public async Task A_renewal_answered_without_a_token_fails_and_keeps_the_current_token()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("null", Encoding.UTF8, "application/json") }));
        using var harness = new ClientHarness(server);
        harness.Session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));
        var changes = 0;
        harness.Session.Changed += () => changes++;

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Session.RenewAsync());

        Assert.Contains("no access token", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, changes);
        Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public async Task A_renewal_answered_after_a_sign_out_drops_its_token_and_the_session_stays_closed()
    {
        var received = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer(async (_, _) =>
        {
            received.TrySetResult();
            await release.Task;
            return FakeIdentityServer.Json(new AccessTokenResponse(FirstToken, clock.GetUtcNow().AddMinutes(15)));
        });
        using var harness = new ClientHarness(server, clock);
        using var scope = harness.Services.CreateScope();
        var provider = scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>();

        var pending = harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        await received.Task.WaitAsync(TestContext.Current.CancellationToken);
        harness.Session.SignedOut();
        var changes = 0;
        harness.Session.Changed += () => changes++;
        release.SetResult();

        Assert.Null(await pending);
        Assert.False(harness.Session.HasAccessToken);
        Assert.Equal(0, changes);
        Assert.False((await provider.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.Null(await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public async Task A_session_built_without_the_api_address_refuses_to_renew_and_sends_nothing()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var harness = new ClientHarness(server);
        var factory = harness.Services.GetRequiredService<IHttpClientFactory>();
        using var session = new IdentitySession(factory, Options.Create(new OmniIdentityClientOptions()), harness.Clock);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.GetAccessTokenAsync(TestContext.Current.CancellationToken));

        Assert.Contains(nameof(OmniIdentityClientOptions.ApiBaseAddress), error.Message, StringComparison.Ordinal);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Signing_in_and_out_publishes_the_matching_authentication_state()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var harness = new ClientHarness(server);
        using var scope = harness.Services.CreateScope();
        var provider = scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>();
        var published = new List<Task<AuthenticationState>>();
        provider.AuthenticationStateChanged += published.Add;

        harness.Session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));
        harness.Session.SignedOut();

        Assert.Equal(2, published.Count);
        Assert.Equal("Ada", (await published[0]).User.Identity?.Name);
        Assert.False((await published[1]).User.Identity?.IsAuthenticated);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task A_disposed_authentication_state_provider_no_longer_follows_the_session()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var harness = new ClientHarness(server);
        var provider = new IdentityAuthenticationStateProvider(harness.Session);
        var published = 0;
        provider.AuthenticationStateChanged += _ => published++;

        provider.Dispose();
        harness.Session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));

        Assert.Equal(0, published);
        Assert.Equal("Ada", (await provider.GetAuthenticationStateAsync()).User.Identity?.Name);
    }

    // Moves the fake clock in steps and runs, on the test thread, every renewal a timer started.
    private static void AdvanceAndRun(ClientHarness harness, IdentitySessionManualContext context, TimeSpan step, int steps)
    {
        for (var index = 0; index < steps; index++)
        {
            context.Capture(() => harness.Clock.Advance(step));
            context.RunPending();
        }
    }
}
