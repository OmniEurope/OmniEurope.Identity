using System.Net;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor.Tests;

public sealed class IdentitySessionTests
{
    private static readonly string FirstToken = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly string SecondToken = TestTokens.For("u1", "Ada Lovelace", "ada@example.test");

    [Fact]
    public async Task Concurrent_callers_share_one_renewal_request()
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

        var callers = Enumerable.Range(0, 5).Select(_ => harness.Session.GetAccessTokenAsync()).ToArray();
        // Every caller has asked before the server holds the one refresh request; it answers only then.
        await received.Task.WaitAsync(TestContext.Current.CancellationToken);
        release.SetResult();
        var tokens = await Task.WhenAll(callers);

        Assert.Equal(1, server.CountFor("/session/refresh"));
        Assert.All(tokens, token => Assert.Equal(FirstToken, token));
    }

    [Fact]
    public async Task A_renewal_answered_after_a_sign_out_does_not_sign_the_user_back_in()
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

        var pending = harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        // Signs out once the server holds the refresh request, never before the renewal has sent it.
        await received.Task.WaitAsync(TestContext.Current.CancellationToken);
        harness.Session.SignedOut();
        release.SetResult();
        var token = await pending;

        Assert.Null(token);
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task Renewal_sends_the_session_guard_header_and_no_bearer()
    {
        using var harness = HarnessAnswering(FirstToken);

        await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);

        var request = Assert.Single(harness.Server.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("/api/identity/session/refresh", request.Path);
        Assert.Equal("1", request.SessionGuard);
        Assert.Null(request.Bearer);
    }

    [Fact]
    public async Task Token_is_renewed_before_it_expires_without_any_caller()
    {
        var answers = new Queue<string>([FirstToken, SecondToken]);
        FakeIdentityServer server = null!;
        ClientHarness harness = null!;
        server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(answers.Dequeue(), harness.Clock.GetUtcNow().AddMinutes(15)))));
        harness = new ClientHarness(server);
        using (harness)
        {
            Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));

            harness.Clock.Advance(TimeSpan.FromMinutes(14) - TimeSpan.FromSeconds(1));
            Assert.Equal(1, server.CountFor("/session/refresh"));

            harness.Clock.Advance(TimeSpan.FromSeconds(2));
            await WaitUntilAsync(() => server.CountFor("/session/refresh") == 2);
            await WaitUntilAsync(() => harness.Session.GetAccessTokenAsync().Result == SecondToken);
            Assert.Equal(2, server.CountFor("/session/refresh"));
        }
    }

    [Fact]
    public async Task A_background_renewal_that_cannot_reach_the_server_tries_again_shortly_and_keeps_the_token_meanwhile()
    {
        FakeIdentityServer server = null!;
        ClientHarness harness = null!;
        server = new FakeIdentityServer((_, number) => number == 2
            ? throw new HttpRequestException("connection refused")
            : Task.FromResult(FakeIdentityServer.Json(new AccessTokenResponse(number == 1 ? FirstToken : SecondToken, harness.Clock.GetUtcNow().AddMinutes(15)))));
        harness = new ClientHarness(server);
        using (harness)
        {
            Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));

            harness.Clock.Advance(TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(1));
            await WaitUntilAsync(() => server.CountFor("/session/refresh") == 2);
            Assert.True(harness.Session.HasAccessToken);

            // The retry timer is created once the failed call has returned: the clock moves a second at a time until it fires.
            await WaitUntilAsync(() =>
            {
                harness.Clock.Advance(TimeSpan.FromSeconds(1));
                return server.CountFor("/session/refresh") == 3;
            });
            Assert.Equal(SecondToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
            Assert.Equal(3, server.CountFor("/session/refresh"));
        }
    }

    [Fact]
    public async Task A_refused_renewal_ends_the_session_and_stops_asking_the_server()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Problem(HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired)));
        using var harness = new ClientHarness(server);

        Assert.Null(await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Null(await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));

        Assert.Equal(1, server.CountFor("/session/refresh"));
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task Signing_in_after_a_refused_renewal_restores_the_session_and_raises_changed()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Problem(HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired)));
        using var harness = new ClientHarness(server);
        await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        var changes = 0;
        harness.Session.Changed += () => changes++;

        harness.Session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));

        Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, changes);
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public async Task Signing_out_forgets_the_token()
    {
        using var harness = HarnessAnswering(FirstToken);
        harness.Session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));

        harness.Session.SignedOut();

        Assert.False(harness.Session.HasAccessToken);
        Assert.Null(await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Empty(harness.Server.Requests);
    }

    private static ClientHarness HarnessAnswering(string token)
    {
        ClientHarness harness = null!;
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(token, harness.Clock.GetUtcNow().AddMinutes(15)))));
        harness = new ClientHarness(server);
        return harness;
    }

    internal static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (var attempt = 0; attempt < 200; attempt++)
        {
            if (condition())
            {
                return;
            }

            await Task.Delay(10);
        }

        Assert.Fail("The condition did not become true within two seconds.");
    }
}
