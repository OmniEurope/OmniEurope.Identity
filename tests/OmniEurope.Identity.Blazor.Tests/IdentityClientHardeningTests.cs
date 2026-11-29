using System.Net;
using Microsoft.Extensions.DependencyInjection;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor.Tests;

public sealed class IdentityClientHardeningTests
{
    private static readonly string Token = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly Uri Foreign = new("https://cdn.example.org/avatar.png");

    [Fact]
    public async Task Another_origin_gets_neither_the_token_nor_the_organization()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var harness = new ClientHarness(server);
        harness.Session.SignedIn(Token, harness.Clock.GetUtcNow().AddMinutes(15));
        harness.Services.GetRequiredService<CurrentOrganization>().Select(Guid.NewGuid());

        using var response = await App(harness).GetAsync(Foreign, TestContext.Current.CancellationToken);

        var request = Assert.Single(server.Requests);
        Assert.Null(request.Bearer);
        Assert.Null(request.Organization);
    }

    [Fact]
    public async Task A_trusted_origin_gets_the_token()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var harness = new ClientHarness(server, trustedOrigins: [new Uri("https://cdn.example.org")]);
        harness.Session.SignedIn(Token, harness.Clock.GetUtcNow().AddMinutes(15));

        using var response = await App(harness).GetAsync(Foreign, TestContext.Current.CancellationToken);

        Assert.Equal(Token, Assert.Single(server.Requests).Bearer);
    }

    [Fact]
    public async Task A_same_host_on_another_port_is_another_origin()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var harness = new ClientHarness(server);
        harness.Session.SignedIn(Token, harness.Clock.GetUtcNow().AddMinutes(15));

        using var response = await App(harness).GetAsync(new Uri("https://api.example.test:8443/projects"), TestContext.Current.CancellationToken);

        Assert.Null(Assert.Single(server.Requests).Bearer);
    }

    [Fact]
    public async Task A_401_without_a_bearer_challenge_is_returned_without_renewal_or_replay()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        using var harness = new ClientHarness(server);
        harness.Session.SignedIn(Token, harness.Clock.GetUtcNow().AddMinutes(15));

        using var response = await App(harness).PostAsync("payments", new StringContent("{}"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(server.Requests);
        Assert.Equal(0, server.CountFor("/session/refresh"));
        Assert.True(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task The_renewal_starts_within_the_jitter_before_the_usual_time()
    {
        var jitter = TimeSpan.FromSeconds(30);
        var clock = new TimerSignalClock();
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(Token, clock.GetUtcNow().AddMinutes(15)))));
        using var harness = new ClientHarness(server, clock, jitter: jitter);
        harness.Session.SignedIn(Token, clock.GetUtcNow().AddMinutes(15));

        // Usual time: 14 minutes (15 minus RenewBeforeExpiry). The jitter only moves it earlier, by at most 30 seconds.
        clock.Advance(TimeSpan.FromMinutes(14) - jitter - TimeSpan.FromSeconds(1));
        Assert.Equal(0, server.CountFor("/session/refresh"));

        clock.Advance(jitter + TimeSpan.FromSeconds(1));
        // Storing the renewed token schedules its own renewal: the second timer means the renewal has answered.
        await clock.TimerCreatedAsync(2);
        Assert.Equal(1, server.CountFor("/session/refresh"));
    }

    [Fact]
    public void The_client_refuses_to_run_outside_a_browser()
    {
        var error = Assert.Throws<PlatformNotSupportedException>(() => IdentityClientPlatform.EnsureBrowser(isBrowser: false));

        Assert.Contains("WebAssembly", error.Message, StringComparison.Ordinal);
        IdentityClientPlatform.EnsureBrowser(isBrowser: true);
    }

    private static HttpClient App(ClientHarness harness) =>
        harness.Services.GetRequiredService<IHttpClientFactory>().CreateClient("App");
}
