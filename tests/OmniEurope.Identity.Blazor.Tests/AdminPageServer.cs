using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor.Tests;

/// <summary>
/// Wires the identity client of a bUnit context to a fake server signed in as an administrator: the session refresh is answered,
/// every other request goes to the route function of the test, keyed by method and path below the identity prefix.
/// </summary>
internal sealed class AdminPageServer
{
    private const string Prefix = "/api/identity/";

    private readonly Func<HttpMethod, string, HttpRequestMessage, Task<HttpResponseMessage>> _route;

    private AdminPageServer(BunitContext context, Func<HttpMethod, string, HttpRequestMessage, Task<HttpResponseMessage>> route)
    {
        _route = route;
        var token = TestTokens.For("admin", "Admin", "admin@example.test", administrator: true);
        Server = new FakeIdentityServer((request, _) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == Prefix + IdentityRoutes.Refresh)
            {
                return Task.FromResult(FakeIdentityServer.Json(new AccessTokenResponse(token, DateTimeOffset.UtcNow.AddMinutes(15))));
            }

            Queries.Enqueue($"{request.Method.Method} {path[Prefix.Length..]}{request.RequestUri.Query}");
            return _route(request.Method, path[Prefix.Length..], request);
        });
        context.Services.AddOmniIdentityClient(options => options.ApiBaseAddress = ClientHarness.Api);
        context.Services.AddHttpClient(IdentityHttpClients.Session).ConfigurePrimaryHttpMessageHandler(() => Server);
        context.Services.AddHttpClient(IdentityHttpClients.Authorized).ConfigurePrimaryHttpMessageHandler(() => Server);
    }

    public FakeIdentityServer Server { get; }

    /// <summary>Every call other than the session refresh, as "METHOD route?query", in the order received.</summary>
    public ConcurrentQueue<string> Queries { get; } = new();

    public static AdminPageServer Wire(BunitContext context, Func<HttpMethod, string, HttpRequestMessage, Task<HttpResponseMessage>> route) =>
        new(context, route);

    public static AdminPageServer Wire(BunitContext context, Func<HttpMethod, string, HttpResponseMessage> route) =>
        new(context, (method, path, _) => Task.FromResult(route(method, path)));

    public int Count(string call) => Queries.Count(query => query == call);

    /// <summary>Requests received on one route, other than the session refresh.</summary>
    public IReadOnlyList<RecordedRequest> On(HttpMethod method, string route) =>
        Server.Requests.Where(request => request.Method == method && request.Path == Prefix + route).ToList();

    public static T Body<T>(RecordedRequest request) => JsonSerializer.Deserialize<T>(request.Body!, JsonSerializerOptions.Web)!;

    public static HttpResponseMessage NoContent() => new(HttpStatusCode.NoContent);

    public static HttpResponseMessage NotFound() => new(HttpStatusCode.NotFound);
}
