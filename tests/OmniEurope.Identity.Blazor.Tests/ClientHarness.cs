using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace OmniEurope.Identity.Blazor.Tests;

/// <summary>The identity client wired as an application wires it, over a fake server and a fake clock.</summary>
internal sealed class ClientHarness : IDisposable
{
    internal static readonly Uri Api = new("https://api.example.test/");

    private readonly ServiceProvider _provider;

    public ClientHarness(FakeIdentityServer server, FakeTimeProvider? clock = null, TimeSpan jitter = default, IReadOnlyList<Uri>? trustedOrigins = null)
    {
        Clock = clock ?? NewClock();
        Server = server;
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(Clock);
        services.AddOmniIdentityClient(options =>
        {
            options.ApiBaseAddress = Api;
            options.RenewalJitter = jitter;
            foreach (var origin in trustedOrigins ?? [])
            {
                options.TrustedOrigins.Add(origin);
            }
        });
        services.AddHttpClient(IdentityHttpClients.Session).ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient(IdentityHttpClients.Authorized).ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient("App", client => client.BaseAddress = Api).AddOmniIdentityBearer().ConfigurePrimaryHttpMessageHandler(() => server);
        _provider = services.BuildServiceProvider();
    }

    public FakeTimeProvider Clock { get; }

    internal static readonly DateTimeOffset Start = new(2026, 1, 1, 8, 0, 0, TimeSpan.Zero);

    internal static FakeTimeProvider NewClock() => new(Start);

    public FakeIdentityServer Server { get; }

    public IServiceProvider Services => _provider;

    public IdentitySession Session => _provider.GetRequiredService<IdentitySession>();

    public void Dispose() => _provider.Dispose();
}
