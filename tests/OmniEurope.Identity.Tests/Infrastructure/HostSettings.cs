using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace OmniEurope.Identity.Tests.Infrastructure;

/// <summary>What a test changes in the test host.</summary>
public sealed class HostSettings
{
    public Action<OmniIdentityOptions>? Identity { get; init; }

    public bool WithEmailSender { get; init; }

    /// <summary>Runs before <c>AddOmniIdentity</c>, so a registration here wins over the package default.</summary>
    public Action<IServiceCollection>? Services { get; init; }

    /// <summary>Runs on the created schema, before the host starts.</summary>
    public Func<TestDbContext, Task>? Seed { get; init; }

    public Action<WebApplication>? Map { get; init; }
}
