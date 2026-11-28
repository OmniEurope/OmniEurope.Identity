using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace OmniEurope.Identity.Internal;

/// <summary>Fixed-window limiter partitioned by endpoint and remote address, applied by an endpoint filter (no middleware to add).</summary>
internal sealed class IdentityRateLimiter : IDisposable
{
    private readonly PartitionedRateLimiter<string> limiter;

    public IdentityRateLimiter(IOptions<OmniIdentityOptions> options)
    {
        var settings = options.Value.RateLimiting;
        Enabled = settings.Enabled;
        limiter = PartitionedRateLimiter.Create<string, string>(key => RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = settings.PermitLimit,
            Window = settings.Window,
            QueueLimit = 0,
            AutoReplenishment = true,
        }));
    }

    public bool Enabled { get; }

    public bool TryAcquire(string endpoint, HttpContext context)
    {
        var address = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        using var lease = limiter.AttemptAcquire(endpoint + "|" + address);
        return lease.IsAcquired;
    }

    public void Dispose() => limiter.Dispose();
}
