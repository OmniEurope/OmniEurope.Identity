using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor;

/// <summary>
/// Holds the access token in memory only and renews it from the session cookie. One renewal runs at a time:
/// concurrent callers share it. The token is renewed before its expiry, so long-lived connections never wait on it.
/// </summary>
/// <remarks>Registered as a singleton: meant for Blazor WebAssembly, where the application runs for one user.</remarks>
public sealed class IdentitySession : IDisposable
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly OmniIdentityClientOptions _options;
    private readonly TimeProvider _timeProvider;
    private static readonly TimeSpan RenewalRetryDelay = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MaxRenewalDelay = TimeSpan.FromDays(1);
    private readonly Lock _gate = new();
    private Task<bool>? _renewal;
    private ITimer? _renewalTimer;
    private string? _accessToken;
    private DateTimeOffset _expiresAt;
    private bool _signedOut;

    // Incremented at each sign-out, so a renewal that was already in flight cannot sign the user back in when it answers.
    private int _signOutCount;

    /// <summary>Creates the session.</summary>
    /// <param name="httpClientFactory">Factory of the <see cref="IdentityHttpClients.Session"/> client.</param>
    /// <param name="options">Client settings.</param>
    /// <param name="timeProvider">Clock.</param>
    public IdentitySession(IHttpClientFactory httpClientFactory, IOptions<OmniIdentityClientOptions> options, TimeProvider timeProvider)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _timeProvider = timeProvider;
    }

    /// <summary>Raised when the user signs in, signs out, or the session ends on the server.</summary>
    public event Action? Changed;

    /// <summary>True while an access token is held.</summary>
    public bool HasAccessToken
    {
        get
        {
            lock (_gate)
            {
                return _accessToken is not null;
            }
        }
    }

    /// <summary>
    /// Returns a usable access token, renewing it first when it is missing or about to expire. Null when there is no session.
    /// </summary>
    /// <param name="cancellationToken">Cancels the wait, not a shared renewal.</param>
    public async Task<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        string? current;
        bool signedOut;
        lock (_gate)
        {
            current = IsFresh() ? _accessToken : null;
            signedOut = _signedOut;
        }

        if (current is not null || signedOut)
        {
            return current;
        }

        await RenewAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            return _accessToken is not null && _timeProvider.GetUtcNow() < _expiresAt ? _accessToken : null;
        }
    }

    /// <summary>Renews the access token from the session cookie. Concurrent calls share one request.</summary>
    /// <returns>True when a new token was obtained.</returns>
    public Task<bool> RenewAsync()
    {
        lock (_gate)
        {
            return _renewal ??= RunRenewalAsync();
        }
    }

    /// <summary>Stores the access token answered by a sign-in.</summary>
    /// <param name="accessToken">The token.</param>
    /// <param name="expiresAt">Its expiry.</param>
    public void SignedIn(string accessToken, DateTimeOffset expiresAt)
    {
        Store(accessToken, expiresAt);
        Changed?.Invoke();
    }

    /// <summary>Forgets the access token, after a sign-out or a refused renewal.</summary>
    public void SignedOut()
    {
        lock (_gate)
        {
            _accessToken = null;
            _signedOut = true;
            _signOutCount++;
            _renewalTimer?.Dispose();
            _renewalTimer = null;
        }

        Changed?.Invoke();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_gate)
        {
            _renewalTimer?.Dispose();
            _renewalTimer = null;
        }
    }

    private bool IsFresh() => _accessToken is not null && _timeProvider.GetUtcNow() < _expiresAt - _options.RenewBeforeExpiry;

    private async Task<bool> RunRenewalAsync()
    {
        // Never complete synchronously: the shared task must be stored before it clears itself.
        await Task.Yield();
        try
        {
            return await RequestRenewalAsync().ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                _renewal = null;
            }
        }
    }

    private async Task<bool> RequestRenewalAsync()
    {
        int signOutsBefore;
        lock (_gate)
        {
            signOutsBefore = _signOutCount;
        }

        var client = _httpClientFactory.CreateClient(IdentityHttpClients.Session);
        using var request = new HttpRequestMessage(HttpMethod.Post, _options.RouteUri(IdentityRoutes.Refresh));
        request.Headers.Add(IdentityRoutes.SessionGuardHeader, "1");
        using var response = await client.SendAsync(request).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.BadRequest or HttpStatusCode.Forbidden)
        {
            var hadSession = HasAccessToken;
            lock (_gate)
            {
                _accessToken = null;
                _signedOut = true;
            }

            if (hadSession)
            {
                Changed?.Invoke();
            }

            return false;
        }

        response.EnsureSuccessStatusCode();
        var token = await response.Content.ReadFromJsonAsync<AccessTokenResponse>().ConfigureAwait(false)
            ?? throw new InvalidOperationException("The renewal answered no access token.");
        var wasSignedIn = HasAccessToken;
        lock (_gate)
        {
            if (_signOutCount != signOutsBefore)
            {
                // Signed out while this renewal was in flight: its token is dropped.
                return false;
            }

            Store(token.AccessToken, token.ExpiresAt);
        }

        if (!wasSignedIn)
        {
            Changed?.Invoke();
        }

        return true;
    }

    private async Task RenewInBackgroundAsync()
    {
        try
        {
            await RenewAsync().ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            // Server unreachable: the current token stays usable until its expiry, so try again shortly.
            lock (_gate)
            {
                RetryRenewalLater();
            }
        }
    }

    private void RetryRenewalLater()
    {
        if (_accessToken is null || _timeProvider.GetUtcNow() >= _expiresAt)
        {
            return;
        }

        _renewalTimer?.Dispose();
        _renewalTimer = _timeProvider.CreateTimer(_ => _ = RenewInBackgroundAsync(), null, RenewalRetryDelay, Timeout.InfiniteTimeSpan);
    }

    private void Store(string accessToken, DateTimeOffset expiresAt)
    {
        lock (_gate)
        {
            _accessToken = accessToken;
            _expiresAt = expiresAt;
            _signedOut = false;
            ScheduleRenewal();
        }
    }

    private void ScheduleRenewal()
    {
        _renewalTimer?.Dispose();
        var jitter = _options.RenewalJitter > TimeSpan.Zero ? _options.RenewalJitter * Random.Shared.NextDouble() : TimeSpan.Zero;
        var due = _expiresAt - _options.RenewBeforeExpiry - jitter - _timeProvider.GetUtcNow();
        due = due < TimeSpan.Zero ? TimeSpan.Zero : due;
        // Timers refuse very long delays; a token that lives longer is simply renewed earlier than needed.
        due = due > MaxRenewalDelay ? MaxRenewalDelay : due;

        _renewalTimer = _timeProvider.CreateTimer(_ => _ = RenewInBackgroundAsync(), null, due, Timeout.InfiniteTimeSpan);
    }
}
