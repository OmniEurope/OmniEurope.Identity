using Microsoft.AspNetCore.Components.Authorization;

namespace OmniEurope.Identity.Blazor;

/// <summary>Authentication state built from the access token of <see cref="IdentitySession"/>.</summary>
public sealed class IdentityAuthenticationStateProvider : AuthenticationStateProvider, IDisposable
{
    private readonly IdentitySession _session;

    /// <summary>Creates the provider and follows the session.</summary>
    /// <param name="session">The session.</param>
    public IdentityAuthenticationStateProvider(IdentitySession session)
    {
        _session = session;
        _session.Changed += OnSessionChanged;
    }

    /// <inheritdoc />
    public override Task<AuthenticationState> GetAuthenticationStateAsync() => BuildStateAsync();

    /// <inheritdoc />
    public void Dispose() => _session.Changed -= OnSessionChanged;

    private async Task<AuthenticationState> BuildStateAsync()
    {
        var token = await _session.GetAccessTokenAsync().ConfigureAwait(false);
        return new AuthenticationState(AccessTokenClaims.ToPrincipal(token));
    }

    private void OnSessionChanged() => NotifyAuthenticationStateChanged(BuildStateAsync());
}
