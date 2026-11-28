using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor;

/// <summary>Settings of the identity client.</summary>
public sealed class OmniIdentityClientOptions
{
    /// <summary>Address of the server that hosts the identity API. Required.</summary>
    public Uri? ApiBaseAddress { get; set; }

    /// <summary>Prefix of the identity routes on the server.</summary>
    public string RoutePrefix { get; set; } = IdentityRoutes.DefaultPrefix;

    /// <summary>How long before its expiry the access token is renewed.</summary>
    public TimeSpan RenewBeforeExpiry { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>Page the navigation guard sends an anonymous user to.</summary>
    public string LoginPath { get; set; } = IdentityPagePaths.Login;

    /// <summary>Page shown after a successful sign-in when no local return address is given.</summary>
    public string HomePath { get; set; } = "/";

    internal Uri RouteUri(string route)
    {
        if (ApiBaseAddress is null)
        {
            throw new InvalidOperationException("OmniIdentityClientOptions.ApiBaseAddress is required.");
        }

        return new Uri(ApiBaseAddress, $"{RoutePrefix.TrimEnd('/')}/{route}");
    }
}
