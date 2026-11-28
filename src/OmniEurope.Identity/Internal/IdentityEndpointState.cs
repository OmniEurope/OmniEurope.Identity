using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Internal;

/// <summary>Where the identity endpoints are mapped, so the session cookie is scoped to the session routes.</summary>
internal sealed class IdentityEndpointState
{
    public string Prefix { get; set; } = IdentityRoutes.DefaultPrefix;

    public string SessionPath => Prefix.TrimEnd('/') + "/" + IdentityRoutes.Session;
}
