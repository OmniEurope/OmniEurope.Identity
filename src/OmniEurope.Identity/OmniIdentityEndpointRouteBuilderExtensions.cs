using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Endpoints;
using OmniEurope.Identity.Internal;

namespace OmniEurope.Identity;

/// <summary>Maps the identity API.</summary>
public static class OmniIdentityEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps every identity endpoint below <paramref name="prefix"/> (routes of <see cref="IdentityRoutes"/>). The session cookie is
    /// scoped to <c>{prefix}/session</c>. Map it once per application.
    /// </summary>
    /// <param name="endpoints">Endpoint route builder, usually the web application.</param>
    /// <param name="prefix">Route prefix. Default: <see cref="IdentityRoutes.DefaultPrefix"/>.</param>
    /// <returns>The group of the identity endpoints, to add conventions (for example CORS).</returns>
    public static RouteGroupBuilder MapOmniIdentity(this IEndpointRouteBuilder endpoints, string prefix = IdentityRoutes.DefaultPrefix)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        var normalized = "/" + prefix.Trim('/');
        endpoints.ServiceProvider.GetRequiredService<IdentityEndpointState>().Prefix = normalized;
        var group = endpoints.MapGroup(normalized);
        SessionEndpoints.Map(group);
        AccountEndpoints.Map(group);
        AdminEndpoints.Map(group);
        OrganizationEndpoints.Map(group);
        return group;
    }
}
