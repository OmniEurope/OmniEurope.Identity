using Microsoft.AspNetCore.Authorization;

namespace LyraEuropa.Identity.Internal;

/// <summary>Succeeds for an enabled administrator or an enabled user holding the organization creation permission application-wide.</summary>
internal sealed class OrganizationCreatorAuthorizationHandler(OrganizationRights rights) : AuthorizationHandler<OrganizationCreatorRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, OrganizationCreatorRequirement requirement)
    {
        var userId = context.User.GetIdentityUserId();
        if (userId is not null && await rights.CanCreateAsync(userId.Value, CancellationToken.None).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}
