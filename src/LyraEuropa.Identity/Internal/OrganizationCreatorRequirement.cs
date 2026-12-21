using Microsoft.AspNetCore.Authorization;

namespace LyraEuropa.Identity.Internal;

/// <summary>Requires an enabled user who may create organizations, read from the database rather than from the token.</summary>
internal sealed class OrganizationCreatorRequirement : IAuthorizationRequirement;
