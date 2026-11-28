using Microsoft.AspNetCore.Authorization;

namespace OmniEurope.Identity.Internal;

/// <summary>Requires an enabled administrator, read from the database rather than from the token.</summary>
internal sealed class AdministratorRequirement : IAuthorizationRequirement;
