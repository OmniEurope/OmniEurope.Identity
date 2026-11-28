namespace OmniEurope.Identity.Contracts;

/// <summary>One organization of the signed-in user.</summary>
/// <param name="OrganizationId">Organization identifier.</param>
/// <param name="Name">Organization name.</param>
/// <param name="Slug">URL-safe organization name.</param>
/// <param name="Roles">Names of the roles the user holds in this organization.</param>
public sealed record OrganizationMembership(Guid OrganizationId, string Name, string Slug, IReadOnlyList<string> Roles);
