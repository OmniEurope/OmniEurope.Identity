namespace LyraEuropa.Identity.Contracts;

/// <summary>Adds an existing user to an organization; refused when that user is a member of it already.</summary>
/// <param name="Email">E-mail address of the user to add.</param>
/// <param name="RoleIds">Roles given in the organization.</param>
public sealed record AddOrganizationMemberRequest(string Email, IReadOnlyList<Guid> RoleIds);
