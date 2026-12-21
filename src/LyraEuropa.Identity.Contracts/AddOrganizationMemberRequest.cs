namespace LyraEuropa.Identity.Contracts;

/// <summary>Adds an existing user to an organization, or replaces the roles of the member using that address.</summary>
/// <param name="Email">E-mail address of the user to add.</param>
/// <param name="RoleIds">Roles given in the organization; for a member, every role it keeps or gets.</param>
public sealed record AddOrganizationMemberRequest(string Email, IReadOnlyList<Guid> RoleIds);
