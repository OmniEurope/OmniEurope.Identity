namespace LyraEuropa.Identity.Contracts;

/// <summary>Replaces the roles a member holds in an organization.</summary>
/// <param name="RoleIds">Roles given in the organization; empty to take every role away while keeping the membership.</param>
public sealed record SetOrganizationMemberRolesRequest(IReadOnlyList<Guid> RoleIds);
