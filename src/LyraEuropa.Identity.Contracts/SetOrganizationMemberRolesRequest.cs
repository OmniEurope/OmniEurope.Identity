namespace LyraEuropa.Identity.Contracts;

/// <summary>Replaces the roles a member holds in an organization.</summary>
/// <param name="RoleIds">
/// Every role the member keeps or gets; empty to take every role away while keeping the membership. The held roles the caller may not
/// assign (<see cref="OrganizationRoleSummary.Assignable"/>) are part of it, or the whole change is refused.
/// </param>
public sealed record SetOrganizationMemberRolesRequest(IReadOnlyList<Guid> RoleIds);
