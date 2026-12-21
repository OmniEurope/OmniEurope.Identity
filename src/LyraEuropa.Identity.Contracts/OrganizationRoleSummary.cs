namespace LyraEuropa.Identity.Contracts;

/// <summary>One role as a manager of an organization sees it: a role the manager may assign there, or one a member holds there.</summary>
/// <param name="Id">Role identifier.</param>
/// <param name="Name">Role name; the member listing shows the names of the held roles too.</param>
/// <param name="Assignable">
/// True when the caller may give this role and take it away in that organization. A member's role that is not assignable is sent back
/// unchanged in <see cref="SetOrganizationMemberRolesRequest"/>: a request that leaves it out is refused.
/// </param>
/// <param name="Permissions">Permission keys granted by an assignable role; null for a role the caller may not assign.</param>
public sealed record OrganizationRoleSummary(Guid Id, string Name, bool Assignable, IReadOnlyList<string>? Permissions);
