namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>What an administrator does through the API in the authorization tests.</summary>
public static class AdminActions
{
    public static async Task<RoleSummary> CreateRoleAsync(this IdentityTestHost host, TestSession admin, string name, params string[] permissions) =>
        await ReadAsync<RoleSummary>(await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest(name, permissions), admin.AccessToken));

    public static async Task AssignAsync(this IdentityTestHost host, TestSession admin, Guid userId, Guid roleId, Guid? organizationId = null)
    {
        var response = await host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(userId, roleId, organizationId), admin.AccessToken);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    /// <summary>Makes the user an organization creator first (as an administrator would), then creates the organization as that user.</summary>
    public static async Task<OrganizationSummary> CreateOrganizationAsync(this IdentityTestHost host, TestSession owner, string name)
    {
        await host.MakeOrganizationCreatorAsync(owner.UserId);
        return await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest(name), owner.AccessToken));
    }

    /// <summary>
    /// Gives the built-in organization creator role application-wide, straight in the database, for the tests whose subject is not that
    /// grant; does nothing when the user already holds it. The grant through the administration API has its own tests.
    /// </summary>
    public static Task MakeOrganizationCreatorAsync(this IdentityTestHost host, Guid userId) =>
        host.WithDbAsync(async db =>
        {
            var cancellationToken = TestContext.Current.CancellationToken;
            var roleId = await db.Set<LyraRolePermission>().Where(grant => grant.Permission == IdentityPermissions.CreateOrganization)
                .Select(grant => grant.RoleId).SingleAsync(cancellationToken);
            if (await db.Set<LyraUserRole>().AnyAsync(role => role.UserId == userId && role.RoleId == roleId && role.OrganizationId == null, cancellationToken))
            {
                return 0;
            }

            db.Set<LyraUserRole>().Add(new LyraUserRole { Id = Guid.NewGuid(), UserId = userId, RoleId = roleId });
            return await db.SaveChangesAsync(cancellationToken);
        });

    public static async Task AddProjectAsync(this IdentityTestHost host, Guid organizationId, string name) =>
        await host.WithDbAsync(async db =>
        {
            db.Projects.Add(new TestProject { Id = name, OrganizationId = organizationId, Name = name });
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });

    public static string Members(Guid organizationId) =>
        IdentityRoutes.OrganizationMembers.Replace("{organizationId}", organizationId.ToString(), StringComparison.Ordinal);

    public static string MemberRoles(Guid organizationId, Guid userId) =>
        IdentityRoutes.OrganizationMemberRoles.Replace("{organizationId}", organizationId.ToString(), StringComparison.Ordinal)
            .Replace("{userId}", userId.ToString(), StringComparison.Ordinal);

    /// <summary>The roles of the rows a user holds in one organization, or application-wide, one per row.</summary>
    public static Task<List<Guid>> RoleIdsAsync(this IdentityTestHost host, Guid userId, Guid? organizationId) =>
        host.WithDbAsync(db => db.Set<LyraUserRole>().Where(row => row.UserId == userId && row.OrganizationId == organizationId)
            .Select(row => row.RoleId).ToListAsync(TestContext.Current.CancellationToken));
}
