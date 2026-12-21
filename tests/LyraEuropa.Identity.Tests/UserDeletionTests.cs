using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The package deletes no account: these tests hold what the README tells a host that deletes the row itself, that is what goes with the
/// row, what stays behind, and which checks only the administration routes make.
/// </summary>
public sealed class UserDeletionTests
{
    [Fact]
    public async Task The_documented_steps_delete_an_account_with_all_it_holds_and_keep_the_audit_trail()
    {
        await using var host = await StartAsync(Settings(IdentityAuthorizationMode.ResourcePermissions));
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        var role = await host.CreateRoleAsync(admin, "Badge");
        await host.AssignAsync(admin, bob.UserId, role.Id);
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(
            IdentityRoutes.ResourcePermissions, new ResourcePermissionGrant(bob.UserId, "project", "p1", TestAppEndpoints.ProjectRead), admin.AccessToken)).StatusCode);
        await ReadAsync<ImpersonationResponse>(await host.StartImpersonationAsync(admin, bob.UserId));
        // The administrator's own session views as Bob from now on: a second one administers.
        var desk = await host.SignInAsync(admin.Email, register: false);
        Assert.Equal(0, await DeleteAsync(host, bob.UserId));

        var left = await host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(team.Id)}/{bob.UserId}", null, desk.AccessToken);
        var disabled = await host.PostAsync(IdentityRoutes.UserDisable.Replace("{userId}", bob.UserId.ToString(), StringComparison.Ordinal), null, desk.AccessToken);
        var deleted = await DeleteAsync(host, bob.UserId);

        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.OK, 1), (left.StatusCode, disabled.StatusCode, deleted));
        Assert.Equal(0, await RowsOfAsync(host, bob.UserId));
        Assert.Equal(bob.Email, Assert.Single(await host.AuditRowsAsync()).TargetEmail);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(IdentityRoutes.Me, bob.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, owner.AccessToken)).StatusCode);
    }

    // The database only follows its foreign keys: it knows neither the last owner nor the last administrator.
    [Fact]
    public async Task Deleting_the_row_alone_checks_neither_the_last_owner_nor_the_last_administrator()
    {
        await using var host = await StartAsync(Settings(IdentityAuthorizationMode.Roles));
        var (admin, owner, bob, team) = await host.SetUpAppointedTeamAsync();
        await host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(team.Id)}/{admin.UserId}", null, admin.AccessToken);
        var ownerRole = await host.OwnerRoleIdAsync();

        await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == owner.UserId || user.Id == admin.UserId)
            .ExecuteDeleteAsync(TestContext.Current.CancellationToken));

        Assert.Equal(0, await RowsOfAsync(host, owner.UserId) + await RowsOfAsync(host, admin.UserId));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraUserRole>()
            .CountAsync(row => row.OrganizationId == team.Id && row.RoleId == ownerRole, TestContext.Current.CancellationToken)));
        Assert.Equal(1, await host.WithDbAsync(db => db.Set<LyraOrganization>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(user => user.IsAdministrator, TestContext.Current.CancellationToken)));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, bob.AccessToken)).StatusCode);
    }

    // The statement of the README.
    private static Task<int> DeleteAsync(IdentityTestHost host, Guid userId) =>
        host.WithDbAsync(db => db.Set<LyraUser>()
            .Where(user => user.Id == userId && user.IsDisabled && !user.IsAdministrator
                && !db.Set<LyraOrganizationMember>().Any(member => member.UserId == userId))
            .ExecuteDeleteAsync(TestContext.Current.CancellationToken));

    // Every identity row that names the account through a foreign key.
    private static Task<int> RowsOfAsync(IdentityTestHost host, Guid userId) =>
        host.WithDbAsync(async db =>
        {
            var token = TestContext.Current.CancellationToken;
            var orphans = await db.Set<LyraRefreshToken>().CountAsync(row => !db.Set<LyraSession>().Any(session => session.Id == row.SessionId), token);
            return orphans
                + await db.Set<LyraSession>().CountAsync(row => row.UserId == userId, token)
                + await db.Set<LyraUserToken>().CountAsync(row => row.UserId == userId, token)
                + await db.Set<LyraRecoveryCode>().CountAsync(row => row.UserId == userId, token)
                + await db.Set<LyraUserRole>().CountAsync(row => row.UserId == userId, token)
                + await db.Set<LyraOrganizationMember>().CountAsync(row => row.UserId == userId, token)
                + await db.Set<LyraResourceGrant>().CountAsync(row => row.UserId == userId, token);
        });
}
