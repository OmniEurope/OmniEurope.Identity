namespace LyraEuropa.Identity.Tests;

/// <summary>A role name is unique: a creation or a rename to a taken name is a conflict, also when the name is taken at the same moment.</summary>
public sealed class RoleNameTests
{
    [Fact]
    public async Task Creating_or_renaming_a_role_to_a_taken_name_is_a_conflict_and_changes_nothing()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        await host.CreateRoleAsync(admin, "Editor", TestAppEndpoints.ReportRead);
        var other = await host.CreateRoleAsync(admin, "Reader");

        var created = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest(" Editor ", []), admin.AccessToken);
        var renamed = await RenameAsync(host, admin, other.Id, "Editor");
        var kept = await RenameAsync(host, admin, other.Id, "Reader");

        await AssertProblemAsync(created, HttpStatusCode.Conflict, IdentityErrorCodes.RoleNameTaken);
        await AssertProblemAsync(renamed, HttpStatusCode.Conflict, IdentityErrorCodes.RoleNameTaken);
        Assert.Equal(HttpStatusCode.OK, kept.StatusCode);
        Assert.Equal(["Editor", "Reader"], await NamesAsync(host, admin));
    }

    // The other creation takes the name after this one found it free: the unique index refuses the save.
    [Fact]
    public async Task Of_two_roles_created_with_one_name_at_the_same_moment_the_later_one_is_a_conflict()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register });
        var admin = await host.SignInAdministratorAsync();
        HttpResponseMessage? first = null;
        hook.ArmBeforeFirstWrite(async () => first = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest("Editor", [TestAppEndpoints.ReportRead]), admin.AccessToken));

        var late = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest("Editor", [TestAppEndpoints.ProjectRead]), admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.Created), (hook.Fired, first?.StatusCode));
        await AssertProblemAsync(late, HttpStatusCode.Conflict, IdentityErrorCodes.RoleNameTaken);
        var role = Assert.Single(await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken)));
        Assert.Equal([TestAppEndpoints.ReportRead], role.Permissions);
    }

    [Fact]
    public async Task Of_a_creation_and_a_rename_to_one_name_at_the_same_moment_the_later_one_is_a_conflict()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register });
        var admin = await host.SignInAdministratorAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader");
        HttpResponseMessage? renamed = null;
        hook.ArmBeforeFirstWrite(async () => renamed = await RenameAsync(host, admin, reader.Id, "Editor"));

        var created = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest("Editor", []), admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, renamed?.StatusCode));
        await AssertProblemAsync(created, HttpStatusCode.Conflict, IdentityErrorCodes.RoleNameTaken);
        Assert.Equal(["Editor"], await NamesAsync(host, admin));
    }

    // Any other failure of the save is not a conflict, and is not hidden.
    [Fact]
    public async Task A_save_that_fails_for_another_reason_still_fails()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Services = hook.Register });
        var admin = await host.SignInAdministratorAsync();
        hook.Arm(CommandHook.Inserts("roles"), () => throw new InvalidOperationException("the database refused"));

        var failed = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest("Editor", []), admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.InternalServerError), (hook.Fired, failed.StatusCode));
        Assert.Contains("the database refused", await failed.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        Assert.Empty(await NamesAsync(host, admin));
    }

    private static Task<HttpResponseMessage> RenameAsync(IdentityTestHost host, TestSession admin, Guid roleId, string name) =>
        host.SendAsync(
            HttpMethod.Put, IdentityRoutes.Role.Replace("{roleId}", roleId.ToString(), StringComparison.Ordinal), new SaveRoleRequest(name, []), admin.AccessToken);

    private static async Task<IEnumerable<string>> NamesAsync(IdentityTestHost host, TestSession admin) =>
        (await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken))).Select(role => role.Name);
}
