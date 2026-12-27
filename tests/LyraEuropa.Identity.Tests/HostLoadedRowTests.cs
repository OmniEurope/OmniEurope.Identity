using Microsoft.AspNetCore.Builder;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The application shares its context with the package, so a middleware of its own (last seen, profile) may have loaded the account or the
/// role before the request runs. A change that waited for a lock still decides on the committed row, never on the copy already loaded.
/// </summary>
public sealed class HostLoadedRowTests
{
    private const string Email = "owner@example.test";

    [Fact]
    public async Task A_setup_does_not_replace_the_secret_of_an_authenticator_turned_on_meanwhile()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var owner = await host.SignInAsync(Email);
        var other = await host.SignInAsync(Email, register: false);
        var mine = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, owner.AccessToken));
        HttpResponseMessage? enabled = null;
        hook.ArmBeforeTransaction(async () => enabled = await host.PostAsync(
            IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, mine), Password), owner.AccessToken));

        var setup = await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, other.AccessToken);

        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, enabled?.StatusCode));
        await AssertProblemAsync(setup, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var step = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, Email), CodeNow(host, mine)));
        Assert.Equal(HttpStatusCode.OK, step.StatusCode);
    }

    [Fact]
    public async Task A_second_step_is_refused_when_the_account_is_disabled_meanwhile()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (_, setup, _) = await EnableAsync(host, Email);
        var challenge = await ChallengeAsync(host, Email);
        host.Time.Advance(TimeSpan.FromSeconds(30));
        hook.ArmBeforeTransaction(() => ChangeAsync(host, setters => setters.SetProperty(user => user.IsDisabled, true)));

        var step = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(step, HttpStatusCode.Forbidden, IdentityErrorCodes.AccountDisabled);
    }

    [Fact]
    public async Task A_password_reset_ends_a_lockout_written_meanwhile()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        await host.RegisterAsync(Email);
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(Email));
        DateTime? end = host.Time.GetUtcNow().UtcDateTime.AddMinutes(10);
        hook.ArmBeforeTransaction(() => ChangeAsync(
            host, setters => setters.SetProperty(user => user.FailedLoginCount, 5).SetProperty(user => user.LockoutEndsAt, end)));

        var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(host.Email!.Last("reset", Email).Token, "another-long-password"));

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, reset.StatusCode));
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email, "another-long-password")).StatusCode);
    }

    [Fact]
    public async Task An_administrator_turns_off_an_authenticator_turned_on_meanwhile()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var admin = await host.SignInAdministratorAsync();
        var owner = await host.SignInAsync(Email);
        var mine = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, owner.AccessToken));
        hook.ArmBeforeTransaction(() => host.PostAsync(
            IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, mine), Password), owner.AccessToken));

        var off = await host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserTwoFactor, "{userId}", owner.UserId), null, admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, off.StatusCode));
        Assert.False((await ReadAsync<LoginResult>(await host.LoginAsync(Email))).RequiresTwoFactor);
    }

    [Fact]
    public async Task An_administrator_enables_an_account_disabled_meanwhile()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var admin = await host.SignInAdministratorAsync();
        var user = await host.RegisterAsync(Email);
        hook.ArmBeforeTransaction(() => ChangeAsync(host, setters => setters.SetProperty(row => row.IsDisabled, true)));

        var enabled = await host.PostAsync(Route(IdentityRoutes.UserEnable, "{userId}", user.Id), null, admin.AccessToken);

        Assert.Equal(1, hook.Fired);
        Assert.False((await ReadAsync<UserSummary>(enabled)).IsDisabled);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Email)).StatusCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_role_saved_after_another_save_or_a_deletion_is_read_again(bool renamed)
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var admin = await host.SignInAdministratorAsync();
        var role = await host.CreateRoleAsync(admin, "Reader");
        var route = Route(IdentityRoutes.Role, "{roleId}", role.Id);
        hook.ArmBeforeTransaction(() => renamed
            ? host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest("Editor", []), admin.AccessToken)
            : host.SendAsync(HttpMethod.Delete, route, null, admin.AccessToken));

        var saved = await host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest("Reader", []), admin.AccessToken);

        Assert.Equal((1, renamed ? HttpStatusCode.OK : HttpStatusCode.NotFound), (hook.Fired, saved.StatusCode));
        var names = await host.WithDbAsync(db => db.Set<LyraRole>().Where(row => row.Id == role.Id).Select(row => row.Name).ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal(renamed ? ["Reader"] : [], names);
    }

    [Fact]
    public async Task An_account_whose_address_is_no_longer_proved_does_not_join_an_organization()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook, EmailConfirmationMode.Required));
        var admin = await host.ConfirmedSignInAsync("admin@example.test");
        await host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.IsAdministrator, true), TestContext.Current.CancellationToken));
        var other = await host.ConfirmedSignInAsync(Email);
        var team = await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Team"), admin.AccessToken));
        hook.ArmBeforeTransaction(() => ChangeAsync(host, setters => setters.SetProperty(user => user.EmailConfirmed, false)));

        var added = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(Email, []), admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.NoContent), (hook.Fired, added.StatusCode));
        Assert.False(await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().AnyAsync(
            member => member.UserId == other.UserId, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_permission_removed_meanwhile_is_given_again_by_the_save_that_keeps_it()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (admin, role) = await AdministratorWithReaderRoleAsync(host);
        var route = Route(IdentityRoutes.Role, "{roleId}", role.Id);
        HttpResponseMessage? removed = null;
        hook.ArmBeforeTransaction(async () => removed = await host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest("Reader", []), admin.AccessToken));

        var saved = await host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest("Reader", [TestAppEndpoints.ProjectRead]), admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.OK, HttpStatusCode.OK), (hook.Fired, removed?.StatusCode, saved.StatusCode));
        Assert.Equal([TestAppEndpoints.ProjectRead], await host.WithDbAsync(db => db.Set<LyraRolePermission>()
            .Where(grant => grant.RoleId == role.Id).Select(grant => grant.Permission).ToListAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_role_is_deleted_after_its_permission_and_its_assignment_were_removed_meanwhile()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var (admin, role) = await AdministratorWithReaderRoleAsync(host);
        await host.AssignAsync(admin, admin.UserId, role.Id);
        var route = Route(IdentityRoutes.Role, "{roleId}", role.Id);
        HttpResponseMessage? saved = null;
        HttpResponseMessage? unassigned = null;
        hook.ArmBeforeTransaction(async () =>
        {
            saved = await host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest("Reader", []), admin.AccessToken);
            unassigned = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(admin.UserId, role.Id, null), admin.AccessToken);
        });

        var deleted = await host.SendAsync(HttpMethod.Delete, route, null, admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.OK, HttpStatusCode.NoContent, HttpStatusCode.NoContent), (hook.Fired, saved?.StatusCode, unassigned?.StatusCode, deleted.StatusCode));
        Assert.False(await host.WithDbAsync(db => db.Set<LyraRole>().AnyAsync(row => row.Id == role.Id, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_member_removed_meanwhile_is_added_again()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(Settings(hook));
        var admin = await host.SignInAdministratorAsync();
        var other = await host.RegisterAsync(Email);
        var team = await host.CreateOrganizationAsync(admin, "Team");
        await host.AddMemberAsync(admin, team.Id, Email);
        HttpResponseMessage? removed = null;
        hook.ArmBeforeTransaction(async () => removed = await host.SendAsync(
            HttpMethod.Delete, $"{AdminActions.Members(team.Id)}/{other.Id}", null, admin.AccessToken));

        var added = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(Email, []), admin.AccessToken);

        Assert.Equal((1, HttpStatusCode.NoContent, HttpStatusCode.NoContent), (hook.Fired, removed?.StatusCode, added.StatusCode));
        Assert.True(await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().AnyAsync(member => member.UserId == other.Id, TestContext.Current.CancellationToken)));
    }

    // Every request starts by loading the accounts, the roles and what hangs on them, tracked, on the context the package uses.
    private static HostSettings Settings(CommandHook hook, EmailConfirmationMode confirmation = EmailConfirmationMode.Optional) => new()
    {
        ConnectionPerContext = true,
        WithEmailSender = true,
        Identity = options =>
        {
            options.Email.ConfirmationMode = confirmation;
            options.Organizations.Enabled = true;
        },
        Services = hook.Register,
        Map = app => app.Use(async (context, next) =>
        {
            var db = context.RequestServices.GetRequiredService<TestDbContext>();
            await db.Set<LyraUser>().LoadAsync(context.RequestAborted);
            await db.Set<LyraRole>().LoadAsync(context.RequestAborted);
            await db.Set<LyraRolePermission>().LoadAsync(context.RequestAborted);
            await db.Set<LyraUserRole>().LoadAsync(context.RequestAborted);
            await db.Set<LyraOrganizationMember>().LoadAsync(context.RequestAborted);
            await next(context);
        }),
    };

    private static Task<int> ChangeAsync(
        IdentityTestHost host, Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<LyraUser>> change) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Email == Email).ExecuteUpdateAsync(change, TestContext.Current.CancellationToken));

    private static string Route(string template, string parameter, Guid id) => template.Replace(parameter, id.ToString(), StringComparison.Ordinal);

    // An administrator and the "Reader" role it made, which grants reading projects.
    private static async Task<(TestSession Admin, RoleSummary Reader)> AdministratorWithReaderRoleAsync(IdentityTestHost host)
    {
        var admin = await host.SignInAdministratorAsync();
        return (admin, await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead));
    }
}
