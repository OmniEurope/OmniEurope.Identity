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

    // Every request starts by loading the accounts and the roles, tracked, on the context the package uses.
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
            await next(context);
        }),
    };

    private static Task<int> ChangeAsync(
        IdentityTestHost host, Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<LyraUser>> change) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Email == Email).ExecuteUpdateAsync(change, TestContext.Current.CancellationToken));

    private static string Route(string template, string parameter, Guid id) => template.Replace(parameter, id.ToString(), StringComparison.Ordinal);
}
