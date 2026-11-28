using System.Net;
using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

public sealed class AdminTests
{
    [Theory]
    [InlineData("GET", IdentityRoutes.Users)]
    [InlineData("GET", IdentityRoutes.Roles)]
    [InlineData("GET", IdentityRoutes.Permissions)]
    [InlineData("POST", IdentityRoutes.Roles)]
    [InlineData("POST", IdentityRoutes.RoleAssignments)]
    public async Task Admin_endpoints_refuse_a_signed_in_user_who_is_not_administrator(string method, string route)
    {
        await using var host = await StartAsync();
        var user = await host.SignInAsync("plain@example.test");

        var response = await host.SendAsync(new HttpMethod(method), route, method == "POST" ? new SaveRoleRequest("x", []) : null, user.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task Admin_endpoints_refuse_anonymous_requests()
    {
        await using var host = await StartAsync();

        var response = await host.GetAsync(IdentityRoutes.Users);

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task An_administrator_lists_searches_and_pages_users()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        foreach (var name in new[] { "zoe", "yann", "xavier" })
        {
            await host.RegisterAsync($"{name}@example.test", displayName: name);
        }

        var all = await ReadAsync<PagedResult<UserSummary>>(await host.GetAsync($"{IdentityRoutes.Users}?skip=1&take=2", admin.AccessToken));
        var search = await ReadAsync<PagedResult<UserSummary>>(await host.GetAsync($"{IdentityRoutes.Users}?search=YANN", admin.AccessToken));

        Assert.Equal(4, all.Total);
        Assert.Equal(["xavier@example.test", "yann@example.test"], all.Items.Select(user => user.Email));
        Assert.Equal("yann@example.test", Assert.Single(search.Items).Email);
    }

    [Fact]
    public async Task An_administrator_disables_and_enables_an_account()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        var user = await host.RegisterAsync("toggle@example.test");

        await host.PostAsync(Route(IdentityRoutes.UserDisable, user.Id), null, admin.AccessToken);
        var disabledLogin = await host.LoginAsync("toggle@example.test");
        var enabled = await ReadAsync<UserSummary>(await host.PostAsync(Route(IdentityRoutes.UserEnable, user.Id), null, admin.AccessToken));

        await AssertProblemAsync(disabledLogin, HttpStatusCode.Forbidden, IdentityErrorCodes.AccountDisabled);
        Assert.False(enabled.IsDisabled);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("toggle@example.test")).StatusCode);
    }

    [Fact]
    public async Task An_administrator_cannot_disable_themselves_or_remove_their_own_flag()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();

        var disable = await host.PostAsync(Route(IdentityRoutes.UserDisable, admin.UserId), null, admin.AccessToken);
        var unflag = await host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, admin.UserId), null, admin.AccessToken);

        await AssertProblemAsync(disable, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(unflag, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.True(await host.WithDbAsync(db => db.Set<OmniUser>().Where(u => u.Id == admin.UserId).Select(u => u.IsAdministrator).SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task An_administrator_gives_and_removes_the_administrator_flag_with_immediate_effect()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("promoted@example.test");

        var promoted = await ReadAsync<UserSummary>(await host.PostAsync(Route(IdentityRoutes.UserAdministrator, user.UserId), null, admin.AccessToken));
        var asAdmin = await host.GetAsync(IdentityRoutes.Users, user.AccessToken);
        await host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, user.UserId), null, admin.AccessToken);
        var demoted = await host.GetAsync(IdentityRoutes.Users, user.AccessToken);

        Assert.True(promoted.IsAdministrator);
        Assert.Equal(HttpStatusCode.OK, asAdmin.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, demoted.StatusCode);
    }

    [Fact]
    public async Task An_administrator_sends_a_reset_link()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.RegisterAsync("forgetful@example.test");

        var response = await host.PostAsync(Route(IdentityRoutes.UserPasswordReset, user.Id), null, admin.AccessToken);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.StartsWith(PublicBaseUrl, host.Email!.Last("reset", "forgetful@example.test").Link, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sending_a_reset_link_without_an_email_sender_says_the_feature_is_off()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        var user = await host.RegisterAsync("nolink@example.test");

        var response = await host.PostAsync(Route(IdentityRoutes.UserPasswordReset, user.Id), null, admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
    }

    [Fact]
    public async Task Unknown_user_answers_not_found()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();

        var response = await host.PostAsync(Route(IdentityRoutes.UserDisable, Guid.NewGuid()), null, admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
    }

    [Fact]
    public async Task A_bootstrap_address_becomes_administrator_at_registration()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.BootstrapAdministrators.Add("Boss@Example.test") });

        var boss = await host.RegisterAsync("boss@example.test");
        var other = await host.RegisterAsync("staff@example.test");

        Assert.True(boss.IsAdministrator);
        Assert.False(other.IsAdministrator);
    }

    [Fact]
    public async Task A_bootstrap_address_waits_for_the_confirmation_when_it_is_required()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.BootstrapAdministrators.Add("chief@example.test") });

        var registered = await host.RegisterAsync("chief@example.test");
        await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", "chief@example.test").Token));
        var session = await host.SignInAsync("chief@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        Assert.False(registered.IsAdministrator);
        Assert.True(me.IsAdministrator);
    }

    [Fact]
    public async Task A_bootstrap_address_with_an_existing_account_becomes_administrator_at_startup()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = o => o.BootstrapAdministrators.Add("existing@example.test"),
            Seed = async db =>
            {
                db.Add(new OmniUser
                {
                    Id = Guid.NewGuid(), Email = "existing@example.test", NormalizedEmail = "EXISTING@EXAMPLE.TEST", DisplayName = "Existing",
                    PasswordHash = new IdentityPasswordHasher().HashPassword(Password), CreatedAt = DateTime.UtcNow,
                });
                await db.SaveChangesAsync();
            },
        });

        var stored = await host.WithDbAsync(db => db.Set<OmniUser>().SingleAsync(TestContext.Current.CancellationToken));

        Assert.True(stored.IsAdministrator);
    }

    private static string Route(string template, Guid userId) => template.Replace("{userId}", userId.ToString(), StringComparison.Ordinal);
}
