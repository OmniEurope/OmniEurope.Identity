using System.Net;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

public sealed class RegistrationAndLoginTests
{
    [Fact]
    public async Task Register_then_login_then_me_returns_the_profile()
    {
        await using var host = await StartAsync();

        var registered = await host.RegisterAsync("Alice@Example.test", displayName: "Alice");
        var session = await host.SignInAsync("alice@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        Assert.Equal(registered.Id, me.Id);
        Assert.Equal("Alice@Example.test", me.Email);
        Assert.Equal("Alice", me.DisplayName);
        Assert.False(me.IsAdministrator);
        Assert.Empty(me.Organizations);
    }

    [Fact]
    public async Task Login_body_carries_the_access_token_but_never_the_refresh_token()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("bob@example.test");

        var response = await host.LoginAsync("bob@example.test");
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var cookie = CookieOf(response)!;

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("accessToken", body, StringComparison.Ordinal);
        Assert.DoesNotContain(cookie.Value, body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wrong_password_and_unknown_email_get_the_same_answer()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("carol@example.test");

        var wrongPassword = await host.LoginAsync("carol@example.test", "not-the-password");
        var unknownEmail = await host.LoginAsync("nobody@example.test", "not-the-password");

        var wrongTitle = await AssertProblemAsync(wrongPassword, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        var unknownTitle = await AssertProblemAsync(unknownEmail, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(wrongTitle, unknownTitle);
        Assert.Null(CookieOf(wrongPassword));
        Assert.Null(CookieOf(unknownEmail));
    }

    [Fact]
    public async Task Registering_an_address_twice_is_refused_whatever_the_case()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("dave@example.test");

        var again = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("DAVE@example.test", Password, "Other"));

        await AssertProblemAsync(again, HttpStatusCode.Conflict, IdentityErrorCodes.EmailTaken);
        Assert.Equal(1, await host.WithDbAsync(db => Task.FromResult(db.Set<Data.OmniUser>().Count())));
    }

    [Theory]
    [InlineData("short")]
    [InlineData(null)]
    public async Task A_password_shorter_than_the_minimum_is_refused(string? password)
    {
        await using var host = await StartAsync();

        var response = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("erin@example.test", password!, "Erin"));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword);
    }

    [Fact]
    public async Task A_password_longer_than_128_characters_is_refused()
    {
        await using var host = await StartAsync();

        var response = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("frank@example.test", new string('x', 129), "Frank"));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword);
    }

    [Fact]
    public async Task An_invalid_email_is_refused()
    {
        await using var host = await StartAsync();

        var response = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("not an address", Password, "Gina"));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    [Fact]
    public async Task Registration_closed_refuses_new_accounts()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.RegistrationOpen = false });

        var response = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("hank@example.test", Password, "Hank"));

        await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.RegistrationClosed);
    }

    [Fact]
    public async Task Features_describe_the_configuration()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.Passwords.MinimumLength = 12;
                options.Organizations.Enabled = true;
                options.AuthorizationMode = IdentityAuthorizationMode.Roles;
            },
        });

        var features = await ReadAsync<IdentityFeatures>(await host.GetAsync(IdentityRoutes.Features));

        Assert.Equal(new IdentityFeatures(true, false, false, true, IdentityAuthorizationMode.Roles, true, 12), features);
    }

    [Fact]
    public async Task Features_report_reset_and_confirmation_when_an_email_sender_is_registered()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });

        var features = await ReadAsync<IdentityFeatures>(await host.GetAsync(IdentityRoutes.Features));

        Assert.True(features.PasswordResetAvailable);
        Assert.True(features.EmailConfirmationRequired);
    }

    [Fact]
    public async Task Me_without_a_token_answers_401_problem_details()
    {
        await using var host = await StartAsync();

        var response = await host.GetAsync(IdentityRoutes.Me);

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task Profile_update_changes_the_display_name()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("ivy@example.test");

        var updated = await ReadAsync<UserProfile>(
            await host.SendAsync(HttpMethod.Put, IdentityRoutes.Me, new UpdateProfileRequest("  Ivy Renamed "), session.AccessToken));
        var empty = await host.SendAsync(HttpMethod.Put, IdentityRoutes.Me, new UpdateProfileRequest(" "), session.AccessToken);

        Assert.Equal("Ivy Renamed", updated.DisplayName);
        await AssertProblemAsync(empty, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }
}
