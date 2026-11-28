using System.Net;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

public sealed class EmailFlowTests
{
    private const string NewPassword = "a-brand-new-password";

    [Fact]
    public async Task Forgot_password_answers_202_for_an_unknown_address_and_sends_nothing()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });

        var response = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("ghost@example.test"));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Empty(host.Email!.Sent);
    }

    [Fact]
    public async Task Forgot_password_answers_202_without_an_email_sender()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("nosender@example.test");

        var response = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("nosender@example.test"));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(0, await host.WithDbAsync(db => Task.FromResult(db.Set<Data.OmniUserToken>().Count())));
    }

    [Fact]
    public async Task A_reset_link_works_once_and_closes_every_session()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        var session = await host.SignInAsync("reset@example.test");

        var forgot = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("RESET@example.test"));
        var email = host.Email!.Last("reset", "reset@example.test");
        var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(email.Token, NewPassword));
        var again = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(email.Token, "yet-another-password"));

        Assert.Equal(HttpStatusCode.Accepted, forgot.StatusCode);
        Assert.StartsWith($"{PublicBaseUrl}/account/reset-password?token=", email.Link, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        await AssertProblemAsync(again, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        await AssertProblemAsync(await host.LoginAsync("reset@example.test"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("reset@example.test", NewPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(IdentityRoutes.Me, session.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true)).StatusCode);
    }

    [Fact]
    public async Task A_reset_link_expires_after_one_hour()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        await host.RegisterAsync("late@example.test");
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("late@example.test"));
        var token = host.Email!.Last("reset", "late@example.test").Token;

        host.Time.Advance(TimeSpan.FromMinutes(61));
        var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword));

        await AssertProblemAsync(reset, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    [Fact]
    public async Task A_reset_with_a_weak_password_keeps_the_link_usable()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        await host.RegisterAsync("weak@example.test");
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("weak@example.test"));
        var token = host.Email!.Last("reset", "weak@example.test").Token;

        var weak = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, "short"));
        var strong = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword));

        await AssertProblemAsync(weak, HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword);
        Assert.Equal(HttpStatusCode.NoContent, strong.StatusCode);
    }

    [Fact]
    public async Task Required_confirmation_blocks_sign_in_until_the_link_is_used_once()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("confirm@example.test");
        var email = host.Email!.Last("confirm", "confirm@example.test");

        var before = await host.LoginAsync("confirm@example.test");
        var confirm = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(email.Token));
        var reuse = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(email.Token));
        var after = await host.SignInAsync("confirm@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, after.AccessToken));

        Assert.StartsWith($"{PublicBaseUrl}/account/confirm-email?token=", email.Link, StringComparison.Ordinal);
        await AssertProblemAsync(before, HttpStatusCode.Forbidden, IdentityErrorCodes.EmailNotConfirmed);
        Assert.Null(CookieOf(before));
        Assert.Equal(HttpStatusCode.NoContent, confirm.StatusCode);
        await AssertProblemAsync(reuse, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.True(me.EmailConfirmed);
    }

    [Fact]
    public async Task Email_not_confirmed_is_only_told_after_the_right_password()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("secret@example.test");

        var wrong = await host.LoginAsync("secret@example.test", "not-the-password");

        await AssertProblemAsync(wrong, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
    }

    [Fact]
    public async Task Resend_confirmation_sends_a_new_link_only_to_an_unconfirmed_account()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("resend@example.test");

        var unknown = await host.PostAsync(IdentityRoutes.ResendConfirmation, new ResendConfirmationRequest("unknown@example.test"));
        var known = await host.PostAsync(IdentityRoutes.ResendConfirmation, new ResendConfirmationRequest("resend@example.test"));

        Assert.Equal(HttpStatusCode.Accepted, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, known.StatusCode);
        Assert.Equal(2, host.Email!.Sent.Count(sent => sent.Email == "resend@example.test" && sent.Kind == "confirm"));
        Assert.DoesNotContain(host.Email.Sent, sent => sent.Email == "unknown@example.test");
    }

    [Fact]
    public async Task Optional_confirmation_sends_the_link_but_lets_the_user_sign_in()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        await host.RegisterAsync("optional@example.test");

        var login = await host.LoginAsync("optional@example.test");

        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Single(host.Email!.Sent, sent => sent.Kind == "confirm");
    }
}
