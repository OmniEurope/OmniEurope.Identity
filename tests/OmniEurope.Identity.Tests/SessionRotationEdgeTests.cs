using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;
using OmniEurope.Identity.Internal;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

/// <summary>Refresh and logout edges: unknown cookies, accounts changed by the application, and exchanges that interleave.</summary>
public sealed class SessionRotationEdgeTests
{
    [Fact]
    public async Task A_cookie_the_server_never_issued_answers_session_expired_and_clears_the_cookie()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("unknown-cookie@example.test");

        var response = await Refresh(host, SecureTokens.Create());

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.Null(await RevokedAtAsync(host));
        Assert.Equal(HttpStatusCode.OK, (await Refresh(host, session.Cookie)).StatusCode);
    }

    [Fact]
    public async Task Logout_without_a_cookie_clears_the_cookie_and_closes_no_session()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("no-cookie-logout@example.test");

        var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Logout, guard: true);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.Null(await RevokedAtAsync(host));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task An_account_the_application_disabled_in_the_database_cannot_refresh_and_its_session_is_revoked()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("disabled-in-db@example.test");
        // The application flips the flag itself, without the administration route that also closes the sessions.
        await host.WithDbAsync(db => db.Set<OmniUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.IsDisabled, true), TestContext.Current.CancellationToken));

        var response = await Refresh(host, session.Cookie);

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.NotNull(await RevokedAtAsync(host));
        Assert.Empty(await LiveRefreshTokenHashesAsync(host));
    }

    [Fact]
    public async Task An_account_deleted_while_its_refresh_runs_answers_session_expired_and_issues_nothing()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("deleted-mid-refresh@example.test");
        // The application deletes the account after the refresh found the session, before it loads the user.
        hook.Arm(CommandHook.Selects("users"), () => host.WithDbAsync(db => db.Set<OmniUser>().ExecuteDeleteAsync(TestContext.Current.CancellationToken)));

        var response = await Refresh(host, session.Cookie);

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<OmniRefreshToken>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_refresh_that_loses_the_exchange_to_a_concurrent_one_gets_only_an_access_token_and_leaves_the_cookie_to_the_winner()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("lost-exchange@example.test");
        HttpResponseMessage? winner = null;
        // A second tab presents the same cookie and exchanges it after this request saved its successor, before it claims the token.
        hook.Arm(CommandHook.Updates("refresh_tokens", "UsedAt", "ReplacedByTokenId"), async () => winner = await Refresh(host, session.Cookie));

        var loser = await Refresh(host, session.Cookie);

        Assert.Equal(1, hook.Fired);
        Assert.NotNull(winner);
        var winnerCookie = CookieOf(winner)!.Value;
        var loserAccess = await ReadAsync<AccessTokenResponse>(loser);
        Assert.Null(CookieOf(loser));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, loserAccess.AccessToken)).StatusCode);
        // The successor the loser saved was never handed out: it is deleted and the winner's token is the only live one.
        Assert.Equal([SecureTokens.Hash(winnerCookie)], await LiveRefreshTokenHashesAsync(host));
        Assert.Equal(2, await host.WithDbAsync(db => db.Set<OmniRefreshToken>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.Null(await RevokedAtAsync(host));
        Assert.Equal(HttpStatusCode.OK, (await Refresh(host, winnerCookie)).StatusCode);
    }

    [Fact]
    public async Task A_retry_within_the_grace_while_the_holder_uses_the_successor_revokes_the_session()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("copied-retry@example.test");
        var successor = CookieOf(await Refresh(host, session.Cookie))!.Value;
        host.Time.Advance(TimeSpan.FromSeconds(5));
        HttpResponseMessage? holder = null;
        // The holder of the successor uses it after the retry moved the exchanged token, before the retry withdraws that successor.
        hook.Arm(CommandHook.Updates("refresh_tokens", "UsedAt"), async () => holder = await Refresh(host, successor));

        var retry = await Refresh(host, session.Cookie);

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(retry, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(retry)!.Value);
        Assert.NotNull(await RevokedAtAsync(host));
        Assert.NotNull(holder);
        Assert.Equal(HttpStatusCode.OK, holder.StatusCode);
        // The retry's replacement was never handed out; the holder's new token dies with the session.
        Assert.Equal(3, await host.WithDbAsync(db => db.Set<OmniRefreshToken>().CountAsync(TestContext.Current.CancellationToken)));
        await AssertProblemAsync(await Refresh(host, CookieOf(holder)!.Value), HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task A_retry_within_the_grace_that_loses_the_move_to_a_concurrent_retry_gets_only_an_access_token()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("two-retries@example.test");
        Assert.NotNull(CookieOf(await Refresh(host, session.Cookie)));
        host.Time.Advance(TimeSpan.FromSeconds(5));
        HttpResponseMessage? winner = null;
        // A second retry of the same exchanged token replaces the successor after this retry read it, before this retry moves the token.
        hook.Arm(CommandHook.Updates("refresh_tokens", "ReplacedByTokenId"), async () => winner = await Refresh(host, session.Cookie));

        var loser = await Refresh(host, session.Cookie);

        Assert.Equal(1, hook.Fired);
        Assert.NotNull(winner);
        Assert.Equal(HttpStatusCode.OK, winner.StatusCode);
        var winnerCookie = CookieOf(winner)!.Value;
        var loserAccess = await ReadAsync<AccessTokenResponse>(loser);
        Assert.Null(CookieOf(loser));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, loserAccess.AccessToken)).StatusCode);
        // The loser's replacement was never handed out: it is deleted, and the winner's token is the only live one.
        Assert.Equal([SecureTokens.Hash(winnerCookie)], await LiveRefreshTokenHashesAsync(host));
        Assert.Equal(3, await host.WithDbAsync(db => db.Set<OmniRefreshToken>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.Null(await RevokedAtAsync(host));
        Assert.Equal(HttpStatusCode.OK, (await Refresh(host, winnerCookie)).StatusCode);
    }

    private static Task<HttpResponseMessage> Refresh(IdentityTestHost host, string cookie) =>
        host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: cookie, guard: true);

    private static Task<DateTime?> RevokedAtAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<OmniSession>().Select(session => session.RevokedAt).SingleAsync(TestContext.Current.CancellationToken));

    private static Task<List<string>> LiveRefreshTokenHashesAsync(IdentityTestHost host) =>
        host.WithDbAsync(async db =>
        {
            var revoked = await db.Set<OmniSession>().Where(session => session.RevokedAt != null).Select(session => session.Id)
                .ToListAsync(TestContext.Current.CancellationToken);
            return await db.Set<OmniRefreshToken>().Where(token => token.UsedAt == null && !revoked.Contains(token.SessionId))
                .Select(token => token.TokenHash).ToListAsync(TestContext.Current.CancellationToken);
        });
}
