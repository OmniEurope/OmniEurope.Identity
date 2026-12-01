using System.Net;
using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

public sealed class SessionTests
{
    [Fact]
    public async Task The_session_cookie_is_http_only_secure_strict_and_scoped_to_the_session_routes()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("cookie@example.test");

        var cookie = CookieOf(await host.LoginAsync("cookie@example.test"))!;

        Assert.True(cookie.Attributes.ContainsKey("httponly"));
        Assert.True(cookie.Attributes.ContainsKey("secure"));
        Assert.Equal("strict", cookie.Attributes["samesite"], ignoreCase: true);
        Assert.Equal($"{Prefix}/session", cookie.Attributes["path"]);
        Assert.True(cookie.Value.Length >= 43, "32 random bytes in base64url");
    }

    [Fact]
    public async Task The_refresh_token_is_stored_only_as_a_hash()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("hash@example.test");

        var stored = await host.WithDbAsync(db => db.Set<OmniRefreshToken>().SingleAsync(TestContext.Current.CancellationToken));

        Assert.NotEqual(session.Cookie, stored.TokenHash);
        Assert.Equal(64, stored.TokenHash.Length);
    }

    [Fact]
    public async Task Refresh_rotates_the_cookie_and_answers_a_working_access_token()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("rotate@example.test");

        var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        var refreshed = await ReadAsync<AccessTokenResponse>(response);
        var newCookie = CookieOf(response)!;

        Assert.NotEqual(session.Cookie, newCookie.Value);
        Assert.Equal(host.Time.GetUtcNow().AddMinutes(15).ToUnixTimeSeconds(), refreshed.ExpiresAt.ToUnixTimeSeconds());
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, refreshed.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Reusing_a_rotated_cookie_after_the_grace_fails_and_revokes_the_whole_session()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("reuse@example.test");
        var rotated = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        var current = CookieOf(rotated)!.Value;
        var currentAccess = (await ReadAsync<AccessTokenResponse>(rotated)).AccessToken;
        host.Time.Advance(TimeSpan.FromSeconds(21));

        var replay = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        var afterReplay = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: current, guard: true);

        await AssertProblemAsync(replay, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        await AssertProblemAsync(afterReplay, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(IdentityRoutes.Me, currentAccess)).StatusCode);
        Assert.NotNull(await host.WithDbAsync(db => db.Set<OmniSession>().Select(s => s.RevokedAt).SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_retry_within_the_grace_after_a_lost_answer_gets_a_new_cookie_whose_token_keeps_the_session()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("lost@example.test");
        // The answer of this exchange never reaches the browser, which keeps the old cookie and retries with it.
        var lost = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        Assert.Equal(HttpStatusCode.OK, lost.StatusCode);
        host.Time.Advance(TimeSpan.FromSeconds(5));

        var retry = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        var retryAccess = await ReadAsync<AccessTokenResponse>(retry);
        var replacement = CookieOf(retry);
        var live = await LiveRefreshTokenHashesAsync(host);
        host.Time.Advance(TimeSpan.FromMinutes(10));
        var next = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: replacement?.Value, guard: true);

        Assert.NotNull(replacement);
        Assert.NotEqual(session.Cookie, replacement.Value);
        Assert.NotEqual(CookieOf(lost)!.Value, replacement.Value);
        Assert.Equal([Internal.SecureTokens.Hash(replacement.Value)], live);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, retryAccess.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
        Assert.NotNull(CookieOf(next));
        Assert.Null(await host.WithDbAsync(db => db.Set<OmniSession>().Select(s => s.RevokedAt).SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task The_successor_replaced_by_a_retry_within_the_grace_can_no_longer_be_used()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("replaced@example.test");
        var replaced = CookieOf(await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true))!.Value;
        host.Time.Advance(TimeSpan.FromSeconds(5));
        var retry = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);

        var withdrawn = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: replaced, guard: true);

        await AssertProblemAsync(withdrawn, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.NotNull(await host.WithDbAsync(db => db.Set<OmniSession>().Select(s => s.RevokedAt).SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Parallel_retries_within_the_grace_leave_one_live_refresh_token_and_it_is_the_one_a_cookie_carries()
    {
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true });
        var session = await host.SignInAsync("parallel-retries@example.test");
        Assert.Equal(HttpStatusCode.OK, (await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true)).StatusCode);
        host.Time.Advance(TimeSpan.FromSeconds(5));

        var retries = await Task.WhenAll(Enumerable.Range(0, 8)
            .Select(_ => Task.Run(() => host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true))));
        var cookies = retries.Select(CookieOf).OfType<SetCookie>().Select(cookie => cookie.Value).ToList();
        var live = await LiveRefreshTokenHashesAsync(host);

        Assert.All(retries, retry => Assert.Equal(HttpStatusCode.OK, retry.StatusCode));
        Assert.NotEmpty(cookies);
        var single = Assert.Single(live);
        Assert.Contains(single, cookies.Select(Internal.SecureTokens.Hash));
        Assert.Null(await host.WithDbAsync(db => db.Set<OmniSession>().Select(s => s.RevokedAt).SingleAsync(TestContext.Current.CancellationToken)));
        var holder = cookies.Single(cookie => Internal.SecureTokens.Hash(cookie) == single);
        Assert.Equal(HttpStatusCode.OK, (await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: holder, guard: true)).StatusCode);
    }

    [Fact]
    public async Task A_second_use_after_the_successor_was_used_revokes_the_session_even_within_the_grace()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("copied@example.test");
        var first = CookieOf(await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true))!.Value;
        var second = CookieOf(await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: first, guard: true))!.Value;

        var replay = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        var afterReplay = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: second, guard: true);

        await AssertProblemAsync(replay, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        await AssertProblemAsync(afterReplay, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.NotNull(await host.WithDbAsync(db => db.Set<OmniSession>().Select(s => s.RevokedAt).SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_zero_grace_revokes_at_the_first_second_use()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Sessions.ReuseGrace = TimeSpan.Zero });
        var session = await host.SignInAsync("strict@example.test");
        var successor = CookieOf(await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true))!.Value;

        var replay = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        var afterReplay = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: successor, guard: true);

        await AssertProblemAsync(replay, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        await AssertProblemAsync(afterReplay, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task Refresh_without_the_guard_header_is_refused_and_keeps_the_token_usable()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("guard@example.test");

        var unguarded = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie);
        var guarded = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);

        await AssertProblemAsync(unguarded, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(HttpStatusCode.OK, guarded.StatusCode);
    }

    [Fact]
    public async Task Refresh_without_a_cookie_answers_no_content_and_sets_no_cookie()
    {
        await using var host = await StartAsync();

        // An anonymous visitor has no session to renew: that is not an error, so the browser console stays clean.
        var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, guard: true);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null(CookieOf(response));
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Refresh_without_a_cookie_still_needs_the_guard_header()
    {
        await using var host = await StartAsync();

        var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    [Fact]
    public async Task Logout_revokes_the_session_the_cookie_and_the_access_token()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("logout@example.test");

        var logout = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Logout, cookie: session.Cookie, guard: true);
        var refresh = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true);
        var me = await host.GetAsync(IdentityRoutes.Me, session.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Equal(string.Empty, CookieOf(logout)!.Value);
        await AssertProblemAsync(refresh, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        await AssertProblemAsync(me, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task Logout_needs_the_guard_header()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("logout-guard@example.test");

        var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Logout, cookie: session.Cookie);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task An_expired_access_token_is_refused_and_a_refresh_gives_a_new_one()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("expire@example.test");

        host.Time.Advance(TimeSpan.FromMinutes(16));
        var expired = await host.GetAsync(IdentityRoutes.Me, session.AccessToken);
        var refreshed = await ReadAsync<AccessTokenResponse>(await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: session.Cookie, guard: true));

        await AssertProblemAsync(expired, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, refreshed.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task A_token_signed_with_another_key_is_refused()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("forged@example.test");
        var parts = session.AccessToken.Split('.');
        var forged = $"{parts[0]}.{parts[1]}.{new string('A', parts[2].Length)}";

        var response = await host.GetAsync(IdentityRoutes.Me, forged);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task The_session_ends_at_its_absolute_lifetime_even_when_used()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.Sessions.AbsoluteLifetime = TimeSpan.FromHours(2);
                options.Sessions.IdleTimeout = TimeSpan.FromHours(1);
            },
        });
        var session = await host.SignInAsync("absolute@example.test");
        var cookie = session.Cookie;

        for (var hour = 0; hour < 2; hour++)
        {
            host.Time.Advance(TimeSpan.FromMinutes(50));
            var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: cookie, guard: true);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            cookie = CookieOf(response)!.Value;
        }

        host.Time.Advance(TimeSpan.FromMinutes(25));
        var late = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: cookie, guard: true);

        await AssertProblemAsync(late, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task Disabling_a_user_refuses_the_access_token_and_the_refresh_at_once()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("disabled@example.test");

        var disable = await host.PostAsync(IdentityRoutes.UserDisable.Replace("{userId}", user.UserId.ToString(), StringComparison.Ordinal), null, admin.AccessToken);
        var me = await host.GetAsync(IdentityRoutes.Me, user.AccessToken);
        var refresh = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: user.Cookie, guard: true);
        var login = await host.LoginAsync("disabled@example.test");

        Assert.True((await ReadAsync<UserSummary>(disable)).IsDisabled);
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        await AssertProblemAsync(refresh, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        await AssertProblemAsync(login, HttpStatusCode.Forbidden, IdentityErrorCodes.AccountDisabled);
    }

    // Hashes of the refresh tokens still exchangeable: unused and not expired.
    private static Task<List<string>> LiveRefreshTokenHashesAsync(IdentityTestHost host)
    {
        var now = host.Time.GetUtcNow().UtcDateTime;
        return host.WithDbAsync(db => db.Set<OmniRefreshToken>().AsNoTracking().Where(token => token.UsedAt == null && token.ExpiresAt > now)
            .Select(token => token.TokenHash).ToListAsync(TestContext.Current.CancellationToken));
    }
}
