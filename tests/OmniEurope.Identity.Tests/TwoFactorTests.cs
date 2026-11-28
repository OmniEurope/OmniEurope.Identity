using System.Net;
using System.Text;
using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;
using OmniEurope.Identity.Internal;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

public sealed class TwoFactorTests
{
    [Theory]
    [InlineData(59, "94287082")]
    [InlineData(1111111109, "07081804")]
    [InlineData(1234567890, "89005924")]
    [InlineData(20000000000, "65353130")]
    public void The_algorithm_matches_the_rfc_6238_sha1_vectors(long unixSeconds, string expected)
    {
        var secret = Encoding.ASCII.GetBytes("12345678901234567890");

        var code = TotpAlgorithm.Compute(secret, unixSeconds / TotpAlgorithm.StepSeconds, digits: 8);

        Assert.Equal(expected, code);
    }

    [Fact]
    public void Base32_round_trips()
    {
        var data = Encoding.ASCII.GetBytes("12345678901234567890");

        var encoded = Base32.Encode(data);

        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", encoded);
        Assert.Equal(data, Base32.Decode(encoded));
    }

    [Fact]
    public async Task Setup_returns_a_key_and_an_otpauth_uri_and_stores_the_secret_encrypted()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("setup@example.test");

        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));
        var stored = await host.WithDbAsync(db => db.Set<OmniUser>().Select(user => user.TwoFactorSecret).SingleAsync(TestContext.Current.CancellationToken));

        Assert.StartsWith("otpauth://totp/OmniEurope.Identity:setup%40example.test?secret=", setup.AuthenticatorUri, StringComparison.Ordinal);
        Assert.Contains("&digits=6&period=30", setup.AuthenticatorUri, StringComparison.Ordinal);
        Assert.Equal(20, Secret(setup).Length);
        Assert.NotNull(stored);
        Assert.DoesNotContain(setup.SharedKey.Replace(" ", string.Empty, StringComparison.Ordinal), stored, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Enable_needs_a_right_code_and_returns_ten_recovery_codes()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("enable@example.test");
        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));

        var wrong = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest("000000"), session.AccessToken);
        var right = await ReadAsync<RecoveryCodesResponse>(
            await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup)), session.AccessToken));
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Equal(10, right.Codes.Count);
        Assert.Equal(10, right.Codes.Distinct().Count());
        Assert.True(me.TwoFactorEnabled);
    }

    [Fact]
    public async Task Sign_in_asks_for_the_code_and_refuses_a_wrong_one_and_a_replayed_step()
    {
        await using var host = await StartAsync();
        var (setup, _) = await EnableAsync(host, "login@example.test");

        var step = await host.LoginAsync("login@example.test");
        var challenge = await ReadAsync<LoginResult>(step);
        var wrong = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, "123456"));
        var replayed = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, CodeNow(host, setup)));

        Assert.True(challenge.RequiresTwoFactor);
        Assert.Null(challenge.AccessToken);
        Assert.Null(CookieOf(step));
        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        await AssertProblemAsync(replayed, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);

        host.Time.Advance(TimeSpan.FromSeconds(30));
        var accepted = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, CodeNow(host, setup)));
        var result = await ReadAsync<LoginResult>(accepted);
        var tokenReused = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, CodeNow(host, setup)));

        Assert.False(result.RequiresTwoFactor);
        Assert.NotNull(CookieOf(accepted));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, result.AccessToken)).StatusCode);
        await AssertProblemAsync(tokenReused, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    [Fact]
    public async Task The_same_code_cannot_open_a_second_session()
    {
        await using var host = await StartAsync();
        var (setup, _) = await EnableAsync(host, "twice@example.test");
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var code = CodeNow(host, setup);

        var first = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "twice@example.test"), code));
        var second = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "twice@example.test"), code));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        await AssertProblemAsync(second, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
    }

    [Fact]
    public async Task A_recovery_code_works_once()
    {
        await using var host = await StartAsync();
        var (_, codes) = await EnableAsync(host, "recovery@example.test");

        var first = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "recovery@example.test"), codes[3].ToLowerInvariant()));
        var second = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "recovery@example.test"), codes[3]));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        await AssertProblemAsync(second, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Equal(9, await host.WithDbAsync(db => db.Set<OmniRecoveryCode>().CountAsync(code => code.UsedAt == null, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task The_challenge_token_expires()
    {
        await using var host = await StartAsync();
        var (setup, _) = await EnableAsync(host, "slow@example.test");
        var challenge = await ChallengeAsync(host, "slow@example.test");

        host.Time.Advance(TimeSpan.FromMinutes(6));
        var response = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    [Fact]
    public async Task Wrong_codes_count_toward_the_lockout()
    {
        await using var host = await StartAsync();
        var (setup, _) = await EnableAsync(host, "brute@example.test");
        var challenge = await ChallengeAsync(host, "brute@example.test");

        for (var attempt = 0; attempt < 5; attempt++)
        {
            await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, "999999"));
        }

        host.Time.Advance(TimeSpan.FromSeconds(30));
        var locked = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));

        await AssertProblemAsync(locked, HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);
    }

    [Fact]
    public async Task Disabling_needs_the_password()
    {
        await using var host = await StartAsync();
        var (setup, _) = await EnableAsync(host, "off@example.test");
        var session = await SignInWithCodeAsync(host, "off@example.test", setup);

        var wrong = await host.PostAsync(IdentityRoutes.TwoFactorDisable, new TwoFactorDisableRequest("not-the-password"), session);
        var right = await host.PostAsync(IdentityRoutes.TwoFactorDisable, new TwoFactorDisableRequest(Password), session);
        var login = await ReadAsync<LoginResult>(await host.LoginAsync("off@example.test"));

        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.NoContent, right.StatusCode);
        Assert.False(login.RequiresTwoFactor);
        Assert.NotNull(login.AccessToken);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<OmniRecoveryCode>().CountAsync(TestContext.Current.CancellationToken)));
    }

    private static async Task<(TwoFactorSetupResponse Setup, IReadOnlyList<string> Codes)> EnableAsync(IdentityTestHost host, string email)
    {
        var session = await host.SignInAsync(email);
        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));
        var codes = await ReadAsync<RecoveryCodesResponse>(
            await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup)), session.AccessToken));
        return (setup, codes.Codes);
    }

    private static async Task<string> ChallengeAsync(IdentityTestHost host, string email)
    {
        var challenge = await ReadAsync<LoginResult>(await host.LoginAsync(email));
        Assert.True(challenge.RequiresTwoFactor);
        return challenge.TwoFactorToken!;
    }

    private static async Task<string> SignInWithCodeAsync(IdentityTestHost host, string email, TwoFactorSetupResponse setup)
    {
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var response = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, email), CodeNow(host, setup)));
        return (await ReadAsync<LoginResult>(response)).AccessToken!;
    }

    private static byte[] Secret(TwoFactorSetupResponse setup) => Base32.Decode(setup.SharedKey);

    private static string CodeNow(IdentityTestHost host, TwoFactorSetupResponse setup) =>
        TotpAlgorithm.Compute(Secret(setup), TotpAlgorithm.StepAt(host.Time.GetUtcNow()));
}
