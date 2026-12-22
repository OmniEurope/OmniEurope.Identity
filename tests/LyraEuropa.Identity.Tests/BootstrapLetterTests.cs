using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Distinct letters outside ASCII share one upper case, so distinct mailboxes share one normalized address. Such an account is found by
/// that address, but the administrator flag goes only to the account of the listed address itself, case ignored, on every path that gives it.
/// </summary>
public sealed class BootstrapLetterTests(ITestOutputHelper output)
{
    private const string FinalSigma = "boss@\u03bd\u03af\u03ba\u03bf\u03c2.test";
    private const string Sigma = "boss@\u03bd\u03af\u03ba\u03bf\u03c3.test";
    private const string CapitalSigma = "BOSS@\u039d\u038a\u039a\u039f\u03a3.TEST";

    public enum GivenAt
    {
        Confirmation,
        PasswordReset,
        SignIn,
        Startup,
    }

    // The listed address, then the one of the account.
    public static TheoryData<GivenAt, string, string> OtherMailboxes => OnEveryPath(
        (FinalSigma, Sigma),
        (Sigma, FinalSigma),
        (CapitalSigma, FinalSigma),
        ("\u03bcaria@example.test", "\u00b5aria@example.test"),
        ("\u00b5aria@example.test", "\u03bcaria@example.test"),
        ("\u03b2oss@example.test", "\u03d0oss@example.test"),
        ("\u0432\u043e\u0432\u0430@example.test", "\u1c80\u043e\u0432\u0430@example.test"));

    public static TheoryData<GivenAt, string, string> SameMailboxes => OnEveryPath(
        ("boss@example.test", "boss@example.test"),
        (" Boss@Example.TEST ", "bOSS@example.test"),
        (FinalSigma, FinalSigma),
        (FinalSigma, "BOSS@\u039d\u038a\u039a\u039f\u03c2.test"),
        (CapitalSigma, Sigma),
        (Sigma, CapitalSigma),
        ("\u00c9L\u00c8VE@example.test", "\u00e9l\u00e8ve@example.test"),
        ("\u0412\u043e\u0432\u0430@example.test", "\u0432\u043e\u0432\u0430@example.test"));

    [Theory]
    [MemberData(nameof(OtherMailboxes))]
    public async Task The_account_of_another_mailbox_is_never_promoted(GivenAt path, string listed, string account)
    {
        Assert.Equal(InputRules.NormalizeEmail(listed), InputRules.NormalizeEmail(account));

        var stored = await AfterAsync(path, listed, account);

        Assert.Equal((true, false, null), (stored.EmailConfirmed, stored.IsAdministrator, stored.BootstrapAppliedAt));
    }

    [Theory]
    [MemberData(nameof(SameMailboxes))]
    public async Task The_account_of_the_listed_address_is_promoted_whatever_the_case(GivenAt path, string listed, string account)
    {
        var stored = await AfterAsync(path, listed, account);

        Assert.True(stored.IsAdministrator);
        Assert.NotNull(stored.BootstrapAppliedAt);
    }

    // Every character of Unicode: what still matches is one small letter with its capital, and for four digraphs the form that has a
    // capital only at its beginning.
    [Fact]
    public void Only_the_case_variants_of_one_letter_are_the_same_address()
    {
        var sharingAnUpperCase = Enumerable.Range(0, 0x110000).Where(Rune.IsValid).Select(value => new Rune(value))
            .GroupBy(rune => InputRules.UpperCase(rune.ToString()), StringComparer.Ordinal).Select(group => group.ToList()).Where(group => group.Count > 1).ToList();
        var pairs = sharingAnUpperCase.SelectMany(group => group.SelectMany((first, index) => group.Skip(index + 1).Select(second => (First: first, Second: second)))).ToList();
        var same = pairs.Where(pair => InputRules.IsSameAddress($"a{pair.First}@example.test", $"a{pair.Second}@example.test")).ToList();
        output.WriteLine($"{pairs.Count} pairs share an upper case, {same.Count} are the same address. Apart: "
            + string.Join(" ", pairs.Except(same).Select(pair => $"U+{pair.First.Value:X4}/U+{pair.Second.Value:X4}")));

        Assert.NotEmpty(same);
        Assert.All(same, pair => Assert.Equal(Rune.ToLowerInvariant(pair.First), Rune.ToLowerInvariant(pair.Second)));
        Assert.DoesNotContain(same, pair => Rune.IsLower(pair.First) && Rune.IsLower(pair.Second));
        Assert.DoesNotContain(same, pair => Rune.IsUpper(pair.First) && Rune.IsUpper(pair.Second));
        Assert.Equal(
            [0x01C4, 0x01C5, 0x01C6, 0x01C7, 0x01C8, 0x01C9, 0x01CA, 0x01CB, 0x01CC, 0x01F1, 0x01F2, 0x01F3],
            same.SelectMany(pair => new[] { pair.First.Value, pair.Second.Value }).GroupBy(value => value).Where(group => group.Count() > 1).Select(group => group.Key).Order());
    }

    [Fact]
    public async Task Two_addresses_with_one_upper_case_share_one_account_whose_own_mailbox_receives_the_links()
    {
        await using var host = await StartAsync(Settings());
        await host.ConfirmedSignInAsync(Sigma);
        var sentBefore = host.Email!.Sent.Count;

        var registered = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest(FinalSigma, Password, "Boss"));
        var forgotten = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(FinalSigma));

        Assert.Equal((HttpStatusCode.Accepted, HttpStatusCode.Accepted), (registered.StatusCode, forgotten.StatusCode));
        Assert.Equal([Sigma, Sigma], host.Email.Sent.Skip(sentBefore).Select(sent => sent.Email));
        Assert.Equal(1, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Theory]
    [InlineData(FinalSigma, false, true)]
    [InlineData(FinalSigma, true, false)]
    [InlineData(Sigma, false, false)]
    [InlineData("other@example.test", false, false)]
    public async Task The_startup_names_a_refused_account_by_its_identifier_only(string listed, bool alreadyAdministrator, bool warned)
    {
        using var logs = new CapturingLoggerProvider();
        await using var host = await StartAsync(Settings(logs));
        await host.ConfirmedSignInAsync(Sigma);
        await host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.IsAdministrator, alreadyAdministrator), TestContext.Current.CancellationToken));
        List(host, listed);

        await StartUpAgainAsync(host);

        var id = (await UserAsync(host)).Id.ToString();
        var warnings = logs.Entries.Where(entry => entry.Level == LogLevel.Warning && entry.Category.EndsWith(nameof(BootstrapAdministrators), StringComparison.Ordinal)).ToList();
        Assert.Equal(warned ? 1 : 0, warnings.Count);
        Assert.All(warnings, entry => Assert.Contains(id, entry.Message, StringComparison.Ordinal));
        Assert.All(warnings, entry => Assert.DoesNotContain("@", entry.Message, StringComparison.Ordinal));
    }

    private static TheoryData<GivenAt, string, string> OnEveryPath(params (string Listed, string Account)[] addresses)
    {
        var data = new TheoryData<GivenAt, string, string>();
        foreach (var path in Enum.GetValues<GivenAt>())
        {
            foreach (var (listed, account) in addresses)
            {
                data.Add(path, listed, account);
            }
        }

        return data;
    }

    // The address is listed only once the account is ready, so the path under test is the first one that could promote it.
    private static async Task<LyraUser> AfterAsync(GivenAt path, string listed, string account)
    {
        await using var host = await StartAsync(Settings());
        await host.RegisterAsync(account);
        if (path is GivenAt.SignIn or GivenAt.Startup)
        {
            await ConfirmAsync(host, account);
        }

        List(host, listed);
        switch (path)
        {
            case GivenAt.Confirmation:
                await ConfirmAsync(host, account);
                break;
            case GivenAt.PasswordReset:
                await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(account));
                var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(host.Email!.Last("reset", account).Token, "another-long-password"));
                Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
                break;
            case GivenAt.SignIn:
                Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(account)).StatusCode);
                break;
            default:
                await StartUpAgainAsync(host);
                break;
        }

        return await UserAsync(host);
    }

    private static async Task ConfirmAsync(IdentityTestHost host, string account)
    {
        var confirmed = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", account).Token, Password));
        Assert.Equal(HttpStatusCode.NoContent, confirmed.StatusCode);
    }

    private static HostSettings Settings(CapturingLoggerProvider? logs = null) => new()
    {
        ConnectionPerContext = true,
        WithEmailSender = true,
        Services = logs is null ? null : services => services.AddSingleton<ILoggerProvider>(logs),
    };

    private static void List(IdentityTestHost host, string address) =>
        host.App.Services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.BootstrapAdministrators.Add(address);

    private static Task StartUpAgainAsync(IdentityTestHost host) =>
        new IdentityStartupService(host.App.Services.GetRequiredService<IServiceScopeFactory>()).StartAsync(TestContext.Current.CancellationToken);

    private static Task<LyraUser> UserAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
}
