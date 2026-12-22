using System.Text;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The invariant upper case of a few characters is an ASCII letter (the long s, U+017F, becomes S), so two different mailboxes could end up
/// with one normalized address. The case of an address is ignored, its characters are not: a character outside ASCII never becomes an
/// ASCII one, and the account of one mailbox never stands for the other.
/// </summary>
public sealed class AddressCaseTests
{
    private const string Listed = "boss@example.test";
    private const string LongS = "bo\u017f\u017f@example.test";

    // What version 1.0.0 stored for the address with the long s.
    private const string StoredBefore = "BOSS@EXAMPLE.TEST";

    // Every character of Unicode, not a sample: the rule holds for the case tables of the runtime and system the tests run on.
    [Fact]
    public void No_character_outside_ascii_becomes_ascii_and_every_other_one_keeps_its_upper_case()
    {
        var becameAscii = new List<string>();
        var changed = new List<string>();
        for (var value = 0; value <= 0x10FFFF; value++)
        {
            if (!Rune.IsValid(value))
            {
                continue;
            }

            var address = $"a{new Rune(value)}b";
            var before = address.ToUpperInvariant();
            var normalized = InputRules.NormalizeEmail(address);
            var mapsToAscii = value >= 0x80 && before[1..^1].Any(char.IsAscii);
            if (value >= 0x80 && normalized[1..^1].Any(char.IsAscii))
            {
                becameAscii.Add($"U+{value:X4}");
            }

            if (normalized != (mapsToAscii ? $"A{new Rune(value)}B" : before))
            {
                changed.Add($"U+{value:X4}");
            }
        }

        Assert.Empty(becameAscii);
        Assert.Empty(changed);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_address_with_a_long_s_is_never_promoted_for_the_listed_one(bool listedOnlyAtTheNextStartup)
    {
        await using var host = await StartAsync(Settings(listed: !listedOnlyAtTheNextStartup));
        var session = await host.ConfirmedSignInAsync(LongS);
        host.App.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<LyraIdentityOptions>>().Value.BootstrapAdministrators.Add(Listed);

        await StartUpAgainAsync(host);

        var stored = await UserAsync(host, LongS);
        Assert.Equal((true, false, null), (stored.EmailConfirmed, stored.IsAdministrator, stored.BootstrapAppliedAt));
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync(IdentityRoutes.Users, session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task The_address_without_the_long_s_does_not_sign_in_to_its_account()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync(LongS);

        var other = await host.LoginAsync(Listed);
        var own = await host.LoginAsync("BO\u017f\u017f@Example.test");

        await AssertProblemAsync(other, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
    }

    [Theory]
    [InlineData(IdentityRoutes.ForgotPassword)]
    [InlineData(IdentityRoutes.ResendConfirmation)]
    public async Task Asking_for_an_address_sends_nothing_to_the_one_with_a_long_s(string route)
    {
        await using var host = await StartAsync(Settings());
        await host.RegisterAsync(LongS);
        var sentBefore = host.Email!.Sent.Count;

        var response = route == IdentityRoutes.ForgotPassword
            ? await host.PostAsync(route, new ForgotPasswordRequest(Listed))
            : await host.PostAsync(route, new ResendConfirmationRequest(Listed));

        await host.AssertAcceptedSilentlyAsync(response, sentBefore);
    }

    [Fact]
    public async Task Both_addresses_register_and_each_one_receives_its_own_link()
    {
        await using var host = await StartAsync(Settings());
        await host.RegisterAsync(LongS);

        await host.PostAsync(IdentityRoutes.Register, new RegisterRequest(Listed, Password, "Boss"));

        Assert.Equal([("confirm", LongS), ("confirm", Listed)], host.Email!.Sent.Select(sent => (sent.Kind, sent.Email)));
        Assert.Equal(2, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Theory]
    [InlineData("confirm")]
    [InlineData("reset")]
    public async Task A_link_sent_to_the_address_with_a_long_s_does_not_prove_the_other_one(string kind)
    {
        await using var host = await StartAsync(Settings());
        await host.RegisterAsync(LongS);
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(LongS));
        await ChangeAsync(host, Listed, InputRules.NormalizeEmail(Listed));
        var token = host.Email!.Last(kind, LongS).Token;

        var answer = kind == "confirm"
            ? await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password))
            : await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, "another-long-password"));

        await AssertProblemAsync(answer, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        var stored = await UserAsync(host, Listed);
        Assert.Equal((false, false), (stored.EmailConfirmed, stored.IsAdministrator));
    }

    [Fact]
    public async Task Adding_a_member_by_address_never_adds_the_one_with_a_long_s()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true });
        var admin = await host.SignInAdministratorAsync();
        var other = await host.RegisterAsync(LongS);
        var team = await host.CreateOrganizationAsync(admin, "Team");

        var added = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(Listed, []), admin.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        Assert.False(await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().AnyAsync(member => member.UserId == other.Id, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task The_administration_search_finds_each_address_by_its_own_characters()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        await host.RegisterAsync(LongS);
        await host.RegisterAsync(Listed);

        Assert.Equal([LongS], await SearchAsync("O\u017f\u017f@"));
        Assert.Equal([Listed], await SearchAsync("oss@"));

        async Task<IEnumerable<string>> SearchAsync(string term) => (await ReadAsync<PagedResult<UserSummary>>(
            await host.GetAsync($"{IdentityRoutes.Users}?search={Uri.EscapeDataString(term)}", admin.AccessToken))).Items.Select(user => user.Email);
    }

    // Version 1.0.0 stored the listed address for the one with a long s: the row then says two different addresses, and stands for neither.
    [Fact]
    public async Task An_account_stored_under_the_address_of_another_mailbox_stands_for_neither_until_it_is_corrected()
    {
        await using var host = await StartAsync(Settings());
        await host.ConfirmedSignInAsync(LongS);
        await ChangeAsync(host, LongS, StoredBefore);
        var sentBefore = host.Email!.Sent.Count;

        await StartUpAgainAsync(host);
        var answers = new[] { await host.LoginAsync(Listed), await host.LoginAsync(LongS) };
        var forgotten = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(Listed));
        await host.AssertAcceptedSilentlyAsync(forgotten, sentBefore);
        var registered = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest(Listed, Password, "Boss"));

        await host.AssertAcceptedSilentlyAsync(registered, sentBefore);
        Assert.All(answers, answer => Assert.Equal(HttpStatusCode.Unauthorized, answer.StatusCode));
        Assert.False((await UserAsync(host, LongS)).IsAdministrator);

        await ChangeAsync(host, LongS, "BO\u017f\u017f@EXAMPLE.TEST");
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(LongS)).StatusCode);
        Assert.False((await UserAsync(host, LongS)).IsAdministrator);
    }

    // Rows as version 1.0.0 wrote them.
    [Theory]
    [InlineData("Plain.User+tag@Example.test")]
    [InlineData("\u00e9l\u00e8ve@example.test")]
    [InlineData("stra\u00dfe@example.test")]
    [InlineData("d\u0131l@example.test")]
    [InlineData("\u0130stanbul@example.test")]
    [InlineData("\u03c3\u03c2@example.test")]
    [InlineData("\u00b5m@example.test")]
    [InlineData("\u01c6x@example.test")]
    [InlineData("o'brien@example.test")]
    public async Task An_address_stored_by_1_0_0_still_signs_in_and_receives_its_links(string address)
    {
        await using var host = await StartAsync(Settings(seeded: address));

        await AssertSignsInAsync(host, address);

        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(address));
        Assert.Equal([("reset", address)], host.Email!.Sent.Select(sent => (sent.Kind, sent.Email)));
    }

    // The registration refuses an address that Unicode writes in another way too, but an application may have stored one itself.
    [Theory]
    [InlineData("e\u0301nfd@example.test")]
    [InlineData("\u212aelvin@example.test")]
    public async Task An_address_the_registration_refuses_still_signs_in_when_the_application_stored_it(string address)
    {
        await using var host = await StartAsync(Settings(seeded: address));

        await AssertSignsInAsync(host, address);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginAsync("kelvin@example.test")).StatusCode);
    }

    private static async Task AssertSignsInAsync(IdentityTestHost host, string address)
    {
        foreach (var typed in new[] { address, $" {address} ", address.ToUpperInvariant() })
        {
            Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(typed)).StatusCode);
        }
    }

    private static HostSettings Settings(bool listed = true, string? seeded = null) => new()
    {
        ConnectionPerContext = true,
        WithEmailSender = true,
        Seed = seeded is null ? null : async db =>
        {
            db.Add(new LyraUser
            {
                Id = Guid.NewGuid(), Email = seeded, NormalizedEmail = seeded.Trim().ToUpperInvariant(), DisplayName = "Seeded",
                EmailConfirmed = true, PasswordHash = new IdentityPasswordHasher().HashPassword(Password),
            });
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        },
        Identity = options =>
        {
            if (listed)
            {
                options.BootstrapAdministrators.Add(Listed);
            }
        },
    };

    private static Task StartUpAgainAsync(IdentityTestHost host) =>
        new IdentityStartupService(host.App.Services.GetRequiredService<IServiceScopeFactory>()).StartAsync(TestContext.Current.CancellationToken);

    private static Task<int> ChangeAsync(IdentityTestHost host, string email, string normalizedEmail) =>
        host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.Email, email).SetProperty(user => user.NormalizedEmail, normalizedEmail), TestContext.Current.CancellationToken));

    private static Task<LyraUser> UserAsync(IdentityTestHost host, string email) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(user => user.Email == email, TestContext.Current.CancellationToken));
}
