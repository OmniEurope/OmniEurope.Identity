using Microsoft.Extensions.Logging;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The bootstrap administrator rule where the application does not require e-mail confirmation: the listed address creates no account, its
/// account gets the flag at startup when it exists or when its owner registers, without another condition, and nobody loses the flag.
/// </summary>
public sealed class BootstrapWithoutConfirmationTests
{
    private const string Listed = "boss@example.test";
    private const string Other = "staff@example.test";

    [Theory]
    [InlineData(EmailConfirmationMode.Automatic, false)]
    [InlineData(EmailConfirmationMode.Optional, true)]
    public async Task Registering_the_listed_address_gives_the_flag_at_once_and_another_address_gets_none(EmailConfirmationMode mode, bool withSender)
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = withSender,
            Identity = options =>
            {
                options.Email.ConfirmationMode = mode;
                List(options, "", "  ", Listed);
            },
        });
        Assert.Empty(await UsersAsync(host));

        var other = await host.RegisterAsync(Other);
        var boss = await host.RegisterAsync("Boss@Example.test");
        var session = await host.SignInAsync(Listed, register: false);

        Assert.Equal((false, true), (other.IsAdministrator, boss.IsAdministrator));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Users, session.AccessToken)).StatusCode);
        var stored = await UsersAsync(host);
        Assert.Equal([Listed], stored.Where(user => user.IsAdministrator).Select(user => user.Email.ToLowerInvariant()));
        Assert.NotNull(stored.Single(user => user.IsAdministrator).BootstrapAppliedAt);
    }

    [Fact]
    public async Task An_existing_unconfirmed_account_gets_the_flag_at_startup_and_nobody_loses_it()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options => List(options, Listed),
            Seed = async db =>
            {
                await SeedAsync(db, Listed, administrator: false);
                await SeedAsync(db, "former@example.test", administrator: true);
                await SeedAsync(db, Other, administrator: false);
            },
        });

        var administrators = (await UsersAsync(host)).Where(user => user.IsAdministrator).Select(user => user.Email).Order(StringComparer.Ordinal);

        Assert.Equal([Listed, "former@example.test"], administrators);
    }

    [Fact]
    public async Task An_existing_unconfirmed_account_waits_for_the_proof_of_its_address_when_confirmation_is_required()
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = true,
            Identity = options => List(options, Listed),
            Seed = db => SeedAsync(db, Listed, administrator: false),
        });
        var atStartup = Assert.Single(await UsersAsync(host));

        await host.PostAsync(IdentityRoutes.ResendConfirmation, new ResendConfirmationRequest(Listed));
        await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", Listed).Token, Password));

        Assert.Equal((false, null), (atStartup.IsAdministrator, atStartup.BootstrapAppliedAt));
        Assert.True(Assert.Single(await UsersAsync(host)).IsAdministrator);
    }

    [Fact]
    public async Task A_visitor_does_not_take_an_existing_account_by_registering_the_listed_address()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => List(options, Listed) });
        await host.RegisterAsync(Listed);

        var visitor = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest(Listed, "visitor-chosen-password", "Visitor"));

        await AssertProblemAsync(visitor, HttpStatusCode.Conflict, IdentityErrorCodes.EmailTaken);
        await AssertProblemAsync(await host.LoginAsync(Listed, "visitor-chosen-password"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Single(await UsersAsync(host));
    }

    // The index and the comparison ignore the case: whoever comes first holds the address, and only that password opens the account.
    [Fact]
    public async Task Simultaneous_registrations_of_the_listed_address_in_different_cases_make_one_account_and_one_administrator()
    {
        await using var host = await StartAsync(new HostSettings
        {
            ConnectionPerContext = true,
            Identity = options =>
            {
                options.Lockout.MaxFailedAttempts = 100;
                List(options, Listed);
            },
        });

        var answers = await Task.WhenAll(Enumerable.Range(0, 10).Select(index => Task.Run(() => host.PostAsync(
            IdentityRoutes.Register, new RegisterRequest(index % 2 == 0 ? Listed : "BOSS@Example.test", $"password-number-{index}", $"Visitor {index}")))));

        var winner = Assert.Single(Enumerable.Range(0, answers.Length), index => answers[index].StatusCode == HttpStatusCode.Created);
        Assert.Equal(answers.Length - 1, answers.Count(answer => answer.StatusCode == HttpStatusCode.Conflict));
        var stored = Assert.Single(await UsersAsync(host));
        Assert.Equal((true, $"Visitor {winner}"), (stored.IsAdministrator, stored.DisplayName));
        for (var index = 0; index < answers.Length; index++)
        {
            var expected = index == winner ? HttpStatusCode.OK : HttpStatusCode.Unauthorized;
            Assert.Equal(expected, (await host.LoginAsync(Listed, $"password-number-{index}")).StatusCode);
        }
    }

    [Fact]
    public async Task The_startup_warns_about_a_malformed_entry_by_its_position_and_not_about_a_blank_one()
    {
        using var logs = new CapturingLoggerProvider();
        await using var host = await StartAsync(new HostSettings
        {
            Services = services => services.AddSingleton<ILoggerProvider>(logs),
            Identity = options =>
            {
                options.RegistrationOpen = false;
                List(options, "", Listed, "Boss <typo@example.test>", " ");
            },
        });

        var warning = Assert.Single(logs.Entries, entry => entry.Level >= LogLevel.Warning && entry.Category.EndsWith(nameof(BootstrapAdministrators), StringComparison.Ordinal));

        Assert.Contains("Entry 3 ", warning.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("typo", warning.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("@", warning.Message, StringComparison.Ordinal);
    }

    private static void List(LyraIdentityOptions options, params string[] entries) => entries.ToList().ForEach(options.BootstrapAdministrators.Add);

    private static async Task SeedAsync(TestDbContext db, string email, bool administrator)
    {
        db.Add(new LyraUser
        {
            Id = Guid.NewGuid(), Email = email, NormalizedEmail = email.ToUpperInvariant(), DisplayName = "Seeded",
            PasswordHash = new IdentityPasswordHasher().HashPassword(Password), IsAdministrator = administrator,
        });
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static Task<List<LyraUser>> UsersAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().ToListAsync(TestContext.Current.CancellationToken));
}
