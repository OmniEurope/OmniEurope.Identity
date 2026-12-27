using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Tests;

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
        Assert.True(await host.WithDbAsync(db => db.Set<LyraUser>().Where(u => u.Id == admin.UserId).Select(u => u.IsAdministrator).SingleAsync(TestContext.Current.CancellationToken)));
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
    public async Task A_bootstrap_address_becomes_administrator_once_confirmed_and_only_that_address()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.BootstrapAdministrators.Add("Boss@Example.test") });

        var boss = await host.ConfirmedSignInAsync("boss@example.test");
        var other = await host.ConfirmedSignInAsync("staff@example.test");

        Assert.True((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, boss.AccessToken))).IsAdministrator);
        Assert.False((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, other.AccessToken))).IsAdministrator);
    }

    [Fact]
    public async Task An_unconfirmed_bootstrap_account_is_promoted_when_confirmation_is_not_required()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = o =>
            {
                o.BootstrapAdministrators.Add("unproved@example.test");
                o.RegistrationOpen = false;
            },
            Seed = db => SeedUserAsync(db, "unproved@example.test", emailConfirmed: false),
        });

        var session = await host.SignInAsync("unproved@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        Assert.Equal((false, true), (me.EmailConfirmed, me.IsAdministrator));
    }

    [Fact]
    public async Task A_listed_administrator_whose_flag_is_removed_gets_it_back_at_the_next_sign_in()
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = true,
            Identity = o =>
            {
                o.BootstrapAdministrators.Add("first@example.test");
                o.BootstrapAdministrators.Add("second@example.test");
            },
        });
        var first = await host.ConfirmedSignInAsync("first@example.test");
        var second = await host.ConfirmedSignInAsync("second@example.test");

        var promotedAt = await StampAsync();
        host.Time.Advance(TimeSpan.FromMinutes(1));

        var removed = await host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, second.UserId), null, first.AccessToken);
        var between = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, second.AccessToken));
        var again = await host.SignInAsync("second@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, again.AccessToken));

        Assert.Equal(HttpStatusCode.OK, removed.StatusCode);
        Assert.Equal((false, true), (between.IsAdministrator, me.IsAdministrator));
        Assert.NotNull(promotedAt);
        Assert.Equal(promotedAt, await StampAsync()); // The date of the first promotion.

        Task<DateTime?> StampAsync() => host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == second.UserId)
            .Select(user => user.BootstrapAppliedAt).SingleAsync(TestContext.Current.CancellationToken));
    }

    // The way to remove an administrator for good, and the proof that leaving the list takes nothing away by itself.
    [Fact]
    public async Task An_address_taken_off_the_list_keeps_the_flag_until_it_is_removed_and_does_not_get_it_back()
    {
        const string Boss = "boss@example.test";
        await using var host = await StartAsync(new HostSettings { Identity = o => o.BootstrapAdministrators.Add(Boss) });
        var admin = await host.SignInAdministratorAsync();
        var boss = await host.SignInAsync(Boss);
        host.App.Services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.BootstrapAdministrators.Clear();

        var kept = await StartUpAndSignInAsync();
        var removed = await host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, boss.UserId), null, admin.AccessToken);
        var after = await StartUpAndSignInAsync();

        Assert.Equal(HttpStatusCode.OK, removed.StatusCode);
        Assert.Equal((true, false), (kept, after));

        async Task<bool> StartUpAndSignInAsync()
        {
            await new IdentityStartupService(host.App.Services.GetRequiredService<IServiceScopeFactory>()).StartAsync(TestContext.Current.CancellationToken);
            var session = await host.SignInAsync(Boss, register: false);
            return (await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken))).IsAdministrator;
        }
    }

    [Fact]
    public async Task A_listed_account_that_is_administrator_already_is_neither_written_nor_logged()
    {
        const string Boss = "boss@example.test";
        var commands = new CommandCounter();
        using var logs = new CapturingLoggerProvider();
        await using var host = await StartAsync(new HostSettings
        {
            Services = services =>
            {
                commands.Register(services);
                services.AddSingleton<ILoggerProvider>(logs);
            },
            Identity = o => o.BootstrapAdministrators.Add(Boss),
            Seed = db => SeedUserAsync(db, Boss, emailConfirmed: true, administrator: true),
        });

        await new IdentityStartupService(host.App.Services.GetRequiredService<IServiceScopeFactory>()).StartAsync(TestContext.Current.CancellationToken);
        await host.SignInAsync(Boss, register: false);

        Assert.NotEmpty(commands.Statements);
        Assert.DoesNotContain(commands.Statements, statement => statement.Text.Contains("\"BootstrapAppliedAt\" = ", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Entries, entry => entry.Category.EndsWith(nameof(BootstrapAdministrators), StringComparison.Ordinal));
        Assert.Null(await host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.BootstrapAppliedAt).SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_listed_account_promoted_before_that_lost_the_flag_gets_it_back_at_startup()
    {
        var firstPromotion = new DateTime(2026, 1, 5, 0, 0, 0, DateTimeKind.Utc);
        await using var host = await StartAsync(new HostSettings
        {
            Identity = o =>
            {
                o.BootstrapAdministrators.Add("demoted@example.test");
                o.RegistrationOpen = false;
            },
            Seed = db => SeedUserAsync(db, "demoted@example.test", emailConfirmed: true, bootstrapAppliedAt: firstPromotion),
        });

        var stored = await host.WithDbAsync(db => db.Set<LyraUser>().SingleAsync(TestContext.Current.CancellationToken));
        var session = await host.SignInAsync("demoted@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        Assert.Equal((true, firstPromotion), (stored.IsAdministrator, stored.BootstrapAppliedAt));
        Assert.True(me.IsAdministrator);
    }

    // An administrator takes the flag back while the first sign-in of a listed account completes. Before the sign-in locks the account, the
    // removal comes first and this sign-in gives the flag back. Once it holds the account, the removal waits for it and comes after: it
    // counts until the next sign-in, which gives the flag back.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_flag_removed_from_a_listed_account_during_a_sign_in_is_given_back_by_the_first_sign_in_that_follows(bool whileItHoldsTheAccount)
    {
        const string Boss = "boss@example.test";
        var hook = new CommandHook();
        await using var host = await StartAsync(hook.SideBySide());
        var (admin, boss) = await AdministratorAndListedAccountAsync(host, Boss);
        var removal = new Rival(() => host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, boss), null, admin.AccessToken));
        if (whileItHoldsTheAccount)
        {
            hook.Arm(PromotesAnAccount, () => removal.RunAgainstAsync(hook));
        }
        else
        {
            hook.ArmBeforeTransaction(async () =>
            {
                Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Boss)).StatusCode);
                await removal.RunAgainstAsync(hook);
            });
        }

        var first = await host.SignInAsync(Boss, register: false);
        Assert.Equal((1, HttpStatusCode.OK), (hook.Fired, (await removal.AnswerAsync()).StatusCode));
        var afterTheFirst = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, first.AccessToken));
        var again = await host.SignInAsync(Boss, register: false);
        var afterTheNext = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, again.AccessToken));

        Assert.Equal((!whileItHoldsTheAccount, true), (afterTheFirst.IsAdministrator, afterTheNext.IsAdministrator));
        Assert.True(ImpersonationActions.Payload(first.AccessToken).TryGetProperty(IdentityClaimTypes.Administrator, out _));
        Assert.True(ImpersonationActions.Payload(again.AccessToken).TryGetProperty(IdentityClaimTypes.Administrator, out _));
    }

    // The startup has read the listed account without the flag; a sign-in promotes it and an administrator takes the flag back before it writes.
    [Fact]
    public async Task A_flag_removed_from_a_listed_account_while_a_startup_runs_is_given_back_by_it()
    {
        const string Boss = "boss@example.test";
        var hook = new CommandHook();
        await using var host = await StartAsync(hook.SideBySide());
        var (admin, boss) = await AdministratorAndListedAccountAsync(host, Boss);
        hook.Arm(PromotesAnAccount, async () =>
        {
            Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync(Boss)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await host.SendAsync(HttpMethod.Delete, Route(IdentityRoutes.UserAdministrator, boss), null, admin.AccessToken)).StatusCode);
        });

        await new IdentityStartupService(host.App.Services.GetRequiredService<IServiceScopeFactory>()).StartAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, hook.Fired);
        var stored = await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(user => user.Id == boss, TestContext.Current.CancellationToken));
        Assert.True(stored.IsAdministrator);
        Assert.NotNull(stored.BootstrapAppliedAt);
    }

    [Fact]
    public async Task A_bootstrap_address_waits_for_the_confirmation_when_it_is_required()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.BootstrapAdministrators.Add("chief@example.test") });

        var registered = await host.RegisterAsync("chief@example.test");
        await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", "chief@example.test").Token, Password));
        var session = await host.SignInAsync("chief@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        Assert.False(registered.IsAdministrator);
        Assert.True(me.IsAdministrator);
    }

    [Fact]
    public async Task A_bootstrap_address_is_promoted_only_by_a_confirmation_with_the_account_password()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.BootstrapAdministrators.Add("boss@example.test") });
        await host.RegisterAsync("boss@example.test");
        var token = host.Email!.Last("confirm", "boss@example.test").Token;

        var wrong = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, "not-the-password"));
        var afterWrong = await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
        var right = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password));
        var afterRight = await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));

        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.False(afterWrong.IsAdministrator);
        Assert.Null(afterWrong.BootstrapAppliedAt);
        Assert.Equal(HttpStatusCode.NoContent, right.StatusCode);
        Assert.True(afterRight.IsAdministrator);
        Assert.NotNull(afterRight.BootstrapAppliedAt);
    }

    [Fact]
    public async Task A_bootstrap_address_with_an_existing_account_becomes_administrator_at_startup()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = o =>
            {
                o.BootstrapAdministrators.Add("existing@example.test");
                o.RegistrationOpen = false;
            },
            Seed = db => SeedUserAsync(db, "existing@example.test", emailConfirmed: true),
        });

        var stored = await host.WithDbAsync(db => db.Set<LyraUser>().SingleAsync(TestContext.Current.CancellationToken));

        Assert.True(stored.IsAdministrator);
        Assert.NotNull(stored.BootstrapAppliedAt);
    }

    // One statement per account, in identifier order: a startup never holds the row of one account while it waits for another.
    [Fact]
    public async Task Startup_promotes_the_bootstrap_accounts_one_by_one_in_identifier_order()
    {
        var log = new CommandCounter();
        string[] emails = ["one@example.test", "two@example.test", "three@example.test", "four@example.test", "five@example.test"];
        await using var host = await StartAsync(new HostSettings
        {
            Services = log.Register,
            Identity = o =>
            {
                emails.ToList().ForEach(o.BootstrapAdministrators.Add);
                o.BootstrapAdministrators.Add("unproved@example.test");
                o.RegistrationOpen = false;
            },
            Seed = async db =>
            {
                foreach (var email in emails)
                {
                    await SeedUserAsync(db, email, emailConfirmed: true);
                }

                await SeedUserAsync(db, "unproved@example.test", emailConfirmed: false);
            },
        });

        var promoted = await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.IsAdministrator && user.BootstrapAppliedAt != null)
            .Select(user => user.Id).ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal(emails.Length + 1, promoted.Count); // The unconfirmed account too: confirmation is not required here.
        var updates = log.Statements.Where(statement => CommandHook.IsUpdate(statement.Text, "users", "BootstrapAppliedAt", "IsAdministrator"));
        Assert.Equal(promoted.Order(), updates.Select(update => Assert.Single(update.Identifiers)));
    }

    private static bool PromotesAnAccount(System.Data.Common.DbCommand command) =>
        command.CommandText.Contains("\"BootstrapAppliedAt\" = ", StringComparison.Ordinal);

    /// <summary>A confirmed account whose address joins the bootstrap list once it exists, so nothing promoted it yet.</summary>
    // An administrator, then an account whose address is listed for promotion once the host already runs.
    private static async Task<(TestSession Admin, Guid Boss)> AdministratorAndListedAccountAsync(IdentityTestHost host, string email) =>
        (await host.SignInAdministratorAsync(), await RegisterListedAsync(host, email));

    private static async Task<Guid> RegisterListedAsync(IdentityTestHost host, string email)
    {
        var id = (await host.RegisterAsync(email)).Id;
        await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == id)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.EmailConfirmed, true), TestContext.Current.CancellationToken));
        host.App.Services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.BootstrapAdministrators.Add(email);
        return id;
    }

    private static async Task SeedUserAsync(TestDbContext db, string email, bool emailConfirmed, DateTime? bootstrapAppliedAt = null, bool administrator = false)
    {
        db.Add(new LyraUser
        {
            Id = Guid.NewGuid(), Email = email, NormalizedEmail = email.ToUpperInvariant(), DisplayName = "Seeded",
            PasswordHash = new IdentityPasswordHasher().HashPassword(Password), CreatedAt = DateTime.UtcNow,
            EmailConfirmed = emailConfirmed, BootstrapAppliedAt = bootstrapAppliedAt, IsAdministrator = administrator,
        });
        await db.SaveChangesAsync();
    }

    private static string Route(string template, Guid userId) => template.Replace("{userId}", userId.ToString(), StringComparison.Ordinal);
}
