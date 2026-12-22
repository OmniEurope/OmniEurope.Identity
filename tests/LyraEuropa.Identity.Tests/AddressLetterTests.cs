namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Distinct letters outside ASCII share one upper case, so two mailboxes share one normalized address. What was sent or given to one of them
/// is not for the other: a link proves only the mailbox it was sent to, and a member is added only by the address of its own account.
/// </summary>
public sealed class AddressLetterTests
{
    private const string FinalSigma = "boss@\u03bd\u03af\u03ba\u03bf\u03c2.test";
    private const string Sigma = "boss@\u03bd\u03af\u03ba\u03bf\u03c3.test";
    private const string CapitalSigma = "BOSS@\u039d\u038a\u039a\u039f\u03a3.TEST";
    private const string NewPassword = "another-long-password";

    // The address the link was sent to, then the one the application writes, which is listed.
    public static TheoryData<string, string, string> OtherMailboxes => WithEveryLink(
        (Sigma, FinalSigma),
        (FinalSigma, Sigma),
        (CapitalSigma, FinalSigma),
        ("\u00b5aria@example.test", "\u03bcaria@example.test"),
        ("\u03d0oss@example.test", "\u03b2oss@example.test"),
        ("\u1c80\u043e\u0432\u0430@example.test", "\u0432\u043e\u0432\u0430@example.test"));

    public static TheoryData<string, string, string> SameMailboxes => WithEveryLink(
        ("boss@example.test", "BOSS@Example.test"),
        (Sigma, CapitalSigma),
        (FinalSigma, "BOSS@\u039d\u038a\u039a\u039f\u03c2.test"),
        ("\u00e9l\u00e8ve@example.test", "\u00c9L\u00c8VE@example.test"));

    [Theory]
    [MemberData(nameof(OtherMailboxes))]
    public async Task A_link_sent_to_a_mailbox_that_shares_the_upper_case_is_refused(string kind, string sentTo, string listed)
    {
        Assert.Equal(InputRules.NormalizeEmail(listed), InputRules.NormalizeEmail(sentTo));
        await using var host = await StartAsync(Settings(listed));
        var before = await WithChangedAddressAsync(host, sentTo, listed);

        var answer = await UseAsync(host, kind, host.Email!.Last(kind, sentTo).Token);

        var after = await UserAsync(host);
        Assert.Equal((false, false, before.PasswordHash), (after.EmailConfirmed, after.IsAdministrator, after.PasswordHash));
        await AssertProblemAsync(answer, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    [Theory]
    [MemberData(nameof(SameMailboxes))]
    public async Task A_link_still_works_when_only_the_case_of_the_address_changed(string kind, string sentTo, string listed)
    {
        await using var host = await StartAsync(Settings(listed));
        await WithChangedAddressAsync(host, sentTo, listed);

        var answer = await UseAsync(host, kind, host.Email!.Last(kind, sentTo).Token);

        Assert.Equal(HttpStatusCode.NoContent, answer.StatusCode);
        var after = await UserAsync(host);
        Assert.Equal((true, true), (after.EmailConfirmed, after.IsAdministrator));
    }

    [Theory]
    [InlineData(FinalSigma, Sigma, false)]
    [InlineData(Sigma, FinalSigma, false)]
    [InlineData(CapitalSigma, FinalSigma, false)]
    [InlineData(CapitalSigma, Sigma, true)]
    [InlineData(FinalSigma, FinalSigma, true)]
    public async Task A_member_is_added_only_by_the_address_of_its_own_mailbox(string typed, string account, bool added)
    {
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Identity = options => options.Organizations.Enabled = true });
        var admin = await host.SignInAdministratorAsync();
        var other = await host.RegisterAsync(account);
        var team = await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Team"), admin.AccessToken));

        var answer = await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(typed, [await host.OwnerRoleIdAsync()]), admin.AccessToken);

        // The same answer as for any address without an account.
        Assert.Equal(HttpStatusCode.NoContent, answer.StatusCode);
        Assert.Equal(added, await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().AnyAsync(member => member.UserId == other.Id, TestContext.Current.CancellationToken)));
        Assert.Equal(added ? 1 : 0, (await host.RoleIdsAsync(other.Id, team.Id)).Count);
    }

    private static TheoryData<string, string, string> WithEveryLink(params (string SentTo, string Listed)[] addresses)
    {
        var data = new TheoryData<string, string, string>();
        foreach (var kind in new[] { "confirm", "reset" })
        {
            foreach (var (sentTo, listed) in addresses)
            {
                data.Add(kind, sentTo, listed);
            }
        }

        return data;
    }

    private static HostSettings Settings(string listed) => new() { WithEmailSender = true, Identity = options => options.BootstrapAdministrators.Add(listed) };

    // Both links are sent to the first address, then the application writes the second one, as the README asks.
    private static async Task<LyraUser> WithChangedAddressAsync(IdentityTestHost host, string sentTo, string written)
    {
        await host.RegisterAsync(sentTo);
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest(sentTo));
        await host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.Email, written).SetProperty(user => user.NormalizedEmail, InputRules.NormalizeEmail(written)),
            TestContext.Current.CancellationToken));
        return await UserAsync(host);
    }

    private static Task<HttpResponseMessage> UseAsync(IdentityTestHost host, string kind, string token) => kind == "confirm"
        ? host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password))
        : host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword));

    private static Task<LyraUser> UserAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
}
