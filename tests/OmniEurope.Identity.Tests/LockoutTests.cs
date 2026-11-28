using System.Net;
using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

public sealed class LockoutTests
{
    [Fact]
    public async Task Five_failures_lock_the_account_even_for_the_right_password_until_the_duration_ends()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("lock@example.test");

        for (var attempt = 0; attempt < 5; attempt++)
        {
            await AssertProblemAsync(await host.LoginAsync("lock@example.test", "wrong-password!"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        }

        await AssertProblemAsync(await host.LoginAsync("lock@example.test"), HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);

        host.Time.Advance(TimeSpan.FromMinutes(14));
        await AssertProblemAsync(await host.LoginAsync("lock@example.test"), HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);

        host.Time.Advance(TimeSpan.FromMinutes(2));
        var unlocked = await host.LoginAsync("lock@example.test");
        Assert.Equal(HttpStatusCode.OK, unlocked.StatusCode);
        var user = await host.WithDbAsync(db => db.Set<OmniUser>().SingleAsync(TestContext.Current.CancellationToken));
        Assert.Equal(0, user.FailedLoginCount);
        Assert.Null(user.LockoutEndsAt);
    }

    [Fact]
    public async Task A_success_resets_the_failure_count()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Lockout.MaxFailedAttempts = 3 });
        await host.RegisterAsync("reset@example.test");

        await host.LoginAsync("reset@example.test", "wrong-password!");
        await host.LoginAsync("reset@example.test", "wrong-password!");
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("reset@example.test")).StatusCode);
        await host.LoginAsync("reset@example.test", "wrong-password!");
        await host.LoginAsync("reset@example.test", "wrong-password!");

        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("reset@example.test")).StatusCode);
    }
}
