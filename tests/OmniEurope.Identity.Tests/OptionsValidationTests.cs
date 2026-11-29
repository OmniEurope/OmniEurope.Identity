using System.Net;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Tests.Infrastructure;
using static OmniEurope.Identity.Tests.Infrastructure.IdentityTestHost;

namespace OmniEurope.Identity.Tests;

/// <summary>Every rule of the startup validation refuses its own unsafe or unusable value, and only that one.</summary>
public sealed class OptionsValidationTests
{
    [Theory]
    [InlineData("minimum-length-zero", "Passwords.MinimumLength")]
    [InlineData("minimum-length-above-maximum", "Passwords.MinimumLength")]
    [InlineData("max-failed-attempts-zero", "Lockout.MaxFailedAttempts")]
    [InlineData("permit-limit-zero", "RateLimiting.PermitLimit")]
    [InlineData("cookie-name-blank", "Sessions.CookieName")]
    [InlineData("table-prefix-null", "TablePrefix")]
    [InlineData("issuer-blank", "Jwt.Issuer")]
    [InlineData("audience-blank", "Jwt.Audience")]
    [InlineData("access-token-lifetime-zero", "must be positive")]
    [InlineData("cleanup-interval-negative", "must be positive")]
    [InlineData("clock-skew-negative", "must be positive")]
    [InlineData("retention-negative", "must be positive")]
    [InlineData("reset-path-relative", "Email.ResetPasswordPath")]
    [InlineData("confirm-path-relative", "Email.ConfirmEmailPath")]
    [InlineData("public-base-url-not-http", "Email.PublicBaseUrl")]
    public async Task Startup_refuses_each_invalid_value_with_its_own_message(string invalid, string expected)
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = Build(
            new HostSettings { Identity = options => Break(options, invalid) },
            connection, TimeProvider.System, invalid == "public-base-url-not-http" ? new FakeEmailSender() : null);

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains(expected, Assert.Single(failure.Failures), StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task Startup_accepts_a_plain_http_public_address_and_zero_skew_and_retention()
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = true,
            Identity = options =>
            {
                options.Email.PublicBaseUrl = "http://localhost:5000";
                options.Jwt.ClockSkew = TimeSpan.Zero;
                options.Sessions.Retention = TimeSpan.Zero;
            },
        });

        var response = await host.GetAsync(IdentityRoutes.Features);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static void Break(OmniIdentityOptions options, string invalid)
    {
        switch (invalid)
        {
            case "minimum-length-zero": options.Passwords.MinimumLength = 0; break;
            case "minimum-length-above-maximum": options.Passwords.MinimumLength = IdentityPasswordOptions.MaximumLength + 1; break;
            case "max-failed-attempts-zero": options.Lockout.MaxFailedAttempts = 0; break;
            case "permit-limit-zero": options.RateLimiting.PermitLimit = 0; break;
            case "cookie-name-blank": options.Sessions.CookieName = " "; break;
            case "table-prefix-null": options.TablePrefix = null!; break;
            case "issuer-blank": options.Jwt.Issuer = " "; break;
            case "audience-blank": options.Jwt.Audience = string.Empty; break;
            case "access-token-lifetime-zero": options.Jwt.AccessTokenLifetime = TimeSpan.Zero; break;
            case "cleanup-interval-negative": options.Sessions.CleanupInterval = TimeSpan.FromMinutes(-1); break;
            case "clock-skew-negative": options.Jwt.ClockSkew = TimeSpan.FromSeconds(-1); break;
            case "retention-negative": options.Sessions.Retention = TimeSpan.FromDays(-1); break;
            case "reset-path-relative": options.Email.ResetPasswordPath = "reset?token="; break;
            case "confirm-path-relative": options.Email.ConfirmEmailPath = "confirm?token="; break;
            case "public-base-url-not-http": options.Email.PublicBaseUrl = "ftp://files.example.test"; break;
            default: throw new ArgumentOutOfRangeException(nameof(invalid), invalid, "Unknown case.");
        }
    }
}
