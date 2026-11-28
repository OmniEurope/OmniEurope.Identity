using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace OmniEurope.Identity.Internal;

/// <summary>
/// Bearer events: a valid signature is not enough, the session must still be open and the user enabled, so logout, revocation and
/// disabling take effect at once. Refusals answer problem details.
/// </summary>
internal static class SessionTokenEvents
{
    public static async Task OnTokenValidatedAsync(TokenValidatedContext context)
    {
        var userId = context.Principal?.GetIdentityUserId();
        var sessionId = context.Principal?.GetIdentitySessionId();
        if (userId is null || sessionId is null)
        {
            context.Fail("The access token carries no user or session.");
            return;
        }

        var services = context.HttpContext.RequestServices;
        var db = services.GetRequiredService<IdentityDb>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow().UtcDateTime;
        var active = await db.Sessions.AsNoTracking()
            .Where(session => session.Id == sessionId && session.UserId == userId && session.RevokedAt == null && session.AbsoluteExpiresAt > now)
            .Join(db.Users.AsNoTracking(), session => session.UserId, user => user.Id, (_, user) => user)
            .AnyAsync(user => !user.IsDisabled, context.HttpContext.RequestAborted).ConfigureAwait(false);
        if (!active)
        {
            context.Fail("The session is closed or the account is disabled.");
        }
    }

    public static async Task OnChallengeAsync(JwtBearerChallengeContext context)
    {
        if (context.Response.HasStarted)
        {
            return;
        }

        context.HandleResponse();
        context.Response.Headers.WWWAuthenticate = "Bearer";
        await ProblemResults.WriteAsync(context.HttpContext, IdentityErrors.SessionExpired).ConfigureAwait(false);
    }

    public static Task OnForbiddenAsync(ForbiddenContext context) =>
        context.Response.HasStarted ? Task.CompletedTask : ProblemResults.WriteAsync(context.HttpContext, IdentityErrors.Forbidden);
}
