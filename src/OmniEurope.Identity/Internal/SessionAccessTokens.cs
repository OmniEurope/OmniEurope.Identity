using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>
/// The access token a session gets at each renewal: its user's own, or, while an impersonation started from this session runs and the
/// rules still allow it, the target's with the actor claim. An impersonation the rules no longer allow ends here, at the latest one access
/// token lifetime after the change. With impersonation turned off by the host, a running impersonation ends at its next renewal
/// (<see cref="ImpersonationEndReasons.Disabled"/>).
/// </summary>
internal sealed class SessionAccessTokens(
    IdentityDb db, AccessTokenIssuer issuer, ImpersonationPolicy policy, ImpersonationLog log, IOptions<OmniIdentityOptions> options)
{
    public async Task<(string Token, DateTimeOffset ExpiresAt)> IssueAsync(OmniUser sessionUser, Guid sessionId, CancellationToken cancellationToken)
    {
        var running = await log.Running(sessionId).AsNoTracking().Where(impersonation => impersonation.ActorUserId == sessionUser.Id)
            .OrderByDescending(impersonation => impersonation.StartedAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (running is null)
        {
            return issuer.Issue(sessionUser, sessionId);
        }

        if (!options.Value.Impersonation.Enabled)
        {
            await log.EndAsync(running.Id, ImpersonationEndReasons.Disabled, cancellationToken).ConfigureAwait(false);
            return issuer.Issue(sessionUser, sessionId);
        }

        var target = await db.Users.AsNoTracking().FirstOrDefaultAsync(user => user.Id == running.TargetUserId, cancellationToken).ConfigureAwait(false);
        if (target is not null && await policy.CheckAsync(sessionUser.Id, target, running.OrganizationId, cancellationToken).ConfigureAwait(false) is null)
        {
            return issuer.Issue(target, sessionId, new ImpersonationGrant(running.Id, sessionUser));
        }

        await log.EndAsync(running.Id, ImpersonationEndReasons.NoLongerAllowed, cancellationToken).ConfigureAwait(false);
        return issuer.Issue(sessionUser, sessionId);
    }
}
