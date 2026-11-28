using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Opens, rotates and closes sessions. A refresh token is used once; using it again revokes its whole session.</summary>
internal sealed class SessionService(IdentityDb db, AccessTokenIssuer issuer, IOptions<OmniIdentityOptions> options, TimeProvider time)
{
    public async Task<IssuedSession> OpenAsync(OmniUser user, CancellationToken cancellationToken)
    {
        var now = UtcNow();
        var session = new OmniSession
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            CreatedAt = now,
            AbsoluteExpiresAt = now + options.Value.Sessions.AbsoluteLifetime,
        };
        db.Sessions.Add(session);
        return await IssueAsync(user, session, now, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<IssuedSession>> RefreshAsync(string? refreshToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(refreshToken))
        {
            return IdentityErrors.SessionExpired;
        }

        var hash = SecureTokens.Hash(refreshToken);
        var found = await db.RefreshTokens.AsNoTracking()
            .Where(token => token.TokenHash == hash)
            .Join(db.Sessions.AsNoTracking(), token => token.SessionId, session => session.Id, (token, session) => new { Token = token, Session = session })
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (found is null)
        {
            return IdentityErrors.SessionExpired;
        }

        var now = UtcNow();
        if (found.Token.UsedAt is not null || !await ClaimAsync(found.Token.Id, now, cancellationToken).ConfigureAwait(false))
        {
            // A token already exchanged comes back: it was copied. The whole family is revoked.
            await RevokeSessionAsync(found.Session.Id, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.SessionExpired;
        }

        return await ContinueAsync(found.Session, found.Token, now, cancellationToken).ConfigureAwait(false);
    }

    public async Task CloseAsync(string? refreshToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(refreshToken))
        {
            return;
        }

        var hash = SecureTokens.Hash(refreshToken);
        var sessionId = await db.RefreshTokens.AsNoTracking().Where(token => token.TokenHash == hash)
            .Select(token => (Guid?)token.SessionId).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (sessionId is not null)
        {
            await RevokeSessionAsync(sessionId.Value, cancellationToken).ConfigureAwait(false);
        }
    }

    public Task RevokeSessionAsync(Guid sessionId, CancellationToken cancellationToken)
    {
        DateTime? now = UtcNow();
        return db.Sessions.Where(session => session.Id == sessionId && session.RevokedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(session => session.RevokedAt, now), cancellationToken);
    }

    public Task RevokeAllAsync(Guid userId, Guid? exceptSessionId, CancellationToken cancellationToken)
    {
        DateTime? now = UtcNow();
        return db.Sessions
            .Where(session => session.UserId == userId && session.RevokedAt == null && session.Id != exceptSessionId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(session => session.RevokedAt, now), cancellationToken);
    }

    private async Task<Outcome<IssuedSession>> ContinueAsync(OmniSession session, OmniRefreshToken token, DateTime now, CancellationToken cancellationToken)
    {
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(candidate => candidate.Id == session.UserId, cancellationToken).ConfigureAwait(false);
        var active = session.RevokedAt is null && session.AbsoluteExpiresAt > now && token.ExpiresAt > now;
        if (!active || user is null || user.IsDisabled)
        {
            await RevokeSessionAsync(session.Id, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.SessionExpired;
        }

        return await IssueAsync(user, session, now, cancellationToken).ConfigureAwait(false);
    }

    // Marks the token used only if nobody did it first, so two concurrent refreshes cannot both rotate it.
    private async Task<bool> ClaimAsync(Guid tokenId, DateTime now, CancellationToken cancellationToken)
    {
        DateTime? usedAt = now;
        var claimed = await db.RefreshTokens.Where(token => token.Id == tokenId && token.UsedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(token => token.UsedAt, usedAt), cancellationToken).ConfigureAwait(false);
        return claimed == 1;
    }

    private async Task<IssuedSession> IssueAsync(OmniUser user, OmniSession session, DateTime now, CancellationToken cancellationToken)
    {
        var refreshToken = SecureTokens.Create();
        var idleExpiry = now + options.Value.Sessions.IdleTimeout;
        var expiresAt = idleExpiry < session.AbsoluteExpiresAt ? idleExpiry : session.AbsoluteExpiresAt;
        db.RefreshTokens.Add(new OmniRefreshToken
        {
            Id = Guid.NewGuid(),
            SessionId = session.Id,
            TokenHash = SecureTokens.Hash(refreshToken),
            CreatedAt = now,
            ExpiresAt = expiresAt,
        });
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        var (accessToken, accessExpiresAt) = issuer.Issue(user, session.Id);
        return new IssuedSession(accessToken, accessExpiresAt, refreshToken, new DateTimeOffset(expiresAt, TimeSpan.Zero));
    }

    private DateTime UtcNow() => time.GetUtcNow().UtcDateTime;
}
