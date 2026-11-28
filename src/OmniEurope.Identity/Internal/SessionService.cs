using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>
/// Opens, rotates and closes sessions. A refresh token is exchanged once. Presented again within
/// <see cref="IdentitySessionOptions.ReuseGrace"/> while its successor is still unused (two tabs refreshing together, a lost
/// response), it only gets a new access token; any other second use revokes the whole session.
/// </summary>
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
        var (token, refreshToken) = AddRefreshToken(session, now);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return Issue(user, session.Id, refreshToken, token.ExpiresAt);
    }

    public async Task<Outcome<SessionRefresh>> RefreshAsync(string? refreshToken, CancellationToken cancellationToken)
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
        var user = await ActiveUserAsync(found.Session, found.Token, now, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            await RevokeSessionAsync(found.Session.Id, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.SessionExpired;
        }

        if (found.Token.UsedAt is null)
        {
            var rotated = await RotateAsync(user, found.Session, found.Token.Id, now, cancellationToken).ConfigureAwait(false);
            if (rotated is not null)
            {
                return new SessionRefresh(rotated.AccessToken, rotated.AccessTokenExpiresAt, rotated);
            }
        }

        // The token was exchanged already, by an earlier request or by a concurrent one that won the claim.
        if (await WithinReuseGraceAsync(found.Token.Id, now, cancellationToken).ConfigureAwait(false))
        {
            var (accessToken, accessExpiresAt) = issuer.Issue(user, found.Session.Id);
            return new SessionRefresh(accessToken, accessExpiresAt, null);
        }

        // An exchanged token comes back too late or after its successor was used: it was copied. The whole family is revoked.
        await RevokeSessionAsync(found.Session.Id, cancellationToken).ConfigureAwait(false);
        return IdentityErrors.SessionExpired;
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

    // The user of an open session whose token has not expired, or null when the session must end.
    private async Task<OmniUser?> ActiveUserAsync(OmniSession session, OmniRefreshToken token, DateTime now, CancellationToken cancellationToken)
    {
        var active = session.RevokedAt is null && session.AbsoluteExpiresAt > now && token.ExpiresAt > now;
        if (!active)
        {
            return null;
        }

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(candidate => candidate.Id == session.UserId, cancellationToken).ConfigureAwait(false);
        return user is null || user.IsDisabled ? null : user;
    }

    // The successor is saved before the claim, so a concurrent request that loses the claim finds it and gets the grace answer.
    private async Task<IssuedSession?> RotateAsync(OmniUser user, OmniSession session, Guid tokenId, DateTime now, CancellationToken cancellationToken)
    {
        var (successor, refreshToken) = AddRefreshToken(session, now);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        if (await ClaimAsync(tokenId, successor.Id, now, cancellationToken).ConfigureAwait(false))
        {
            return Issue(user, session.Id, refreshToken, successor.ExpiresAt);
        }

        // Another request exchanged the token first: this successor was never handed out.
        db.Detach(successor);
        await db.RefreshTokens.Where(token => token.Id == successor.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    // Marks the token used only if nobody did it first, so two concurrent refreshes cannot both rotate it.
    private async Task<bool> ClaimAsync(Guid tokenId, Guid successorId, DateTime now, CancellationToken cancellationToken)
    {
        DateTime? usedAt = now;
        Guid? replacedBy = successorId;
        var claimed = await db.RefreshTokens.Where(token => token.Id == tokenId && token.UsedAt == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(token => token.UsedAt, usedAt).SetProperty(token => token.ReplacedByTokenId, replacedBy),
                cancellationToken)
            .ConfigureAwait(false);
        return claimed == 1;
    }

    // True when the exchanged token came back within the grace while its successor is still unused and valid.
    private async Task<bool> WithinReuseGraceAsync(Guid tokenId, DateTime now, CancellationToken cancellationToken)
    {
        var grace = options.Value.Sessions.ReuseGrace;
        if (grace <= TimeSpan.Zero)
        {
            return false;
        }

        var token = await db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(candidate => candidate.Id == tokenId, cancellationToken).ConfigureAwait(false);
        if (token is not { UsedAt: { } usedAt, ReplacedByTokenId: { } successorId } || now - usedAt > grace)
        {
            return false;
        }

        return await db.RefreshTokens.AsNoTracking()
            .AnyAsync(candidate => candidate.Id == successorId && candidate.UsedAt == null && candidate.ExpiresAt > now, cancellationToken)
            .ConfigureAwait(false);
    }

    private (OmniRefreshToken Token, string RefreshToken) AddRefreshToken(OmniSession session, DateTime now)
    {
        var refreshToken = SecureTokens.Create();
        var idleExpiry = now + options.Value.Sessions.IdleTimeout;
        var token = new OmniRefreshToken
        {
            Id = Guid.NewGuid(),
            SessionId = session.Id,
            TokenHash = SecureTokens.Hash(refreshToken),
            CreatedAt = now,
            ExpiresAt = idleExpiry < session.AbsoluteExpiresAt ? idleExpiry : session.AbsoluteExpiresAt,
        };
        db.RefreshTokens.Add(token);
        return (token, refreshToken);
    }

    private IssuedSession Issue(OmniUser user, Guid sessionId, string refreshToken, DateTime refreshExpiresAt)
    {
        var (accessToken, accessExpiresAt) = issuer.Issue(user, sessionId);
        return new IssuedSession(accessToken, accessExpiresAt, refreshToken, new DateTimeOffset(refreshExpiresAt, TimeSpan.Zero));
    }

    private DateTime UtcNow() => time.GetUtcNow().UtcDateTime;
}
