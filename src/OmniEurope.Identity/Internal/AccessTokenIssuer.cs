using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Signs access tokens (JWT, HMAC SHA-256).</summary>
internal sealed class AccessTokenIssuer(IOptions<OmniIdentityOptions> options, TimeProvider time)
{
    private readonly JsonWebTokenHandler handler = new() { SetDefaultTimesOnTokenCreation = false };

    public static SymmetricSecurityKey CreateKey(IdentityJwtOptions jwt) => new(Encoding.UTF8.GetBytes(jwt.SigningKey ?? string.Empty));

    public (string Token, DateTimeOffset ExpiresAt) Issue(OmniUser user, Guid sessionId)
    {
        var jwt = options.Value.Jwt;
        var now = time.GetUtcNow();
        var expiresAt = now + jwt.AccessTokenLifetime;
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [IdentityClaimTypes.UserId] = user.Id.ToString(),
            [IdentityClaimTypes.Email] = user.Email,
            [IdentityClaimTypes.Name] = user.DisplayName,
            [IdentityClaimTypes.SessionId] = sessionId.ToString(),
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString("N"),
        };
        if (user.IsAdministrator)
        {
            claims[IdentityClaimTypes.Administrator] = "true";
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            Claims = claims,
            SigningCredentials = new SigningCredentials(CreateKey(jwt), SecurityAlgorithms.HmacSha256),
        };
        return (handler.CreateToken(descriptor), expiresAt);
    }
}
