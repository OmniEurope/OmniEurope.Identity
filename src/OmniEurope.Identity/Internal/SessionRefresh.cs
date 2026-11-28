namespace OmniEurope.Identity.Internal;

/// <summary>
/// Outcome of a refresh: a new access token and, when the presented refresh token was exchanged, the rotated session to write in the
/// cookie. <see cref="Rotated"/> is null when a just-rotated token came back within the reuse grace: the cookie is then left as it is.
/// </summary>
internal sealed record SessionRefresh(string AccessToken, DateTimeOffset AccessTokenExpiresAt, IssuedSession? Rotated);
