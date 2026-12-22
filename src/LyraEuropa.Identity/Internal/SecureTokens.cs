using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Random opaque tokens and their stored hash. A token may be bound to a text (the address it is sent to): it then ends with a seal computed
/// from both, which says nothing without the token and tells later whether the text is still the same. The stored hash covers the seal, so
/// only the seal written here is ever accepted.
/// </summary>
internal static class SecureTokens
{
    public const int TokenBytes = 32;
    private const int SealBytes = 16;
    private const char SealSeparator = '.'; // Never in base64url, and left as it is in a link.

    public static string Create() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(TokenBytes));

    public static string CreateFor(string text)
    {
        var secret = Create();
        return secret + SealSeparator + Seal(secret, text);
    }

    /// <summary>True when the token was created by <see cref="CreateFor"/> for this very text; false for a token bound to nothing.</summary>
    public static bool IsFor(string token, string text) =>
        token.Split(SealSeparator) is [var secret, var seal] && string.Equals(seal, Seal(secret, text), StringComparison.Ordinal);

    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private static string Seal(string secret, string text) =>
        WebEncoders.Base64UrlEncode(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(text)).AsSpan(0, SealBytes));
}
