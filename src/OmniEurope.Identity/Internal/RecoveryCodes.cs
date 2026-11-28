using System.Security.Cryptography;

namespace OmniEurope.Identity.Internal;

/// <summary>Recovery codes: 12 random base 32 characters (60 bits), shown as three groups of four.</summary>
internal static class RecoveryCodes
{
    public const int Count = 10;
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private const int GroupLength = 4;
    private const int Groups = 3;

    public static string Create()
    {
        var characters = new char[Groups * GroupLength];
        for (var index = 0; index < characters.Length; index++)
        {
            characters[index] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }

        var text = new string(characters);
        return string.Join('-', Enumerable.Range(0, Groups).Select(group => text.Substring(group * GroupLength, GroupLength)));
    }

    public static string Normalize(string code) =>
        code.Replace("-", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal).Trim().ToUpperInvariant();

    public static string Hash(string code) => SecureTokens.Hash(Normalize(code));
}
