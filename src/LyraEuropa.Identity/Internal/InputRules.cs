using System.Net.Mail;

namespace LyraEuropa.Identity.Internal;

/// <summary>Checks and normalizes what users type.</summary>
internal static class InputRules
{
    public const int MaximumEmailLength = 256;
    public const int MaximumNameLength = 100;

    /// <summary>
    /// The one form under which an address is stored, looked up, compared and sealed in a link: trimmed, in <see cref="UpperCase"/>.
    /// </summary>
    public static string NormalizeEmail(string email) => UpperCase(email.Trim());

    /// <summary>
    /// The invariant upper case, except that a character outside ASCII never becomes an ASCII one: it is kept as it is. The upper case of
    /// the long s (U+017F) is S, which would make two mailboxes one address. Nothing else in the package upper-cases a text.
    /// </summary>
    public static string UpperCase(string text) =>
        string.Create(text.Length, text, static (upper, source) =>
        {
            source.AsSpan().ToUpperInvariant(upper);
            for (var index = 0; index < upper.Length; index++)
            {
                if (char.IsAscii(upper[index]) && !char.IsAscii(source[index]))
                {
                    upper[index] = source[index];
                }
            }
        });

    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return false;
        }

        var trimmed = email.Trim();
        return trimmed.Length <= MaximumEmailLength
            && MailAddress.TryCreate(trimmed, out var address)
            && string.Equals(address.Address, trimmed, StringComparison.Ordinal);
    }

    public static bool IsValidName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && name.Trim().Length <= MaximumNameLength;

    public static IdentityError? CheckPassword(string? password, int minimumLength)
    {
        if (string.IsNullOrEmpty(password) || password.Length < minimumLength)
        {
            return IdentityErrors.WeakPassword($"The password needs at least {minimumLength} characters.");
        }

        return password.Length > IdentityPasswordOptions.MaximumLength
            ? IdentityErrors.WeakPassword($"The password has at most {IdentityPasswordOptions.MaximumLength} characters.")
            : null;
    }
}
