using System.Collections.Frozen;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>English sentences for the error codes of the identity API, shown by the account pages.</summary>
public static class IdentityMessages
{
    /// <summary>Sentence of a code that has none of its own.</summary>
    public const string Fallback = "The request failed. Try again.";

    private const string NoAccess = "You do not have access to this action.";
    private const string TooManyRequests = "Too many requests. Wait a moment and try again.";

    private static readonly FrozenDictionary<string, string> Sentences = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [IdentityErrorCodes.InvalidCredentials] = "Wrong e-mail address or password.",
        [IdentityErrorCodes.LockedOut] = "Too many failed attempts. Try again later.",
        [IdentityErrorCodes.AccountDisabled] = "This account is disabled.",
        [IdentityErrorCodes.EmailNotConfirmed] = "Confirm your e-mail address before signing in.",
        [IdentityErrorCodes.InvalidTwoFactorCode] = "Wrong or expired code.",
        [IdentityErrorCodes.WeakPassword] = "This password is too weak.",
        [IdentityErrorCodes.EmailTaken] = "An account already uses this e-mail address.",
        [IdentityErrorCodes.InvalidToken] = "This link is wrong, already used or expired.",
        [IdentityErrorCodes.SessionExpired] = "Your session has ended. Sign in again.",
        [IdentityErrorCodes.RegistrationClosed] = "Account creation is closed.",
        [IdentityErrorCodes.ValidationFailed] = "A field is missing or malformed.",
        [IdentityErrorCodes.FeatureDisabled] = "This feature is turned off.",
        [IdentityErrorCodes.EmailNotSent] = "The e-mail could not be sent. Try again later; if it keeps failing, check the mail service of the application.",
        [IdentityErrorCodes.Forbidden] = NoAccess,
        ["http_403"] = NoAccess,
        [IdentityErrorCodes.NotFound] = "This item does not exist or is not visible to you.",
        [IdentityErrorCodes.TooManyRequests] = TooManyRequests,
        ["http_429"] = TooManyRequests,
        [IdentityErrorCodes.AlreadyMember] = "This person is already a member of the organization. Use \"Change roles\" to change their roles.",
        [IdentityErrorCodes.LastOwner] = "An organization keeps at least one owner.",
        [IdentityErrorCodes.LastAdministrator] = "The application keeps at least one administrator who can sign in: enabled and, when confirmation is required, with a confirmed address.",
        [IdentityErrorCodes.RoleNameTaken] = "A role already uses this name.",
        [IdentityErrorCodes.ImpersonationRestricted] = "This action is not available while you view the application as another user.",
        [IdentityCallResult.Unreachable] = "The server cannot be reached. Check the connection and try again.",
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>Sentence for an error code: empty for no code, <see cref="Fallback"/> for a code without a sentence of its own.</summary>
    /// <param name="errorCode">Value of <see cref="IdentityCallResult.ErrorCode"/>.</param>
    public static string Describe(string? errorCode) =>
        errorCode is null ? string.Empty : Sentences.GetValueOrDefault(errorCode, Fallback);

    /// <summary>
    /// Sentence for an error code answered to a form that asks for the current password of a signed-in user: a refused credential
    /// is that password, never the address.
    /// </summary>
    /// <param name="errorCode">Value of <see cref="IdentityCallResult.ErrorCode"/>.</param>
    public static string DescribeForCurrentPassword(string? errorCode) =>
        errorCode == IdentityErrorCodes.InvalidCredentials ? "Wrong password." : Describe(errorCode);

    /// <summary>
    /// Sentence for an error code answered to setting the authenticator up, turning it on or turning it off. The form sends every field, so a
    /// refused state is the authenticator itself: another session of the account turned it on, or removed its secret, meanwhile.
    /// </summary>
    /// <param name="errorCode">Value of <see cref="IdentityCallResult.ErrorCode"/>.</param>
    public static string DescribeForAuthenticator(string? errorCode) => errorCode == IdentityErrorCodes.ValidationFailed
        ? "The authenticator was changed in another session. Reload this page to see whether it is on."
        : DescribeForCurrentPassword(errorCode);

    /// <summary>
    /// Sentence for an error code answered to the second sign-in step: a refused token is the sign-in itself, expired or already
    /// used, never an e-mail link.
    /// </summary>
    /// <param name="errorCode">Value of <see cref="IdentityCallResult.ErrorCode"/>.</param>
    public static string DescribeForTwoFactorSignIn(string? errorCode) =>
        errorCode == IdentityErrorCodes.InvalidToken ? "The sign-in took too long or was already used. Sign in again." : Describe(errorCode);
}
