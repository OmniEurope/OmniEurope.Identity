using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor;

/// <summary>English sentences for the error codes of the identity API, shown by the account pages.</summary>
public static class IdentityMessages
{
    /// <summary>Sentence for an error code.</summary>
    /// <param name="errorCode">Value of <see cref="IdentityCallResult.ErrorCode"/>.</param>
    public static string Describe(string? errorCode) => errorCode switch
    {
        null => string.Empty,
        IdentityErrorCodes.InvalidCredentials => "Wrong e-mail address or password.",
        IdentityErrorCodes.LockedOut => "Too many failed attempts. Try again later.",
        IdentityErrorCodes.AccountDisabled => "This account is disabled.",
        IdentityErrorCodes.EmailNotConfirmed => "Confirm your e-mail address before signing in.",
        IdentityErrorCodes.InvalidTwoFactorCode => "Wrong or expired code.",
        IdentityErrorCodes.WeakPassword => "This password is too weak.",
        IdentityErrorCodes.EmailTaken => "An account already uses this e-mail address.",
        IdentityErrorCodes.InvalidToken => "This link is wrong, already used or expired.",
        IdentityErrorCodes.SessionExpired => "Your session has ended. Sign in again.",
        IdentityErrorCodes.RegistrationClosed => "Account creation is closed.",
        IdentityErrorCodes.ValidationFailed => "A field is missing or malformed.",
        IdentityErrorCodes.FeatureDisabled => "This feature is turned off.",
        IdentityErrorCodes.Forbidden or "http_403" => "You do not have access to this action.",
        IdentityErrorCodes.NotFound => "This item does not exist or is not visible to you.",
        IdentityErrorCodes.TooManyRequests or "http_429" => "Too many requests. Wait a moment and try again.",
        IdentityCallResult.Unreachable => "The server cannot be reached. Check the connection and try again.",
        _ => "The request failed. Try again.",
    };
}
