namespace OmniEurope.Identity.Contracts;

/// <summary>Confirms an e-mail address with the token received by e-mail.</summary>
/// <param name="Token">Token from the confirmation link.</param>
public sealed record ConfirmEmailRequest(string Token);
