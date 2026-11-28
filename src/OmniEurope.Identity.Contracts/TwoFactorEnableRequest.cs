namespace OmniEurope.Identity.Contracts;

/// <summary>Turns the authenticator on, proved by a first code.</summary>
/// <param name="Code">Six-digit code shown by the authenticator.</param>
public sealed record TwoFactorEnableRequest(string Code);
