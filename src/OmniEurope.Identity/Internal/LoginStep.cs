using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Internal;

/// <summary>Answer of a sign-in step, and the session to put in the cookie when one opened.</summary>
internal sealed record LoginStep(LoginResult Result, IssuedSession? Session);
