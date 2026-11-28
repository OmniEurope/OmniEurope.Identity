using System.Net;

namespace OmniEurope.Identity.Blazor;

/// <summary>Outcome of a call to the identity API that answers no content.</summary>
/// <param name="Status">HTTP status of the answer.</param>
/// <param name="ErrorCode">Value of the problem details <c>code</c>, or <c>http_NNN</c> when the server gave none; null on success.</param>
public record IdentityCallResult(HttpStatusCode Status, string? ErrorCode)
{
    /// <summary>True when the server accepted the call.</summary>
    public bool Succeeded => ErrorCode is null;
}
