using System.Net;
using System.Net.Http.Headers;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor;

/// <summary>
/// Adds the access token and the current organization to a request. On a 401 answer it renews the token once and
/// sends the request again; a second 401 ends the session.
/// </summary>
public sealed class IdentityBearerHandler : DelegatingHandler
{
    private readonly IdentitySession _session;
    private readonly CurrentOrganization _organization;

    /// <summary>Creates the handler.</summary>
    /// <param name="session">The session that holds the token.</param>
    /// <param name="organization">The current organization.</param>
    public IdentityBearerHandler(IdentitySession session, CurrentOrganization organization)
    {
        _session = session;
        _organization = organization;
    }

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var token = await _session.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        var content = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        Prepare(request, token);
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized || token is null)
        {
            return response;
        }

        response.Dispose();
        if (!await _session.RenewAsync().WaitAsync(cancellationToken).ConfigureAwait(false))
        {
            return new HttpResponseMessage(HttpStatusCode.Unauthorized) { RequestMessage = request };
        }

        using var retry = Copy(request, content);
        Prepare(retry, await _session.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false));
        var second = await base.SendAsync(retry, cancellationToken).ConfigureAwait(false);
        if (second.StatusCode == HttpStatusCode.Unauthorized)
        {
            _session.SignedOut();
        }

        return second;
    }

    private void Prepare(HttpRequestMessage request, string? token)
    {
        request.Headers.Authorization = token is null ? null : new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Remove(IdentityRoutes.OrganizationHeader);
        if (_organization.Id is { } organizationId)
        {
            request.Headers.Add(IdentityRoutes.OrganizationHeader, organizationId.ToString());
        }
    }

    private static HttpRequestMessage Copy(HttpRequestMessage request, byte[]? content)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri) { Version = request.Version };
        foreach (var header in request.Headers)
        {
            copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        foreach (var option in request.Options)
        {
            copy.Options.TryAdd(option.Key, option.Value);
        }

        if (content is not null)
        {
            copy.Content = new ByteArrayContent(content);
            foreach (var header in request.Content!.Headers)
            {
                copy.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        return copy;
    }
}
