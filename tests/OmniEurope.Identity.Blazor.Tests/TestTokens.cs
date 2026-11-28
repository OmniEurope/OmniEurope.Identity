using System.Text;

namespace OmniEurope.Identity.Blazor.Tests;

/// <summary>Builds tokens shaped like the server's; the client only reads their payload.</summary>
internal static class TestTokens
{
    internal static string For(string userId, string name, string email, bool administrator = false)
    {
        var admin = administrator ? ",\"oe_admin\":\"true\"" : string.Empty;
        var payload = $$"""{"sub":"{{userId}}","name":"{{name}}","email":"{{email}}"{{admin}},"role":["reader","writer"]}""";
        return $"{Encode("""{"alg":"HS256","typ":"JWT"}""")}.{Encode(payload)}.signature";
    }

    private static string Encode(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
