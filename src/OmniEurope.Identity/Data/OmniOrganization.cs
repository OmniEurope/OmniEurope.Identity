namespace OmniEurope.Identity.Data;

/// <summary>An organization: a group of users whose data the application keeps apart from other organizations.</summary>
public sealed class OmniOrganization
{
    /// <summary>Organization identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Organization name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Unique URL-safe name.</summary>
    public string Slug { get; set; } = string.Empty;

    /// <summary>Creation date (UTC).</summary>
    public DateTime CreatedAt { get; set; }
}
