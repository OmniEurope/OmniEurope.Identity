namespace OmniEurope.Identity.Data;

/// <summary>One permission on one resource, granted to one user.</summary>
public sealed class OmniResourceGrant
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>User receiving the permission.</summary>
    public Guid UserId { get; set; }

    /// <summary>Kind of resource, chosen by the application.</summary>
    public string ResourceType { get; set; } = string.Empty;

    /// <summary>Resource identifier, as the application writes it.</summary>
    public string ResourceId { get; set; } = string.Empty;

    /// <summary>Permission key, declared by the application.</summary>
    public string Permission { get; set; } = string.Empty;

    /// <summary>Grant date (UTC).</summary>
    public DateTime CreatedAt { get; set; }
}
