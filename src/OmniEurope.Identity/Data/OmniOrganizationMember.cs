namespace OmniEurope.Identity.Data;

/// <summary>Membership of a user in an organization.</summary>
public sealed class OmniOrganizationMember
{
    /// <summary>Organization.</summary>
    public Guid OrganizationId { get; set; }

    /// <summary>Member.</summary>
    public Guid UserId { get; set; }

    /// <summary>Date (UTC) the user joined.</summary>
    public DateTime JoinedAt { get; set; }
}
