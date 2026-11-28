namespace OmniEurope.Identity.Blazor;

/// <summary>Organization the user works in; sent with every authorized call so the server scopes the data to it.</summary>
public sealed class CurrentOrganization
{
    /// <summary>Selected organization, or null.</summary>
    public Guid? Id { get; private set; }

    /// <summary>Raised when the selection changes.</summary>
    public event Action? Changed;

    /// <summary>Selects an organization, or none.</summary>
    /// <param name="organizationId">Organization identifier, or null.</param>
    public void Select(Guid? organizationId)
    {
        if (Id == organizationId)
        {
            return;
        }

        Id = organizationId;
        Changed?.Invoke();
    }
}
