namespace OmniEurope.Identity;

/// <summary>A resource of the application a permission can be granted on, for example one project.</summary>
/// <param name="Type">Kind of resource, for example <c>project</c>.</param>
/// <param name="Id">Identifier of the resource, as the application writes it.</param>
public sealed record IdentityResource(string Type, string Id);
