using Microsoft.Extensions.Options;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>
/// Gives the administrator flag to the configured addresses, only once the address is proved (or proof is not required),
/// so registering with someone else's address grants nothing while confirmation is on.
/// </summary>
internal sealed class BootstrapAdministrators(IOptions<OmniIdentityOptions> options, IdentityFeatureState features)
{
    public IReadOnlyCollection<string> NormalizedEmails =>
        [.. options.Value.BootstrapAdministrators.Where(InputRules.IsValidEmail).Select(InputRules.NormalizeEmail).Distinct(StringComparer.Ordinal)];

    public bool Apply(OmniUser user)
    {
        var eligible = !user.IsAdministrator
            && (user.EmailConfirmed || !features.EmailConfirmationRequired)
            && NormalizedEmails.Contains(user.NormalizedEmail, StringComparer.Ordinal);
        if (eligible)
        {
            user.IsAdministrator = true;
        }

        return eligible;
    }
}
