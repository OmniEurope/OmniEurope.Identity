using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>
/// At startup, creates the organization owner role when organizations are on, and gives the administrator flag to the bootstrap addresses
/// that already have a confirmed account the list never promoted. The schema must exist before the host starts.
/// </summary>
internal sealed class IdentityStartupService(IServiceScopeFactory scopes) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var scope = scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            var services = scope.ServiceProvider;
            var db = services.GetRequiredService<IdentityDb>();
            var options = services.GetRequiredService<IOptions<OmniIdentityOptions>>().Value;
            if (options.Organizations.Enabled)
            {
                await EnsureOwnerRoleAsync(db, options, services.GetRequiredService<TimeProvider>(), cancellationToken).ConfigureAwait(false);
            }

            await PromoteBootstrapAdministratorsAsync(db, services.GetRequiredService<BootstrapAdministrators>(), cancellationToken).ConfigureAwait(false);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private static async Task EnsureOwnerRoleAsync(IdentityDb db, OmniIdentityOptions options, TimeProvider time, CancellationToken cancellationToken)
    {
        if (await db.Roles.AnyAsync(role => role.IsOwnerRole, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        var role = new OmniRole { Id = Guid.NewGuid(), Name = options.Organizations.OwnerRoleName, IsOwnerRole = true, CreatedAt = time.GetUtcNow().UtcDateTime };
        db.Roles.Add(role);
        db.RolePermissions.Add(new OmniRolePermission { RoleId = role.Id, Permission = IdentityPermissions.ManageOrganization });
    }

    private static async Task PromoteBootstrapAdministratorsAsync(IdentityDb db, BootstrapAdministrators bootstrap, CancellationToken cancellationToken)
    {
        var emails = bootstrap.NormalizedEmails.ToList();
        if (emails.Count == 0)
        {
            return;
        }

        var users = await db.Users.Where(user => emails.Contains(user.NormalizedEmail) && user.EmailConfirmed && user.BootstrapAppliedAt == null)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var user in users)
        {
            bootstrap.Apply(user);
        }
    }
}
