using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>The identity tables of the context the application registered.</summary>
/// <param name="context">Context mapping the identity model.</param>
internal sealed class IdentityDb(DbContext context)
{
    public DbSet<OmniUser> Users => context.Set<OmniUser>();

    public DbSet<OmniSession> Sessions => context.Set<OmniSession>();

    public DbSet<OmniRefreshToken> RefreshTokens => context.Set<OmniRefreshToken>();

    public DbSet<OmniUserToken> UserTokens => context.Set<OmniUserToken>();

    public DbSet<OmniRecoveryCode> RecoveryCodes => context.Set<OmniRecoveryCode>();

    public DbSet<OmniRole> Roles => context.Set<OmniRole>();

    public DbSet<OmniRolePermission> RolePermissions => context.Set<OmniRolePermission>();

    public DbSet<OmniUserRole> UserRoles => context.Set<OmniUserRole>();

    public DbSet<OmniOrganization> Organizations => context.Set<OmniOrganization>();

    public DbSet<OmniOrganizationMember> Members => context.Set<OmniOrganizationMember>();

    public DbSet<OmniResourceGrant> ResourceGrants => context.Set<OmniResourceGrant>();

    public Task<int> SaveChangesAsync(CancellationToken cancellationToken) => context.SaveChangesAsync(cancellationToken);

    public void Detach(object entity) => context.Entry(entity).State = EntityState.Detached;
}
