using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace OmniEurope.Identity.Data;

/// <summary>Adds the identity tables to an application's own <see cref="DbContext"/>.</summary>
public static class OmniIdentityModelBuilderExtensions
{
    /// <summary>Default prefix of the identity table names.</summary>
    public const string DefaultTablePrefix = OmniIdentityOptions.DefaultTablePrefix;

    private static readonly ValueConverter<DateTime, DateTime> UtcConverter =
        new(value => value, value => DateTime.SpecifyKind(value, DateTimeKind.Utc));

    private static readonly ValueConverter<DateTime?, DateTime?> NullableUtcConverter =
        new(value => value, value => value.HasValue ? DateTime.SpecifyKind(value.Value, DateTimeKind.Utc) : null);

    /// <summary>
    /// Maps the identity entities. Call it from <c>OnModelCreating</c> of the context passed to <c>AddOmniIdentity&lt;TContext&gt;</c>.
    /// The mapping uses no provider-specific feature; the application creates the schema (migrations or <c>EnsureCreated</c>).
    /// </summary>
    /// <param name="modelBuilder">Model builder of the context.</param>
    /// <param name="tablePrefix">Prefix of every identity table name.</param>
    /// <returns>The same model builder.</returns>
    public static ModelBuilder ApplyOmniIdentityModel(this ModelBuilder modelBuilder, string tablePrefix = DefaultTablePrefix)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        ArgumentNullException.ThrowIfNull(tablePrefix);
        MapUsers(modelBuilder.Entity<OmniUser>(), tablePrefix);
        MapSessions(modelBuilder, tablePrefix);
        MapUserTokens(modelBuilder, tablePrefix);
        MapRoles(modelBuilder, tablePrefix);
        MapOrganizations(modelBuilder, tablePrefix);
        MapResourceGrants(modelBuilder.Entity<OmniResourceGrant>(), tablePrefix);
        MapImpersonations(modelBuilder.Entity<OmniImpersonation>(), tablePrefix);
        ApplyUtcConverters(modelBuilder);
        return modelBuilder;
    }

    private static void MapUsers(EntityTypeBuilder<OmniUser> user, string prefix)
    {
        user.ToTable(prefix + "users");
        user.HasKey(x => x.Id);
        user.Property(x => x.Email).HasMaxLength(256).IsRequired();
        user.Property(x => x.NormalizedEmail).HasMaxLength(256).IsRequired();
        user.HasIndex(x => x.NormalizedEmail).IsUnique();
        user.Property(x => x.DisplayName).HasMaxLength(100).IsRequired();
        user.Property(x => x.PasswordHash).HasMaxLength(512);
        user.Property(x => x.TwoFactorSecret).HasMaxLength(1024);
        user.Property(x => x.RecoveryCodeKey).HasMaxLength(1024);
    }

    private static void MapSessions(ModelBuilder modelBuilder, string prefix)
    {
        var session = modelBuilder.Entity<OmniSession>();
        session.ToTable(prefix + "sessions");
        session.HasKey(x => x.Id);
        session.HasOne<OmniUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);

        var token = modelBuilder.Entity<OmniRefreshToken>();
        token.ToTable(prefix + "refresh_tokens");
        token.HasKey(x => x.Id);
        token.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        token.HasIndex(x => x.TokenHash).IsUnique();
        token.HasIndex(x => x.ExpiresAt);
        token.HasOne<OmniSession>().WithMany().HasForeignKey(x => x.SessionId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapUserTokens(ModelBuilder modelBuilder, string prefix)
    {
        var token = modelBuilder.Entity<OmniUserToken>();
        token.ToTable(prefix + "user_tokens");
        token.HasKey(x => x.Id);
        token.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        token.HasIndex(x => x.TokenHash).IsUnique();
        token.HasOne<OmniUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);

        var code = modelBuilder.Entity<OmniRecoveryCode>();
        code.ToTable(prefix + "recovery_codes");
        code.HasKey(x => x.Id);
        code.Property(x => x.CodeHash).HasMaxLength(64).IsRequired();
        code.HasIndex(x => new { x.UserId, x.CodeHash });
        code.HasOne<OmniUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapRoles(ModelBuilder modelBuilder, string prefix)
    {
        var role = modelBuilder.Entity<OmniRole>();
        role.ToTable(prefix + "roles");
        role.HasKey(x => x.Id);
        role.Property(x => x.Name).HasMaxLength(100).IsRequired();
        role.HasIndex(x => x.Name).IsUnique();

        var permission = modelBuilder.Entity<OmniRolePermission>();
        permission.ToTable(prefix + "role_permissions");
        permission.HasKey(x => new { x.RoleId, x.Permission });
        permission.Property(x => x.Permission).HasMaxLength(200);
        permission.HasOne<OmniRole>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);

        var userRole = modelBuilder.Entity<OmniUserRole>();
        userRole.ToTable(prefix + "user_roles");
        userRole.HasKey(x => x.Id);
        userRole.HasIndex(x => new { x.UserId, x.RoleId, x.OrganizationId });
        userRole.HasOne<OmniUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        userRole.HasOne<OmniRole>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        userRole.HasOne<OmniOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapOrganizations(ModelBuilder modelBuilder, string prefix)
    {
        var organization = modelBuilder.Entity<OmniOrganization>();
        organization.ToTable(prefix + "organizations");
        organization.HasKey(x => x.Id);
        organization.Property(x => x.Name).HasMaxLength(100).IsRequired();
        organization.Property(x => x.Slug).HasMaxLength(120).IsRequired();
        organization.HasIndex(x => x.Slug).IsUnique();

        var member = modelBuilder.Entity<OmniOrganizationMember>();
        member.ToTable(prefix + "organization_members");
        member.HasKey(x => new { x.OrganizationId, x.UserId });
        member.HasIndex(x => x.UserId);
        member.HasOne<OmniOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        member.HasOne<OmniUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapResourceGrants(EntityTypeBuilder<OmniResourceGrant> grant, string prefix)
    {
        grant.ToTable(prefix + "resource_grants");
        grant.HasKey(x => x.Id);
        grant.Property(x => x.ResourceType).HasMaxLength(100).IsRequired();
        grant.Property(x => x.ResourceId).HasMaxLength(200).IsRequired();
        grant.Property(x => x.Permission).HasMaxLength(200).IsRequired();
        grant.HasIndex(x => new { x.UserId, x.OrganizationId, x.ResourceType, x.ResourceId, x.Permission }).IsUnique();
        grant.HasOne<OmniUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        grant.HasOne<OmniOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
    }

    // No foreign key: the audit trail outlives the session, the actor and the target.
    private static void MapImpersonations(EntityTypeBuilder<OmniImpersonation> impersonation, string prefix)
    {
        impersonation.ToTable(prefix + "impersonations");
        impersonation.HasKey(x => x.Id);
        impersonation.Property(x => x.ActorEmail).HasMaxLength(256).IsRequired();
        impersonation.Property(x => x.TargetEmail).HasMaxLength(256).IsRequired();
        impersonation.Property(x => x.Reason).HasMaxLength(500).IsRequired();
        impersonation.Property(x => x.IpAddress).HasMaxLength(64);
        impersonation.Property(x => x.EndReason).HasMaxLength(32);
        impersonation.HasIndex(x => x.SessionId);
        impersonation.HasIndex(x => new { x.OrganizationId, x.StartedAt });
        impersonation.HasIndex(x => x.StartedAt);
    }

    // Dates are written in UTC; reading them back marks them UTC so every provider round-trips the same value.
    private static void ApplyUtcConverters(ModelBuilder modelBuilder)
    {
        Type[] identityTypes =
        [
            typeof(OmniUser), typeof(OmniSession), typeof(OmniRefreshToken), typeof(OmniUserToken), typeof(OmniRecoveryCode), typeof(OmniRole),
            typeof(OmniOrganization), typeof(OmniOrganizationMember), typeof(OmniResourceGrant), typeof(OmniImpersonation),
        ];
        foreach (var type in identityTypes)
        {
            var entity = modelBuilder.Entity(type);
            foreach (var property in type.GetProperties())
            {
                if (property.PropertyType == typeof(DateTime))
                {
                    entity.Property(property.Name).HasConversion(UtcConverter);
                }
                else if (property.PropertyType == typeof(DateTime?))
                {
                    entity.Property(property.Name).HasConversion(NullableUtcConverter);
                }
            }
        }
    }
}
