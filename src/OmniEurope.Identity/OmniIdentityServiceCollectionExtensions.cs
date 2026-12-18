using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Data;
using OmniEurope.Identity.Internal;

namespace OmniEurope.Identity.DependencyInjection;

/// <summary>Registers the identity server.</summary>
public static class OmniIdentityServiceCollectionExtensions
{
    /// <summary>
    /// Registers the identity server over the application's own context, which must call
    /// <see cref="OmniIdentityModelBuilderExtensions.ApplyOmniIdentityModel"/> and be registered with <c>AddDbContext</c>.
    /// </summary>
    /// <typeparam name="TContext">Context holding the identity tables.</typeparam>
    /// <param name="services">Service collection.</param>
    /// <param name="configure">Sets the options (at least <see cref="IdentityJwtOptions.SigningKey"/>).</param>
    /// <returns>The same service collection.</returns>
    public static IServiceCollection AddOmniIdentity<TContext>(this IServiceCollection services, Action<OmniIdentityOptions> configure)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.AddOptions<OmniIdentityOptions>().Configure(configure).ValidateOnStart();
        services.AddSingleton<IValidateOptions<OmniIdentityOptions>, OmniIdentityOptionsValidator>();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IIdentityPasswordHasher, IdentityPasswordHasher>();
        services.AddDataProtection();
        services.AddScoped(provider => new IdentityDb(provider.GetRequiredService<TContext>()));
        AddInternals(services);
        AddAuthentication(services);
        return services;
    }

    /// <summary>Registers the identity server with the ready-made <see cref="OmniIdentityDbContext"/>.</summary>
    /// <param name="services">Service collection.</param>
    /// <param name="configureDatabase">Chooses the provider and connection, for example <c>db =&gt; db.UseNpgsql(connectionString)</c>.</param>
    /// <param name="configure">Sets the options (at least <see cref="IdentityJwtOptions.SigningKey"/>).</param>
    /// <returns>The same service collection.</returns>
    public static IServiceCollection AddOmniIdentity(
        this IServiceCollection services, Action<DbContextOptionsBuilder> configureDatabase, Action<OmniIdentityOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configureDatabase);
        services.AddDbContext<OmniIdentityDbContext>(configureDatabase);
        return services.AddOmniIdentity<OmniIdentityDbContext>(configure);
    }

    private static void AddInternals(IServiceCollection services)
    {
        services.AddSingleton<IdentityFeatureState>();
        services.AddSingleton<IdentityEndpointState>();
        services.AddSingleton<IdentityRateLimiter>();
        services.AddSingleton<AccessTokenIssuer>();
        services.AddSingleton<BootstrapAdministrators>();
        services.AddSingleton<SessionCookie>();
        services.AddScoped<SessionService>();
        services.AddScoped<LockoutTracker>();
        services.AddScoped<UserTokenService>();
        services.AddScoped<TwoFactorService>();
        services.AddScoped<LoginService>();
        services.AddScoped<EmailFlowService>();
        services.AddScoped<UserProfiles>();
        services.AddScoped<AccountService>();
        services.AddScoped<AdminUserService>();
        services.AddScoped<RoleService>();
        services.AddScoped<ResourceGrantService>();
        services.AddScoped<OrganizationService>();
        services.AddScoped<OrganizationRights>();
        services.AddScoped<ImpersonationPolicy>();
        services.AddScoped<ImpersonationLog>();
        services.AddScoped<SessionAccessTokens>();
        services.AddScoped<ImpersonationService>();
        services.AddScoped<SessionCleaner>();
        services.AddScoped<CurrentOrganization>();
        services.AddScoped<ICurrentOrganization>(provider => provider.GetRequiredService<CurrentOrganization>());
        services.AddScoped<IIdentityAuthorization, IdentityAuthorizationService>();
        // First, so the no-store mark is armed before the organization check can answer.
        services.AddTransient<IStartupFilter, IdentityNoStoreStartupFilter>();
        services.AddTransient<IStartupFilter, CurrentOrganizationStartupFilter>();
        services.AddHostedService<IdentityStartupService>();
        services.AddHostedService<SessionCleanupService>();
    }

    private static void AddAuthentication(IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer(OmniIdentityDefaults.AuthenticationScheme);
        services.Configure<AuthenticationOptions>(options => options.DefaultScheme ??= OmniIdentityDefaults.AuthenticationScheme);
        services.AddSingleton<IConfigureOptions<JwtBearerOptions>, ConfigureIdentityJwtBearer>();
        services.AddAuthorizationBuilder()
            .AddPolicy(OmniIdentityDefaults.SignedInPolicy, policy => policy
                .AddAuthenticationSchemes(OmniIdentityDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser())
            .AddPolicy(OmniIdentityDefaults.AdministratorPolicy, policy => policy
                .AddAuthenticationSchemes(OmniIdentityDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .AddRequirements(new AdministratorRequirement()));
        services.AddScoped<IAuthorizationHandler, AdministratorAuthorizationHandler>();
        services.AddScoped<IAuthorizationHandler, PermissionAuthorizationHandler>();
        services.AddScoped<IAuthorizationHandler, ResourcePermissionAuthorizationHandler>();
    }
}
