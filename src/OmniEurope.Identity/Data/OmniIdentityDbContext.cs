using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace OmniEurope.Identity.Data;

/// <summary>Ready-made context holding only the identity tables, for applications that keep identity in its own database or context.</summary>
/// <param name="options">Context options (provider and connection).</param>
/// <param name="identityOptions">Identity options; <see cref="OmniIdentityOptions.TablePrefix"/> names the tables.</param>
public class OmniIdentityDbContext(DbContextOptions<OmniIdentityDbContext> options, IOptions<OmniIdentityOptions> identityOptions)
    : DbContext(options)
{
    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyOmniIdentityModel(identityOptions.Value.TablePrefix);
    }
}
