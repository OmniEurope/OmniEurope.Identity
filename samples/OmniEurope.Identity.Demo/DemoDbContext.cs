using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Demo;

/// <summary>The application's own context, holding its data and the identity tables.</summary>
public sealed class DemoDbContext(DbContextOptions<DemoDbContext> options) : DbContext(options)
{
    public DbSet<DemoNote> Notes => Set<DemoNote>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyOmniIdentityModel();
        modelBuilder.Entity<DemoNote>().ToTable("demo_notes");
    }
}
