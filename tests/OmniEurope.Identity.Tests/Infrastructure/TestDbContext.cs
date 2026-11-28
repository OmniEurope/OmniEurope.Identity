using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Tests.Infrastructure;

/// <summary>An application context holding its own table and the identity tables.</summary>
public sealed class TestDbContext(DbContextOptions<TestDbContext> options) : DbContext(options)
{
    public DbSet<TestProject> Projects => Set<TestProject>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<TestProject>().HasKey(project => project.Id);
        modelBuilder.ApplyOmniIdentityModel();
    }
}
