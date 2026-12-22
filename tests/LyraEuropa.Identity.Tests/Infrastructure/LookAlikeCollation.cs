using System.Data.Common;
using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>
/// Gives the normalized addresses and the role names a collation that ignores accents and case, as an application may choose it and as some
/// servers do by default: the database then finds one address when it is asked for another, and the unique indexes refuse the second one.
/// Needs <see cref="HostSettings.ConnectionPerContext"/>: SQLite learns the collation when a connection opens.
/// </summary>
public sealed class LookAlikeCollation(ModelCustomizerDependencies dependencies) : RelationalModelCustomizer(dependencies)
{
    private const string Name = "look_alike";

    /// <summary>Registers the collation on the test context; pass it to <see cref="HostSettings.Services"/>.</summary>
    public static void Register(IServiceCollection services) => services.ConfigureDbContext<TestDbContext>(
        options => options.ReplaceService<IModelCustomizer, LookAlikeCollation>().AddInterceptors(new CollationOnOpen()));

    public override void Customize(ModelBuilder modelBuilder, DbContext context)
    {
        base.Customize(modelBuilder, context);
        modelBuilder.Entity<LyraUser>().Property(user => user.NormalizedEmail).UseCollation(Name);
        modelBuilder.Entity<LyraRole>().Property(role => role.Name).UseCollation(Name);
    }

    private sealed class CollationOnOpen : DbConnectionInterceptor
    {
        public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData) => Create(connection);

        public override Task ConnectionOpenedAsync(DbConnection connection, ConnectionEndEventData eventData, CancellationToken cancellationToken = default)
        {
            Create(connection);
            return Task.CompletedTask;
        }

        private static void Create(DbConnection connection) => ((SqliteConnection)connection).CreateCollation(
            Name, (left, right) => CultureInfo.InvariantCulture.CompareInfo.Compare(left, right, CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace));
    }
}
