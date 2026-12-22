using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Keeps the text of every database command the test context runs, so a test can count the statements of one request.</summary>
public sealed class CommandCounter : DbCommandInterceptor
{
    private readonly ConcurrentQueue<Statement> commands = new();

    /// <summary>Registers the counter on the test context; pass it to <see cref="HostSettings.Services"/>.</summary>
    public Action<IServiceCollection> Register => services => services.ConfigureDbContext<TestDbContext>(options => options.AddInterceptors(this));

    /// <summary>Every command counted since the last reset.</summary>
    public IReadOnlyList<string> Commands => [.. commands.Select(statement => statement.Text)];

    /// <summary>The same commands, each with the identifiers it was given.</summary>
    public IReadOnlyList<Statement> Statements => [.. commands];

    /// <summary>Forgets the commands counted so far.</summary>
    public void Reset() => commands.Clear();

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
    {
        Keep(command);
        return ValueTask.FromResult(result);
    }

    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
    {
        Keep(command);
        return ValueTask.FromResult(result);
    }

    private void Keep(DbCommand command) =>
        commands.Enqueue(new Statement(command.CommandText, [.. command.Parameters.Cast<DbParameter>().Select(parameter => parameter.Value).OfType<Guid>()], command.Transaction));

    /// <summary>One command: its text, the identifiers among its parameters and the transaction it ran in, null outside of one.</summary>
    public sealed record Statement(string Text, IReadOnlyList<Guid> Identifiers, DbTransaction? Transaction);
}
