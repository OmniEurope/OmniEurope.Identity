namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>
/// A request started while another one is stopped between two of its statements. When the database makes it wait for the stopped
/// request, the stopped one goes on after a short pause and the rival ends after it; otherwise it ends inside the pause.
/// </summary>
public sealed class Rival(Func<Task<HttpResponseMessage>> send)
{
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(700);
    private Task<HttpResponseMessage>? answer;

    public async Task RunMeanwhileAsync()
    {
        answer = Task.Run(send);
        await Task.WhenAny(answer, Task.Delay(Pause, TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// Runs the rival to its end when the request the hook stopped holds no transaction. When it holds one, the rival is only started: SQLite
    /// runs one writing transaction at a time, so all the rival writes comes after the commit of the stopped request. Nothing depends on a delay.
    /// </summary>
    public async Task RunAgainstAsync(CommandHook stopped)
    {
        answer = Task.Run(send);
        if (!stopped.FiredInTransaction)
        {
            await answer;
        }
    }

    /// <summary>The answer of the rival, sent now when the other request never reached the statement it was to be stopped at.</summary>
    public Task<HttpResponseMessage> AnswerAsync() => answer ?? send();
}
