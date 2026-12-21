using System.Data;
using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>The identity tables of the context the application registered.</summary>
/// <param name="context">Context mapping the identity model.</param>
internal sealed class IdentityDb(DbContext context)
{
    public DbSet<LyraUser> Users => context.Set<LyraUser>();

    public DbSet<LyraSession> Sessions => context.Set<LyraSession>();

    public DbSet<LyraRefreshToken> RefreshTokens => context.Set<LyraRefreshToken>();

    public DbSet<LyraUserToken> UserTokens => context.Set<LyraUserToken>();

    public DbSet<LyraRecoveryCode> RecoveryCodes => context.Set<LyraRecoveryCode>();

    public DbSet<LyraRole> Roles => context.Set<LyraRole>();

    public DbSet<LyraRolePermission> RolePermissions => context.Set<LyraRolePermission>();

    public DbSet<LyraUserRole> UserRoles => context.Set<LyraUserRole>();

    public DbSet<LyraOrganization> Organizations => context.Set<LyraOrganization>();

    public DbSet<LyraOrganizationMember> Members => context.Set<LyraOrganizationMember>();

    public DbSet<LyraResourceGrant> ResourceGrants => context.Set<LyraResourceGrant>();

    public DbSet<LyraImpersonation> Impersonations => context.Set<LyraImpersonation>();

    public Task<int> SaveChangesAsync(CancellationToken cancellationToken) => context.SaveChangesAsync(cancellationToken);

    public void Detach(object entity) => context.Entry(entity).State = EntityState.Detached;

    /// <summary>Reads the entity again from its row, dropping any change not saved.</summary>
    public Task ReloadAsync(object entity, CancellationToken cancellationToken) => context.Entry(entity).ReloadAsync(cancellationToken);

    /// <summary>
    /// Runs the work in a transaction whose first statement writes the organization row, so the works of one organization run one after
    /// the other on every relational provider: the row lock is held until the commit, and the statements of the next work, run once it
    /// gets the lock, see what the previous one committed. A check followed by a change (keeping at least one owner) is then decided on
    /// the committed rows, which a plain conditional statement does not guarantee under read committed or snapshot isolation (two
    /// statements deleting different rows each see the row the other deletes). Inside a transaction already open on the context, the
    /// work joins it. The work decides before it writes: the transaction is committed whatever it returns, and rolled back if it throws.
    /// Locks are always taken in this order: the organization, then roles; so no two works wait for each other.
    /// </summary>
    public Task<T> SerializedForOrganizationAsync<T>(Guid organizationId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockOrganizationAsync(organizationId, token), work, cancellationToken);

    /// <summary>
    /// Runs the work like <see cref="SerializedForOrganizationAsync"/>, under the lock of the role row: the saves, the deletion and the
    /// assignments of one role run one after the other.
    /// </summary>
    public Task<T> SerializedForRoleAsync<T>(Guid roleId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockRoleAsync(roleId, token), work, cancellationToken);

    /// <summary>Runs the work like <see cref="SerializedForOrganizationAsync"/>, under the lock of the user row.</summary>
    public Task<T> SerializedForUserAsync<T>(Guid userId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockUserAsync(userId, token), work, cancellationToken);

    /// <summary>
    /// Runs the work like <see cref="SerializedForOrganizationAsync"/>, under the lock of the session row: two impersonations started at the
    /// same moment from one session run one after the other, so the second sees the first and replaces it.
    /// </summary>
    public Task<T> SerializedForSessionAsync<T>(Guid sessionId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockSessionAsync(sessionId, token), work, cancellationToken);

    /// <summary>
    /// Locks the rows of these roles until the transaction of the current work ends, so none of them is saved or deleted between a
    /// decision on its permissions and the change it allows. One statement per role, in identifier order: two works locking the same
    /// roles never wait for each other in a circle.
    /// </summary>
    public async Task LockRolesAsync(IEnumerable<Guid> roleIds, CancellationToken cancellationToken)
    {
        foreach (var roleId in roleIds.Distinct().Order())
        {
            await LockRoleAsync(roleId, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Runs reads that decide together on one state of the database: under repeatable read, no statement sees a change another request
    /// commits after the first one read. (A provider that locks the rows read instead of keeping a snapshot makes that change wait.)
    /// Inside a transaction already open on the context, the reads join it as it is.
    /// </summary>
    public Task<T> OnOneStateAsync<T>(Func<CancellationToken, Task<T>> reads, CancellationToken cancellationToken) =>
        InTransactionAsync(IsolationLevel.RepeatableRead, reads, cancellationToken);

    private Task<T> SerializedAsync<T>(Func<CancellationToken, Task<int>> lockRow, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        InTransactionAsync(
            IsolationLevel.ReadCommitted,
            async token =>
            {
                await lockRow(token).ConfigureAwait(false);
                return await work(token).ConfigureAwait(false);
            },
            cancellationToken);

    private async Task<T> InTransactionAsync<T>(IsolationLevel isolation, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken)
    {
        if (context.Database.CurrentTransaction is not null)
        {
            return await work(cancellationToken).ConfigureAwait(false);
        }

        // A retrying execution strategy refuses a transaction opened outside of it, so the transaction runs as one retriable unit.
        var trackedBefore = context.ChangeTracker.Entries().Select(entry => entry.Entity).ToHashSet(ReferenceEqualityComparer.Instance);
        return await context.Database.CreateExecutionStrategy().ExecuteAsync(
            async attemptToken =>
            {
                ForgetFailedAttempt(trackedBefore);
                var transaction = await context.Database.BeginTransactionAsync(isolation, attemptToken).ConfigureAwait(false);
                await using (transaction.ConfigureAwait(false))
                {
                    var result = await work(attemptToken).ConfigureAwait(false);
                    await transaction.CommitAsync(attemptToken).ConfigureAwait(false);
                    return result;
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    // What a rolled back attempt loaded or added is forgotten before the next one: a row it added would otherwise be written twice, and a
    // row it changed would be taken for saved. The first attempt finds nothing to forget.
    private void ForgetFailedAttempt(HashSet<object> trackedBefore)
    {
        foreach (var entry in context.ChangeTracker.Entries().ToList())
        {
            if (!trackedBefore.Contains(entry.Entity))
            {
                entry.State = EntityState.Detached;
            }
        }
    }

    // Each rewrites a column with its own value: no data changes, but the row is locked for writing until the transaction ends.
    private Task<int> LockOrganizationAsync(Guid organizationId, CancellationToken cancellationToken) =>
        Organizations.Where(organization => organization.Id == organizationId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(organization => organization.Name, organization => organization.Name), cancellationToken);

    private Task<int> LockRoleAsync(Guid roleId, CancellationToken cancellationToken) =>
        Roles.Where(role => role.Id == roleId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(role => role.IsOwnerRole, role => role.IsOwnerRole), cancellationToken);

    private Task<int> LockUserAsync(Guid userId, CancellationToken cancellationToken) =>
        Users.Where(user => user.Id == userId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.DisplayName, user => user.DisplayName), cancellationToken);

    private Task<int> LockSessionAsync(Guid sessionId, CancellationToken cancellationToken) =>
        Sessions.Where(session => session.Id == sessionId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(session => session.UserId, session => session.UserId), cancellationToken);
}
