using System.Data;
using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>The identity tables of the context the application registered.</summary>
/// <param name="context">Context mapping the identity model.</param>
/// <param name="features">Tells whether signing in needs a confirmed address.</param>
internal sealed class IdentityDb(DbContext context, IdentityFeatureState features)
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

    /// <summary>
    /// Forgets the loaded rows that match, dropping any change not saved. The application shares the context and may have loaded rows that
    /// another request deleted since: such a copy hides that the row is gone, so adding it again, or deleting what it hangs on, would fail.
    /// </summary>
    public void Forget<T>(DbSet<T> rows, Func<T, bool> match)
        where T : class
    {
        foreach (var loaded in rows.Local.Where(match).ToList())
        {
            Detach(loaded);
        }
    }

    /// <summary>Reads the entity again from its row, dropping any change not saved; false when the row no longer exists.</summary>
    public async Task<bool> ReloadAsync(object entity, CancellationToken cancellationToken)
    {
        var entry = context.Entry(entity);
        await entry.ReloadAsync(cancellationToken).ConfigureAwait(false);
        return entry.State != EntityState.Detached;
    }

    /// <summary>
    /// The user as its row has it now, null when there is none. The application shares the context and may have loaded the account before the
    /// request took the lock: a query would answer that copy as it was, so it is read again, dropping any change not saved.
    /// </summary>
    public Task<LyraUser?> ReadUserAsync(Guid userId, CancellationToken cancellationToken) => ReadCommittedAsync(Users, userId, cancellationToken);

    /// <summary>The role as its row has it now, like <see cref="ReadUserAsync"/>.</summary>
    public Task<LyraRole?> ReadRoleAsync(Guid roleId, CancellationToken cancellationToken) => ReadCommittedAsync(Roles, roleId, cancellationToken);

    /// <summary>
    /// The account that uses exactly this normalized address. The database alone never selects an account by its address: under a collation
    /// that ignores accents or case it also finds the account of an address that only looks like it. The caller says how the account is read:
    /// <see cref="Users"/> to change it, the same without tracking to decide on the committed row.
    /// </summary>
    public static async Task<LyraUser?> FindByAddressAsync(IQueryable<LyraUser> users, string normalizedEmail, CancellationToken cancellationToken)
    {
        var found = await users.Where(user => user.NormalizedEmail == normalizedEmail).ToListAsync(cancellationToken).ConfigureAwait(false);
        return found.Find(user => UsesAddress(user, normalizedEmail));
    }

    /// <summary>
    /// True when the account uses exactly this normalized address, whatever the collation of the database. Both columns must say it: the
    /// mail goes to <see cref="LyraUser.Email"/>, and version 1.0.0 stored some addresses under the normalized form of another mailbox
    /// (see <see cref="InputRules.UpperCase"/>). An account whose columns disagree uses neither address.
    /// </summary>
    public static bool UsesAddress(LyraUser user, string normalizedEmail) =>
        string.Equals(user.NormalizedEmail, normalizedEmail, StringComparison.Ordinal)
        && string.Equals(InputRules.NormalizeEmail(user.Email), normalizedEmail, StringComparison.Ordinal);

    /// <summary>
    /// Runs the work in a read committed transaction whose first statement writes the organization row, so the works of one organization
    /// run one after the other: the database keeps the written row locked until the commit, and the statements of the next work, run once
    /// it gets the lock, see what the previous one committed. A check followed by a change (keeping at least one owner) is then decided on
    /// the committed rows, which a plain conditional statement does not guarantee under read committed or snapshot isolation (two
    /// statements deleting different rows each see the row the other deletes). This was run on PostgreSQL (the row lock) and on SQLite (one
    /// writing transaction at a time). SQL Server and MySQL document the same row lock, but nothing was run there. Inside a transaction
    /// already open on the context, the work joins it. The work decides before it writes: the transaction is committed whatever it returns,
    /// and rolled back if it throws. Row locks are taken in one order (the organization, then roles; users by identifier; a user before its
    /// sessions), so no two works wait for each other's row lock in a circle. On SQL Server without READ_COMMITTED_SNAPSHOT, a plain read
    /// waits for a written row too, which this order does not cover: a deadlock stays possible there, and the server then fails one of the two.
    /// </summary>
    public Task<T> SerializedForOrganizationAsync<T>(Guid organizationId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockOrganizationAsync(organizationId, token), work, cancellationToken);

    /// <summary>
    /// Runs the work like <see cref="SerializedForOrganizationAsync"/>, under the lock of the role row: the saves, the deletion and the
    /// assignments of one role run one after the other.
    /// </summary>
    public Task<T> SerializedForRoleAsync<T>(Guid roleId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockRoleAsync(roleId, token), work, cancellationToken);

    /// <summary>
    /// Runs the work like <see cref="SerializedForOrganizationAsync"/>, under the lock of the user row. Whatever writes a password, or opens
    /// a session or a pending second step on the strength of one, runs here and first reads the user again (<see cref="ReadUserAsync"/>).
    /// </summary>
    public Task<T> SerializedForUserAsync<T>(Guid userId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockUserAsync(userId, token), work, cancellationToken);

    /// <summary>
    /// Runs the work like <see cref="SerializedForOrganizationAsync"/>, under the lock of the user row and of the row of every
    /// administrator who can sign in, one statement per row in identifier order. The work is given the administrators locked: those it still
    /// reads as able to sign in stay so until it commits, whatever the other requests do, so a change that keeps one of them
    /// never leaves the application without any.
    /// </summary>
    public Task<T> SerializedForAdministratorsAsync<T>(
        Guid userId, Func<IReadOnlyList<Guid>, CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        InTransactionAsync(
            IsolationLevel.ReadCommitted,
            async token =>
            {
                var administrators = await AdministratorsWhoCanSignIn.Select(user => user.Id).ToListAsync(token).ConfigureAwait(false);
                foreach (var id in administrators.Append(userId).Distinct().Order())
                {
                    await LockUserAsync(id, token).ConfigureAwait(false);
                }

                return await work(administrators, token).ConfigureAwait(false);
            },
            cancellationToken);

    /// <summary>
    /// The administrators the sign-in accepts under the configured options: enabled, with a password, and with a confirmed address when
    /// confirmation is required. A lockout ends by itself, so a locked administrator is one of them. So is one whose authenticator can no
    /// longer be read (lost key ring): only the keys tell, never the row, so the rule cannot see it.
    /// </summary>
    public IQueryable<LyraUser> AdministratorsWhoCanSignIn
    {
        get
        {
            var unconfirmedToo = !features.EmailConfirmationRequired;
            return Users.Where(user => user.IsAdministrator && !user.IsDisabled && user.PasswordHash != null && (unconfirmedToo || user.EmailConfirmed));
        }
    }

    /// <summary>Runs the work in one read committed transaction, without a lock of its own: it is written whole or not at all.</summary>
    public Task<T> InOneTransactionAsync<T>(Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        InTransactionAsync(IsolationLevel.ReadCommitted, work, cancellationToken);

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
    /// Runs reads that decide together in one repeatable read transaction. What that gives depends on the provider:
    /// <list type="bullet">
    /// <item>On PostgreSQL every statement reads the snapshot of the first one, and on SQLite no other request writes in between: the reads
    /// see one state of the database. Both were run. MySQL documents the same snapshot for InnoDB; nothing was run there.</item>
    /// <item>On SQL Server they may mix two states: repeatable read only locks the rows already read there. None of these changes or
    /// disappears before the end, but a row added meanwhile (a role assignment, a permission of a role) is seen or missed depending on when
    /// it is read.</item>
    /// </list>
    /// Inside a transaction already open on the context, the reads join it as it is, with its isolation level.
    /// </summary>
    public Task<T> OnOneStateAsync<T>(Func<CancellationToken, Task<T>> reads, CancellationToken cancellationToken) =>
        InTransactionAsync(IsolationLevel.RepeatableRead, reads, cancellationToken);

    private async Task<T?> ReadCommittedAsync<T>(DbSet<T> rows, Guid id, CancellationToken cancellationToken)
        where T : class
    {
        if (rows.Local.FindEntry(id) is { } loaded)
        {
            return await ReloadAsync(loaded.Entity, cancellationToken).ConfigureAwait(false) ? loaded.Entity : null;
        }

        return await rows.FindAsync([id], cancellationToken).ConfigureAwait(false);
    }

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
        var trackedBefore = context.ChangeTracker.Entries().Select(entry => entry.Entity).ToHashSet(ReferenceEqualityComparer.Instance);
        try
        {
            return context.Database.CurrentTransaction is null
                ? await InNewTransactionAsync(isolation, work, trackedBefore, cancellationToken).ConfigureAwait(false)
                : await work(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            ForgetFailedAttempt(trackedBefore);
            throw;
        }
    }

    // A retrying execution strategy refuses a transaction opened outside of it, so the transaction runs as one retriable unit.
    private Task<T> InNewTransactionAsync<T>(
        IsolationLevel isolation, Func<CancellationToken, Task<T>> work, HashSet<object> trackedBefore, CancellationToken cancellationToken) =>
        context.Database.CreateExecutionStrategy().ExecuteAsync(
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
            cancellationToken);

    // What a rolled back attempt loaded or added is forgotten before the next one, and when the work fails for good: a row it added would
    // otherwise be written by the next save, and a row it changed would be taken for saved. The first attempt finds nothing to forget.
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
