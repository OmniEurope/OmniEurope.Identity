using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Data;

namespace OmniEurope.Identity.Internal;

/// <summary>Registration, profile and password change of the signed-in user.</summary>
internal sealed class AccountService(
    IdentityDb db,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    SessionService sessions,
    EmailFlowService emails,
    BootstrapAdministrators bootstrap,
    UserProfiles profiles,
    IOptions<OmniIdentityOptions> options,
    TimeProvider time)
{
    public async Task<Outcome<UserProfile>> RegisterAsync(RegisterRequest? request, CancellationToken cancellationToken)
    {
        var invalid = Validate(request);
        if (invalid is not null)
        {
            return invalid;
        }

        var normalized = InputRules.NormalizeEmail(request!.Email);
        if (await db.Users.AnyAsync(user => user.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.EmailTaken;
        }

        var created = new OmniUser
        {
            Id = Guid.NewGuid(),
            Email = request.Email.Trim(),
            NormalizedEmail = normalized,
            DisplayName = request.DisplayName.Trim(),
            PasswordHash = hasher.HashPassword(request.Password),
            CreatedAt = time.GetUtcNow().UtcDateTime,
        };
        bootstrap.Apply(created);
        if (!await TryInsertAsync(created, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.EmailTaken;
        }

        await emails.SendConfirmationAsync(created, cancellationToken).ConfigureAwait(false);
        return await profiles.ToProfileAsync(created, cancellationToken).ConfigureAwait(false);
    }

    public async Task<UserProfile> GetProfileAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await db.Users.AsNoTracking().FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        return await profiles.ToProfileAsync(user, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<UserProfile>> UpdateProfileAsync(Guid userId, UpdateProfileRequest? request, CancellationToken cancellationToken)
    {
        if (!InputRules.IsValidName(request?.DisplayName))
        {
            return IdentityErrors.Validation($"The display name is required and has at most {InputRules.MaximumNameLength} characters.");
        }

        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        user.DisplayName = request!.DisplayName.Trim();
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return await profiles.ToProfileAsync(user, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Changes the password and closes every other session of the user.</summary>
    public async Task<IdentityError?> ChangePasswordAsync(Guid userId, Guid? currentSessionId, ChangePasswordRequest? request, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (lockout.IsLocked(user))
        {
            return IdentityErrors.LockedOut;
        }

        if (!PasswordChecks.Matches(hasher, user, request?.CurrentPassword))
        {
            await lockout.RecordFailureAsync(user, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.WrongCurrentPassword;
        }

        var weak = InputRules.CheckPassword(request!.NewPassword, options.Value.Passwords.MinimumLength);
        if (weak is not null)
        {
            return weak;
        }

        user.PasswordHash = hasher.HashPassword(request.NewPassword);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await sessions.RevokeAllAsync(user.Id, currentSessionId, cancellationToken).ConfigureAwait(false);
        return null;
    }

    private IdentityError? Validate(RegisterRequest? request)
    {
        if (!options.Value.RegistrationOpen)
        {
            return IdentityErrors.RegistrationClosed;
        }

        if (!InputRules.IsValidEmail(request?.Email))
        {
            return IdentityErrors.Validation("A valid e-mail address is required.");
        }

        return InputRules.IsValidName(request!.DisplayName)
            ? InputRules.CheckPassword(request.Password, options.Value.Passwords.MinimumLength)
            : IdentityErrors.Validation($"The display name is required and has at most {InputRules.MaximumNameLength} characters.");
    }

    // Two registrations of the same address can race past the first check; the unique index decides and the loser gets email_taken.
    private async Task<bool> TryInsertAsync(OmniUser user, CancellationToken cancellationToken)
    {
        db.Users.Add(user);
        try
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (DbUpdateException)
        {
            db.Detach(user);
            var taken = await db.Users.AnyAsync(candidate => candidate.NormalizedEmail == user.NormalizedEmail, cancellationToken).ConfigureAwait(false);
            if (!taken)
            {
                throw;
            }

            return false;
        }
    }
}
