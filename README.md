```text
██╗██████╗ ███████╗███╗   ██╗████████╗██╗████████╗██╗   ██╗
██║██╔══██╗██╔════╝████╗  ██║╚══██╔══╝██║╚══██╔══╝╚██╗ ██╔╝
██║██║  ██║█████╗  ██╔██╗ ██║   ██║   ██║   ██║    ╚████╔╝
██║██║  ██║██╔══╝  ██║╚██╗██║   ██║   ██║   ██║     ╚██╔╝
██║██████╔╝███████╗██║ ╚████║   ██║   ██║   ██║      ██║
╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝   ╚═╝      ╚═╝
      Accounts  ·  Sessions  ·  Two-factor  ·  Roles
```

# LyraEuropa.Identity

Accounts, sign-in, sessions, two-factor sign-in, optional organizations, roles and resource permissions for
ASP.NET Core and Blazor WebAssembly, in three packages that share one version.

| Package | Content | Used by |
| --- | --- | --- |
| `LyraEuropa.Identity` | Server: accounts, password hashing, access tokens, rotated session cookie, authenticator codes, organizations, roles and resource permissions, EF Core storage, minimal API endpoints | the ASP.NET Core back end |
| `LyraEuropa.Identity.Blazor` | Client: typed API clients, authentication state, single-flight token renewal, navigation guard, unstyled account and administration pages | the Blazor WebAssembly front end |
| `LyraEuropa.Identity.Contracts` | Requests, responses, routes, error codes and claim types, no dependency | both |

The front end never references the server package, so no database or hashing code reaches the browser.

```powershell
dotnet add package LyraEuropa.Identity          # ASP.NET Core back end (brings LyraEuropa.Identity.Contracts)
dotnet add package LyraEuropa.Identity.Blazor   # Blazor WebAssembly front end (brings LyraEuropa.Identity.Contracts)
```

The packages target `net10.0` and `net11.0`.

`LyraEuropa.Identity`, `LyraEuropa.Identity.Blazor` and `LyraEuropa.Identity.Contracts` replace `OmniEurope.Identity`,
`OmniEurope.Identity.Blazor` and `OmniEurope.Identity.Contracts`: see "Upgrading from OmniEurope.Identity".

## Status

Version 1.1.0 reserves creating organizations and adding members by address to administrators and organization
creators, and renames the `oe-identity-*` classes of the pages to `lyra-identity-*`. It is a minor version that contains
changes that need action: read [CHANGELOG.md](https://github.com/LyraEuropa/LyraEuropa.Identity/blob/main/CHANGELOG.md) before upgrading.

## Upgrading from OmniEurope.Identity

`OmniEurope.Identity` 1.0.0 and `LyraEuropa.Identity` 1.0.0 are two different versions. From the second, version 1.1.0 needs no
migration. From the first, it does, and names change. The complete steps are in "Upgrading from OmniEurope.Identity 1.0.0" of
[CHANGELOG.md](https://github.com/LyraEuropa/LyraEuropa.Identity/blob/main/CHANGELOG.md); in short:

1. Replace the three packages, on the server and the client together, and `OmniEurope.Identity` with `LyraEuropa.Identity` in the
   namespaces, but not in a `Jwt.Issuer` or `Jwt.Audience` you set.
2. Replace `Omni` with `Lyra` in the names of types and methods: `OmniUser` is `LyraUser`, `AddOmniIdentity` is `AddLyraIdentity`
   (now in `LyraEuropa.Identity.DependencyInjection`), `MapOmniIdentity` is `MapLyraIdentity` (now in `LyraEuropa.Identity.Routing`),
   `ApplyOmniIdentityModel`, `AddOmniIdentityClient` and `AddOmniIdentityBearer` follow. Do the same where your code writes the
   scheme `OmniIdentity` or the policies `OmniIdentity.SignedIn` and `OmniIdentity.Administrator` as text.
3. Remove `Organizations.AnyUserCanCreate`: only administrators and organization creators create organizations now.
4. **Add a migration and apply it before the new version answers requests.** It creates the table `identity_impersonations` and its
   three indexes. Every sign-in and every authenticated request reads that table, even with impersonation off: without it they
   answer 500.
5. A client of your own expects 204 with no body from `POST session/refresh` without a session cookie (401 before), and from
   `POST organizations/{organizationId}/members` (the member before).

The session cookie, the claims, the default token issuer and audience, the Data Protection purposes, the password hashes and the
existing tables with their `identity_` prefix do not change: with the same signing key, key ring and application name, open sessions
and authenticators keep working.

## Security model

- **Passwords** are hashed with PBKDF2 (the ASP.NET Core password hasher) behind a replaceable hasher, so an
  application can verify legacy hashes and rehash them at the next sign-in. Minimum and maximum lengths are
  enforced on the server.
- **Access token**: a short-lived JWT (15 minutes by default), returned in the response body and kept in memory by
  the client only, never in `localStorage` or `sessionStorage`.
- **Session cookie**: an opaque random token, stored on the server as a SHA-256 hash only, sent in a cookie that is
  `HttpOnly`, `Secure`, `SameSite=Strict` and limited to the session routes. It is rotated on every renewal; an
  already rotated token presented again after a short grace revokes the whole session.
- **Session routes** also require a custom request header, so a cross-site form cannot call them.
- **Revocation** takes effect immediately: every authenticated request checks that its session is still open and its
  account still enabled.
- **Lockout** after repeated failed sign-ins, and built-in rate limiting (per address, per /64 network for IPv6) on
  the sign-in, two-factor, registration and reset routes. An unknown address goes through the same password hashing
  as a known one. Failures are counted and the lock decided by conditional updates on the account row, so parallel
  attempts get no more tries than the limit, and a lock written by a parallel attempt refuses the right password too.
- **A password change is one change**: the new password, the closed sessions, and the end of the pending reset links and
  second steps are written together, or not at all when the request is interrupted. A sign-in, a second step, a rehash,
  another password change, or turning the authenticator on or off, checked against the old password at the same moment
  is refused, or its session is closed by the change.
- **A confirmation is one change** too: using the link, confirming the address and promoting a bootstrap address are
  written together, or not at all when the request is interrupted, and the link then stays usable.
- **Links sent by e-mail** (password reset, address confirmation) carry single-use random tokens stored hashed, with
  an expiry. A link works only while the account still has the address it was sent to. Asking for a link never reveals
  whether an account exists, and neither does registering while e-mail confirmation is required (see Registration): the
  answer is the same for every address, also when the mail service fails (see E-mail). Its duration can still differ: see
  Known limitations.
- **Taking an account back**: a password reset proves the mailbox. When the address was never confirmed before, someone
  else may have opened the account, so the reset also removes the authenticator and the recovery codes. An account whose
  address was confirmed keeps them. Where confirmation is not required, advise the users who turn the authenticator on to
  confirm their address: until then, whoever reads their mailbox can remove it with a reset.
- **Two-factor sign-in** with an authenticator application (TOTP, RFC 6238), optional per user, with single-use
  recovery codes stored as keyed hashes. A code is refused when it was already used in its time step.
- **Organizations**: the organization a request works in is sent in a header and checked against the user's
  memberships; roles, grants and resources of one organization never count in another.

Passwords, tokens, recovery codes and authenticator secrets are never logged.

## Server (`LyraEuropa.Identity`)

### Registration

```csharp
using LyraEuropa.Identity;
using LyraEuropa.Identity.DependencyInjection; // AddLyraIdentity
using LyraEuropa.Identity.Routing; // MapLyraIdentity

// The application's own context: call modelBuilder.ApplyLyraIdentityModel() in OnModelCreating.
builder.Services.AddDbContext<AppDbContext>(db => db.UseNpgsql(connectionString));
builder.Services.AddSingleton<IIdentityEmailSender, AppEmailSender>(); // confirmation is then required, see Bootstrap administrators
builder.Services.AddLyraIdentity<AppDbContext>(options =>
{
    options.Jwt.SigningKey = builder.Configuration["Identity:SigningKey"]; // at least 32 bytes, kept out of source control
    options.AuthorizationMode = IdentityAuthorizationMode.Roles;
    options.Organizations.Enabled = true;
    options.Permissions.Declare("project.read", "project.write");
    options.BootstrapAdministrators.Add("owner@example.com");
});

// Or the ready-made context holding only the identity tables:
builder.Services.AddLyraIdentity(db => db.UseSqlite(connectionString), options => { /* same options */ });

var app = builder.Build();
app.MapLyraIdentity(); // every route of IdentityRoutes below /api/identity
app.MapGet("/projects", ListProjects).RequireIdentityPermission("project.read");
```

The host refuses to start when the signing key is missing or shorter than 32 bytes, when e-mail confirmation is
`Required` without an `IIdentityEmailSender`, or when a sender is registered without `Email.PublicBaseUrl`. With organizations
on, it also refuses an `Organizations.CreatorRoleName` that is blank, has a leading or trailing space, has more than 100
characters or equals `Organizations.OwnerRoleName`: an application whose owner role is named `OrganizationCreator` gives
the creator role another name.

`POST register` answers depend on e-mail confirmation:

- **Confirmation required** (`Email.ConfirmationMode` `Required`, or `Automatic` with a sender): `202 Accepted` with no
  body, the same for a new address and for an address that already has an account. A new address gets its account and
  the confirmation link. A known address changes nothing: the owner of an enabled account receives a password reset
  link instead (which also confirms the address, so the owner of the mailbox takes back an account someone else opened
  with it), and a disabled account receives nothing. The `Register` page then only says to check the mailbox.
- **Confirmation not required**: `201 Created` with the profile, or `409 email_taken` for a known address.

### Bootstrap administrators

The account of an address listed in `BootstrapAdministrators` is administrator: from the next startup when the account
exists, otherwise as soon as its owner registers. The list never creates an account, and needs no password. Taking an
address off the list, or replacing it, takes the flag from nobody. What else it takes depends on e-mail confirmation:

- **Confirmation not required** (no `IIdentityEmailSender`, or `Email.ConfirmationMode` `Optional`): nothing. The account is
  administrator as soon as it is registered, and the answer to the registration says so. Whoever registers a listed address
  first is administrator, so the owner registers before the application is open to others. An account that exists cannot be
  taken by registering its address again (409 `email_taken`).
- **Confirmation required**: the address must be confirmed (confirmation link or password reset link), checked at
  confirmation, password reset, sign-in and startup. Registering someone else's address then gives nothing.

**An application that has a mail server sets `Email.ConfirmationMode` to `Required`.** In `Automatic` mode, an application
that loses its e-mail sender (a missing setting, a registration removed) starts without requiring confirmation. Someone who
had registered a listed address without being able to confirm it then becomes administrator at that start. With
`Required`, the host refuses to start without a sender.

**Removing an administrator for good** takes two steps, in this order: take the address off the list and restart the
application, then remove the flag. While the address is listed, a flag removed by another administrator comes back at the next
sign-in of the account or at the next startup. To keep a listed account out at once, disable it: the list enables nobody.

Blank entries are ignored, so an unset configuration value can be added as it is. An entry that is not a valid address is
ignored too, and each start logs one warning with its position in the list, not its text.

When confirmation is required, the confirmation link needs the password of the account too
(`ConfirmEmailRequest.Password`, checked under the lockout; a wrong one answers 400 `invalid_credentials` and leaves the
link usable): someone who registered another person's address with their own password cannot have it confirmed, or
promoted, by the owner of the mailbox clicking the link. That owner takes the account over with a password reset instead.
An account the application creates itself follows the same rule: it needs `EmailConfirmed` only when confirmation is
required. `LyraUser.BootstrapAppliedAt` keeps the date the list first promoted the account, and decides nothing.

The address of the account must be the listed one, spaces around it and case ignored: both have the same invariant upper
case (as in "Changing an address") **and** the same invariant lower case. The upper case alone is not enough, because distinct
letters share one: `boss@νίκοσ.example` is another mailbox than `boss@νίκος.example` (sigma and final sigma). The same rule
tells apart `μ` (U+03BC) and the micro sign `µ` (U+00B5), `β` and `ϐ`, `в` and `ᲀ`. What still matches is one small
letter and its capital, and the three forms of the digraphs `Ǆ`, `Ǉ`, `Ǌ` and `Ǳ` (`Ǆ`, `ǅ`, `ǆ`).

In a domain name, the last three pairs are not two domains: the IDNA mapping of UTS #46 turns the micro sign `µ` into `μ`,
`ϐ` into `β` and `ᲀ` into `в`, so both spellings name one domain (sigma and final sigma stay two domains). The package
compares an address as it is written and does not apply that mapping: `boss@µ.example` is not the listed `boss@μ.example`.
List the domain with the letters the account uses.

List the address as the account writes it. In capitals, a letter stands for its ordinary small form: `ΝΊΚΟΣ` promotes
`νίκοσ`, never `νίκος`, since nothing tells which of the two was meant. Only the startup says when an account is refused
for its letters: at each start, it logs one warning, with the identifier of the account and not its address, for every
account that is confirmed (when confirmation is required), is not an administrator and is refused for that reason alone. A
registration, a confirmation, a password reset or a sign-in refuses it without a log line, and an account that is an
administrator already is never named.

### Changing an address

No route changes the address of an account: an application that needs it writes the row itself, in one statement or one
save:

- `Email`, the new address, and `NormalizedEmail`, the same trimmed and in invariant upper case
  (`email.Trim().ToUpperInvariant()`), except that a long s (`ſ`, U+017F) stays as it is where `ToUpperInvariant` writes an
  ASCII `S`: sign-in, links, member additions and `BootstrapAdministrators` look for the second one and check that the first
  one gives it. An account whose two columns disagree uses neither address;
- `EmailConfirmed` to false, unless the application proved the new address itself: the package cannot know it changed, and a
  confirmed account whose new address is listed in `BootstrapAdministrators` becomes administrator at its next sign-in or at
  the next startup. When confirmation is not required, an unconfirmed one does too. While `EmailConfirmed` is false, a
  password reset also removes the authenticator and the recovery codes.

The links sent to the previous address then answer 400 `invalid_token`, reset links included: they prove a mailbox the
account no longer uses. This includes a new address that only shares the upper case of the previous one (`νίκος` for `νίκοσ`,
or for `ΝΊΚΟΣ`); a change of case alone keeps the links, by the rule of "Bootstrap administrators". `POST email/resend` sends a
confirmation link to the new one. The open sessions stay open.

### Database

The mapping uses no provider-specific feature and the package ships no migration: the application adds a migration
for the identity tables (prefixed `identity_` by default) or calls `EnsureCreated`. The schema must exist before the
host starts, because startup creates the organization owner role and applies the bootstrap administrators. Version 1.1.0
needs no migration over `LyraEuropa.Identity` 1.0.0, and one over `OmniEurope.Identity` 1.0.0, for the table
`identity_impersonations`; the other upgrade steps are in [CHANGELOG.md](https://github.com/LyraEuropa/LyraEuropa.Identity/blob/main/CHANGELOG.md).

Changes that depend on each other run in read committed transactions that first lock a row (an organization, a role, a
user, a session) by writing it, and the impersonation policy reads in a repeatable read transaction. Both levels are asked
for explicitly, whatever the default of the database (inside a transaction the application already opened, they join it
with its own level). What they give depends on the provider:

| Provider | Changes that lock a row first | Impersonation policy | Run by this project |
| --- | --- | --- | --- |
| PostgreSQL | One after the other | Reads one state of the database (snapshot) | The race tests, and the addresses under a collation that ignores accents and case, by hand on PostgreSQL 18 for 1.1.0; not in the CI |
| SQLite | One after the other (one writing transaction at a time) | Reads one state of the database | The test suite |
| SQL Server | One after the other, by its documented row locks. Without `READ_COMMITTED_SNAPSHOT`, a read waits for a row being written, so two changes can deadlock: the server fails one of them (error 1205), a 500 unless an execution strategy retries it | **May mix two states**: repeatable read only locks the rows already read, so a role or a permission added during the check can be missed (see Known limitations) | No |
| MySQL, MariaDB (InnoDB) | One after the other, by their documented row locks | Reads one state, by their documented snapshot | No |

The package compares addresses itself, exactly, before one selects an account or makes it administrator. A collation that
ignores accents or case (the default of MySQL, and case on SQL Server) therefore never makes an address stand for another
one. Case is ignored (see Known limitations for the letters that share an upper case, and Bootstrap administrators for the
stricter rule there, which the links and the addition of a member follow too), and no character outside ASCII counts as an
ASCII one: `boſſ@example.com`, written with the long s (U+017F) whose upper case is `S`, is not `boss@example.com`. The unique index still uses the collation of the database: an
address it takes for a registered one cannot be registered, and is answered like a known address, without any e-mail. Role
names follow the index too (409 `role_name_taken`); they give no right, the permissions of the role do. The database compares
the permission keys and the resource types and identifiers: see Known limitations.

### Sessions

- Sign-in answers a short access token (JWT, HMAC SHA-256, 15 minutes by default) in the body.
- The refresh token (32 random bytes, stored only as a SHA-256 hash) travels in an HttpOnly, Secure, SameSite=Strict
  cookie whose path is `{prefix}/session`. Each refresh rotates it. A rotated token presented again within
  `Sessions.ReuseGrace` (20 seconds by default, zero to two minutes, zero turns it off) while its successor is still
  unused gets a new access token for the same session. After a lost response it also gets a new refresh token in the
  cookie, which replaces the unused successor (presenting that successor later revokes the session); a request that ran
  at the same moment as the exchange only gets the access token and leaves the cookie to the winner. Two tabs
  refreshing together, or a response lost on the network, do not sign the user out, and the session never holds more
  than one live refresh token. Any other second use (later, or after the successor was used) revokes the whole
  session. Sessions have an idle timeout (14 days) and an absolute
  lifetime (30 days).
- `session/refresh` and `session/logout` require the `X-Identity-Session` header, which forces a CORS preflight.
- `session/refresh` without a session cookie (an anonymous visitor) answers 204 with no body and sets no cookie. A
  cookie the server does not accept still answers 401 `session_expired` and clears the cookie.
- Every answer below the prefix carries `Cache-Control: no-store`, refusals included, so no token or profile is kept
  by a cache.
- Every authenticated request checks that the session is still open and the user enabled, so logout, password reset
  and disabling take effect at once (one database query per request).

### E-mail

Register an `IIdentityEmailSender` to enable e-mail confirmation and password reset. Links are built from
`Email.PublicBaseUrl` and the page paths, never from the request host. Forgot password and resend confirmation always
answer 202.

A sender that throws (or cannot be created) does not fail the request of a visitor: a registration keeps the account it
created, and every answer is the usual one. The package logs one error with the identifier of the user and the type of the
exception, never the address, the link or the message of the exception, which can quote them, also when the visitor closed
the connection meanwhile: the sender logs the details the application needs. The user asks for another link later. An
administrator who asks for a reset link (`POST admin/users/{userId}/password-reset`) gets 503 `email_not_sent` instead of
202.

### Authorization

| Mode | Meaning |
| --- | --- |
| `None` | Every signed-in, enabled user holds every permission (administration still needs an administrator). |
| `Roles` | Union of the permissions of the user's roles: application-wide, or held in the current organization. |
| `ResourcePermissions` | Roles, plus grants of one permission on one resource. |

Administrators hold every permission. With organizations enabled, requests name their organization with the
`X-Organization-Id` header: a non-member gets 403 before any endpoint runs, and `ICurrentOrganization.Id` tells the
application which data to show. Inside an organization only the roles and resource grants held in that organization
count; without the header, only the application-wide ones. For one resource, call
`IAuthorizationService.AuthorizeAsync(user, new IdentityResource("project", id, project.OrganizationId), new
IdentityPermissionRequirement("project.read"))` or `IIdentityAuthorization`. Pass the organization the resource
belongs to: a resource of another organization than the request's is then always refused, so a member cannot open
another organization's resource by its identifier.

Resource grants are made, listed and revoked in the organization named by the header of the administration request
(application-wide without it). A grant in an organization needs the user to be a member, counts only in that
organization, and is deleted when the user is removed from it.

### Organizations

Only administrators and organization creators create organizations (`POST organizations`); any other user gets 403
`forbidden`, in every authorization mode. With organizations on, the startup creates the organization creator role
(`Organizations.CreatorRoleName`, `OrganizationCreator` by default) carrying the built-in permission
`identity.organization.create`, when no role uses that name yet. An administrator gives it, or takes it back, like any
other role, application-wide (`admin/role-assignments` with no organization, or the users administration page); a role
given inside an organization does not count, and neither does `None` mode, where every user otherwise holds every
permission. A role that already uses the name is left as it is, and the startup logs a warning when it does not carry
the permission. The profile's `CanCreateOrganizations` tells a client whether to offer the creation, and the
`LyraIdentity.OrganizationCreator` policy (`LyraIdentityDefaults.OrganizationCreatorPolicy`) protects a host route the
same way; check creation with that policy, never with `RequireIdentityPermission("identity.organization.create")`, which
`None` mode grants to everyone.

The creator of an organization holds the owner role there. Managing members (adding one, replacing its roles,
removing one) needs an administrator, or in that organization:

- in `None` mode, the owner role (every member holds every permission in that mode, so the permission alone would let
  any member manage); in the other modes, the `identity.organization.manage` permission through the roles held there;
- giving and taking away only assignable roles: those whose permissions are all among the permissions of the roles the
  caller holds there. An owner holds exactly the permissions of the owner role: an administrator adds to that role what
  owners may hand out. A change that would take away or add any other role is refused whole (403 `forbidden`, nothing
  changed), so a manager never makes a member lose a role it could not give back; a role the member holds and the
  request keeps is left as it is. Removing a member takes all its roles away and does not follow this rule;
- holding the owner role to assign the owner role, or to remove an owner or change its roles.

`GET organizations` and the profile's organizations set `Manages` on each membership the user may manage that way, so
a client can tell where to offer member management and "View as"; the server checks every request again.

Adding a member by its address (`POST organizations/{organizationId}/members`) needs, on top of managing the
organization, an administrator or an organization creator; any other manager gets 403 `forbidden` for every address,
before the address is read. It only adds: the address of someone who is a member already is 409 `already_member` and
changes nothing, administrators included. Every manager changes the roles of a member by its identifier with
`PUT organizations/{organizationId}/members/{userId}/roles` (`SetOrganizationMemberRolesRequest`; an empty list takes every
role away, a missing list is 400 `validation_failed`, a user who is not a member of that organization is 404
`not_found`, unknown or not). The list names every role the member keeps or gets, the held roles the caller may not
assign included. `GET organizations/{organizationId}/roles` (`OrganizationRoleSummary`) gives what that takes: the
roles the caller may assign there (`Assignable`, with their permissions), and the identifier and name of the other
roles the members hold there, whose names the member listing shows already.

For those allowed to add, `POST organizations/{organizationId}/members` answers 204 with no body whether or not an
account uses the address: an address no account uses changes nothing, and so does, when e-mail confirmation is
required, an account whose address is not confirmed (an address nobody proved cannot join an organization). The
refusals that do not depend on the account come first and are the same for every address: 404 `not_found` for an
unknown organization or role, 403 `forbidden` for a caller who may not manage or may not assign those roles, 400
`validation_failed` for a missing or malformed address. Only the address of a member is answered differently (409
`already_member`), and the member listing shows it already. Without required confirmation any account can be added, so
the address it was registered with proves nothing.

The account is added without being asked, and the member listing then shows its name and address to every member:
whoever adds by address can therefore learn whether an address has an account, and that account's display name, by
adding it and reading the listing. This is why creating an organization and adding by address are both kept to
administrators and organization creators: the other managers, including the owners of organizations created before
1.1.0, only change the roles of the members they already see. See
[docs/security/organization-members.md](https://github.com/LyraEuropa/LyraEuropa.Identity/blob/main/docs/security/organization-members.md).

The member changes of one organization, and the roles and resource grants an administrator gives there, run one after the
other: each runs in a transaction that first writes the organization row, so two owners removing or demoting each other at
the same moment cannot both succeed, a role or a grant given while the member is removed does not outlive the membership,
and two simultaneous additions of the same address add it once (the other one is 409 `already_member`). A member change
then locks the roles it decides on, and a role is saved in one transaction under the same lock: a manager never gets a role
on the strength of permissions that a save is changing at that moment. Under an execution strategy that retries (for
example `EnableRetryOnFailure`), a retry after a transient error runs the change again with the same context, from what the
database holds.

An assignment is written once for the same user, role and organization. The package guarantees it with the role lock, not
with a unique index: an index would need a migration that fails on a database already holding duplicates, and most providers
let it repeat the application-wide assignments, whose organization is null. An application that writes these rows itself
checks for an existing one first.

No change may leave an organization without an owner (409 `last_owner`), administrators included, whether it goes
through the member routes or through `admin/role-assignments`. Only a member counts as an owner.

### Passwords

Passwords are hashed with the ASP.NET Core PBKDF2 hasher behind `IIdentityPasswordHasher`. To move from another
scheme, register an implementation that checks the old hashes and answers `SuccessRehashNeeded`: the password is
hashed again with the default format at the next sign-in, unless the password changed while that sign-in ran.

`POST me/password` needs the current password. When it changes between the check and the write (another change, a
reset link), the request is refused like any wrong password (400 `invalid_credentials`) and changes nothing.

### Two-factor

- Turning the authenticator on needs the current password (a wrong one counts toward the lockout) and a first code;
  turning it off needs the password. Setting it up (a new secret, not in use yet) needs no password and is refused while
  the authenticator is on, also when another session turns it on at the same moment: a session alone never replaces the
  secret in use. Of two requests that turn it on at the same moment, the second is refused, and the recovery codes
  answered to the first stay valid.
- Ten recovery codes of 16 characters (80 bits, four groups of four) are shown once. Each is stored as HMAC-SHA256
  over the user identifier and the code, keyed with 32 random bytes drawn for that user and kept encrypted with Data
  Protection: a database copy alone does not allow guesses to be tested offline, and the same code never hashes the
  same for two users. Each code works once.
- Authenticator secrets and recovery code keys are encrypted with ASP.NET Core Data Protection. Persist the key ring
  (for example `AddDataProtection().PersistKeysToDbContext<...>()` or a shared directory) so they stay readable after
  a restart and on every instance. A value the key ring cannot decrypt is logged as an error (never its content) and
  its codes are refused (400 `invalid_two_factor_code`) instead of failing the request; a lost key ring makes both the
  authenticator and the recovery codes unusable, and an administrator then resets the authenticator.

### Administration

The `admin/*` routes need an administrator (403 otherwise): list users, disable or enable an account (disabling
closes its sessions), send a password reset link, give or take the administrator flag, manage roles, role
assignments and resource grants. A role name is unique: creating a role with a taken name, or renaming one to it, is
409 `role_name_taken`, also when another request takes the name at the same moment.
`DELETE admin/users/{userId}/two-factor` turns off the authenticator of a user who lost it: it deletes the secret and the
recovery codes and closes the user's sessions. An administrator never disables, removes the flag of, or resets the
authenticator of their own account through these routes.

The application keeps at least one administrator who can sign in: an enabled account with the administrator flag, a
password and, when e-mail confirmation is required, a confirmed address. Removing the flag of an enabled administrator, or
disabling it, while no other one can sign in is 409 `last_administrator` and changes nothing. Since nobody acts on their
own account, this happens when two administrators act on each other at the same moment (the first change passes, the second
is refused), or when the administrator who asks could not sign in again (confirmation was turned on while its session was
open): it confirms its address first. A lockout ends by itself, so a locked administrator counts. So does an administrator
whose authenticator can no longer be read (lost Data Protection keys), although it cannot finish signing in: the account row
does not tell. After such a loss, reset the authenticators (`DELETE admin/users/{userId}/two-factor`) before removing an
administrator. The rule covers these routes only, not an account the application changes or deletes in the database itself.

### Deleting a user

The package has no route that deletes an account, and no code that does it. Disabling closes the sessions and keeps
everything else. An application that must delete an account does it itself, in this order:

1. Remove the user from each of their organizations (`DELETE organizations/{organizationId}/members/{userId}`). The last
   owner is 409 `last_owner`: give the organization another owner first.
2. Take the administrator flag away (`DELETE admin/users/{userId}/administrator`; 409 `last_administrator` when no
   other one can sign in).
3. Disable the account (`POST admin/users/{userId}/disable`): its sessions close, and the impersonations it runs end in the
   audit trail.
4. Delete or anonymize the application's own data about the user, then the row, only if the first three steps still hold:

```csharp
var deleted = await db.Set<LyraUser>()
    .Where(user => user.Id == userId && user.IsDisabled && !user.IsAdministrator
        && !db.Set<LyraOrganizationMember>().Any(member => member.UserId == userId))
    .ExecuteDeleteAsync(cancellationToken); // 0: nothing was deleted, start again from step 1
```

The foreign keys of the mapping then delete the sessions, refresh tokens, e-mail and second-step tokens, recovery codes,
role assignments, memberships and resource grants of the account. The package does not do the rest:

- **Rows deleted directly are not checked.** Without steps 1 and 2, an organization can stay without an owner (an
  administrator then gives it one) and the application without an administrator (no route gives the flag back).
- **The audit trail stays.** Impersonation rows have no foreign key: they keep the identifiers and addresses of the actor
  and the target, the reason and the remote address. How long to keep them, and anonymizing them, is the application's
  decision.
- **Access tokens** of the account are refused at once by this application, which checks the session on every request. A
  service that only validates the signature accepts them until they expire (15 minutes by default).
- **The address is free again.** Whoever registers it gets a new account that inherits nothing, except from
  `BootstrapAdministrators`: a listed address makes the new account administrator, at once when e-mail confirmation is not
  required, otherwise once confirmed. Remove it from the list.
- **The application's own tables**, files, logs and mail lists: the package knows none of them.

### Impersonation

Off by default. With `options.Impersonation.Enabled = true`, an administrator of the application can view the
application as another user: every route then answers exactly as it answers that user, until the actor stops, signs
out, or the time runs out. Members who manage an organization can too only when the host also turns
`options.Impersonation.AllowOrganizationManagers` on (off by default), and then only as members of an organization they
manage. Members join an organization without being asked (an administrator or an organization creator adds them by
e-mail), so turn that option on only when organizations and their members are created or vetted by the application
itself.

```csharp
options.Impersonation.Enabled = true;
options.Impersonation.AllowOrganizationManagers = false; // default; true lets organization managers view as their members
options.Impersonation.Duration = TimeSpan.FromMinutes(30); // default; between one minute and MaximumDuration (8 hours)
```

| Route | Purpose |
| --- | --- |
| `POST impersonation` | Start: `{ userId, organizationId?, reason }`, answers the target's access token and the end time |
| `POST impersonation/stop` | Stop: answers the actor's own access token |
| `GET impersonations?organizationId=&skip=&take=` | Audit trail, newest first |

- **Who may view as whom.** Nobody views as themselves, as a disabled account, or as an administrator. An
  administrator views any other user; with an organization named, the user must be a member of it. With
  `AllowOrganizationManagers` on (organizations enabled), an organization manager names the organization, which they
  must manage, and views only a member who is neither an owner nor a manager in any of their organizations, whose
  organizations are all managed by the caller, who is not an organization creator unless the caller is one too (in every
  authorization mode), and whose permissions (roles, and in `ResourcePermissions` mode grants) the caller also holds in
  the same scope. The check runs again at every token renewal; a renewal that fails it ends the impersonation and gives
  the actor's token back.
- **Refusals.** An actor who is not an administrator gets 403 `forbidden` whatever the request names, before any
  lookup, unless `AllowOrganizationManagers` is on and the actor manages an organization. An organization manager learns nothing about accounts outside the
  organization they name: an organization they do not manage, or that does not exist, is 403 `forbidden` whoever is
  named; inside it, an unknown id and an account that is not a member are the same 404 `not_found` ("No such
  member."); a member they may not view as (administrator, disabled, owner or manager, organization creator when they
  are not one, or holding more than them) is
  403 `forbidden` whatever the reason; naming themselves is 400 `validation_failed`. An administrator, who can list
  every account, gets the precise answers: 404 `not_found` for an unknown user, organization or non-member, 400
  `validation_failed` for themselves or a disabled account, 403 `forbidden` for an administrator.
- **The token.** The impersonation token's `sub` is the target and its `sid` the actor's session; it carries the
  actor in the RFC 8693 `act` claim (`{ sub, email, name }`) and the impersonation id in `oe_imp`. On the server,
  `User.GetIdentityActorId()`, `GetIdentityImpersonationId()` and `IsIdentityImpersonation()` read them. Every
  request checks that the impersonation is still running for that session; while it runs, the actor's ordinary
  tokens of that session are refused. Session renewal keeps answering impersonation tokens until the end.
- **The end.** Stop, sign-out, session revocation, the configured duration (never past the session's own end) or a
  new start on the same session. Every end is written once in the audit row with its reason (`stopped`,
  `signed_out`, `expired`, `session_ended`, `no_longer_allowed`, `replaced`, `disabled`).
- **Kill switch.** Turning `Impersonation.Enabled` off (and restarting the host) refuses every running impersonation
  token at once; the actor's next renewal ends the impersonation as `disabled` and answers the actor's own token.
  Turning `AllowOrganizationManagers` off the same way refuses at once the tokens of the impersonations organization
  managers started; their next renewal ends them as `no_longer_allowed`, even when the manager became an administrator
  since. Those an administrator started keep running.
- **Blocked while viewing as someone** (403 `impersonation_restricted`): changing the profile, the password or the
  authenticator, starting another impersonation, reading the audit trail, creating an organization, adding or removing
  a member or changing a member's roles, and every `admin/*` route. Mark the
  application's own sensitive routes (keys, credentials, payment details) with `RequireNoImpersonation()` (namespace
  `LyraEuropa.Identity.Routing`).
- **Audit.** One row per impersonation (`identity_impersonations` by default): actor and target ids and addresses,
  organization, reason (required, 500 characters at most), remote address, start, planned end, end and its reason.
  Administrators read every row. With `AllowOrganizationManagers` on, organization managers read the rows of an
  organization they manage, without the remote address of the rows an administrator started (the reason stays visible
  to them); with it off, they get the 403 `forbidden` of any other user. Rows are never deleted by the
  package. Add the table to the host's migration (or `EnsureCreated`).

The threats considered and their answers are in [docs/security/impersonation-threat-model.md](https://github.com/LyraEuropa/LyraEuropa.Identity/blob/main/docs/security/impersonation-threat-model.md).

### Behind a reverse proxy

Rate limiting is per remote address: configure the forwarded headers middleware so the address is the client's.

## Client (`LyraEuropa.Identity.Blazor`)

```csharp
builder.Services.AddLyraIdentityClient(options =>
    options.ApiBaseAddress = new Uri("https://api.example.com/"));

// The application's own API client gets the bearer token and the current organization.
builder.Services.AddHttpClient("Api", client => client.BaseAddress = new Uri("https://api.example.com/"))
    .AddLyraIdentityBearer();
```

```razor
<Router AppAssembly="typeof(App).Assembly" AdditionalAssemblies="new[] { typeof(IdentitySession).Assembly }">
    <Found Context="routeData">
        <AuthorizeRouteView RouteData="routeData" DefaultLayout="typeof(MainLayout)">
            <NotAuthorized>
                <RedirectToLogin />
            </NotAuthorized>
        </AuthorizeRouteView>
    </Found>
</Router>
```

- `IdentitySession` holds the access token in memory and renews it from the session cookie shortly before it
  expires (`RenewBeforeExpiry`, plus a random `RenewalJitter` of up to 15 seconds so several tabs do not renew at
  the same instant), so long-lived connections never wait on an expired token. Concurrent callers share one renewal.
- `IdentityBearerHandler` adds the token and the current organization (`CurrentOrganization`) only to requests sent
  to the origin of `ApiBaseAddress` or to one of `TrustedOrigins`; any other address (a CDN, an avatar host, a
  webhook) gets neither. When the server refuses the token (401 with a `WWW-Authenticate: Bearer` challenge) it
  renews once and sends the request again; a second refusal ends the session. A 401 without that challenge comes
  from the application and is returned as is, never replayed. A server on another origin must expose that header
  to the browser (`WithExposedHeaders("WWW-Authenticate")` in its CORS policy).
- `CurrentOrganization` is cleared when the session ends, so the next user of the same tab does not inherit it.
- `RedirectToLogin` sends an anonymous user to the sign-in page with a return address, and shows "no access" to a
  signed-in user without the right. The sign-in page only follows a return address that stays on the application.
- `IdentityClientPolicies.Administrator` is registered for pages that only administrators see. It decides what the
  interface shows; the server checks every call again.
- The session is a singleton that holds one user's token: `AddLyraIdentityClient` throws
  `PlatformNotSupportedException` outside a browser, so it cannot be shared by every user of a Blazor Server or
  prerendering process.

`IdentityApiClient` (account), `IdentityAdminClient` (administration), `IdentityOrganizationClient`
(organizations) and `IdentityImpersonationClient` (impersonation, which also swaps the session's token and the
current organization) return an `IdentityCallResult` with the HTTP status and the error code of the problem details;
`IdentityMessages.Describe` turns a code into an English sentence. A server that cannot be reached gives the
`unreachable` code (and an anonymous authentication state) instead of an exception.

`IdentityApiClient.LogoutAsync` forgets the access token whatever the server answers, and a renewal still in flight
cannot sign the user back in. Only a successful answer closes the session cookie, though: when it fails, reloading
the page renews the session from the cookie. Check the result and tell the user, as the demo layout does, so a shared
computer is not left signed in.

### Pages

The pages are plain semantic HTML with `lyra-identity-*` classes and no style of their own, so any design system can
dress them. Their texts are in English.

| Path | Page |
| --- | --- |
| `/account/login` | Sign-in, with the authenticator step |
| `/account/register` | Account creation |
| `/account/forgot-password` | Reset link request |
| `/account/reset-password?token=` | New password from a reset link |
| `/account/confirm-email?token=` | Address confirmation |
| `/account/profile` | Display name, password, authenticator |
| `/account/organizations` | The user's organizations, choosing the one to work in, members, new organization |
| `/admin/users` | Administrators: search, disable, administrator flag, reset link, application-wide roles |
| `/admin/roles` | Administrators: roles and their permissions |
| `/admin/impersonations` | Administrators: audit trail of impersonations |

With impersonation on, `/admin/users` offers "View as" on enabled users who are not administrators, and
`/account/organizations` on the other members of the shown organization when the user manages it
(`OrganizationMembership.Manages`) and is an administrator or the server allows organization managers
(`IdentityFeatures.ImpersonationByOrganizationManagers`); both ask for the reason. Put
`<ImpersonationBanner />` in the layout, above the body: while the user views as someone, it says who they view as
and who they really are, with a button that stops (`StoppedPath`, `/` by default). It renders nothing otherwise.
`ImpersonationClaims.ReadActor` reads the actor for any other display.

## Demo

`samples/` holds a host and a WebAssembly client that exercise every flow in a browser; see
[samples/README.md](https://github.com/LyraEuropa/LyraEuropa.Identity/blob/main/samples/README.md).

## Testing

`tests/LyraEuropa.Identity.Tests` drives the server through the real HTTP pipeline on SQLite in memory;
`tests/LyraEuropa.Identity.Blazor.Tests` renders the client with bUnit. CI runs both on net10.0 and net11.0, and two
gates read the coverlet Cobertura reports of the net11.0 runs, merged over both test projects:

- **Coverage** (`eng/Test-Coverage.ps1`): every line and every branch of a shipped source file must run. A file listed
  in `eng/coverage-baseline.json` may keep its gaps but only shrink them, and the gate fails until the baseline is
  lowered to match; a gap no test can reach goes in `eng/coverage-exceptions.json` with its reason.
- **CRAP** (`eng/Test-Crap.ps1`): no method scores above 30, where CRAP = complexity² × (1 − line coverage)³ +
  complexity; generated code is left out, and an exception in `eng/crap-exceptions.json` needs a reason and a
  complexity ceiling. `eng/Test-CrapFixtures.ps1` proves that the gate rejects each kind of fault.

```powershell
dotnet build LyraEuropa.Identity.slnx -c Release
foreach ($suite in 'LyraEuropa.Identity.Tests', 'LyraEuropa.Identity.Blazor.Tests') {
    dotnet test --project tests/$suite/$suite.csproj -c Release --framework net11.0 --no-build `
        --report-trx --results-directory artifacts/coverage/$suite --coverlet --coverlet-output-format cobertura `
        --coverlet-include '[LyraEuropa.Identity]*' --coverlet-include '[LyraEuropa.Identity.Contracts]*' `
        --coverlet-include '[LyraEuropa.Identity.Blazor]*'
}
./eng/Test-Coverage.ps1 -CoverageRoot artifacts/coverage
./eng/Test-Crap.ps1 -CoverageRoot artifacts/coverage
node eng/Show-CoverageGaps.mjs artifacts/coverage [file filter]   # every uncovered line, with its source
```

After new tests close gaps, `./eng/Test-Coverage.ps1 -CoverageRoot artifacts/coverage -UpdateBaseline` rewrites the
baseline; it refuses any gap that grew or that is not listed yet. Delete `artifacts/coverage` before a new run: each
gate expects exactly one report per test project.

## Known limitations

- Adding a member to an organization needs no consent from that user: an administrator or an organization creator adds
  any existing account by its address, and the member listing then tells whether the address has an account.
  Invitations accepted by the invited user do not exist.
- E-mails are sent during the request through `IIdentityEmailSender`: the reset and confirmation answers take longer for
  existing accounts only, above all with a slow or failing mail service, and the registration answer can differ in time for
  a new and a known address. The answers themselves are the same. Queue the mail in the sender to avoid it.
- Without required e-mail confirmation, registration tells whether an address has an account (`email_taken`).
- Registering a known address sends its owner a password reset link: the volume is bounded by the rate limit of the
  registration route.
- `locked_out` is answered only for an existing account.
- Two addresses that have the same upper case cannot both have an account, even when they are two mailboxes: `νίκος@example.com`
  and `νίκοσ@example.com`, or an address with `μ` before the `@` and the same with the micro sign `µ`. The first one registered
  keeps the account.
  Registering the second is refused like any known address, and signing in or asking for a link with it reaches the first
  account: its password is still needed, and the links go to the mailbox of that account, never to the address typed. Adding a
  member with it adds nobody and answers like an address without an account; in capitals, `ΝΊΚΟΣ` adds `νίκοσ`, never `νίκος`.
  The administrator flag is not concerned: see Bootstrap administrators.
- The refresh reuse grace lets a copied refresh token, presented within the grace after a rotation while the
  successor is unused, obtain access tokens and a refresh token until the browser refreshes next: that refresh presents
  the withdrawn successor and revokes the whole session, for both. Set `Sessions.ReuseGrace` to zero to refuse every
  second use.
- Turning one's own authenticator off keeps the other sessions open (changing the password closes them).
- A member who manages an organization without being an owner can remove a member who holds more permissions than they
  do, owners excepted. Changing roles does not allow it: a role the caller may not assign is neither added nor taken
  away.
- A recovery code sent for a sign-in that another request finishes, or that a password change ends, at the same moment is
  spent even though this sign-in is then refused.
- On SQL Server, the impersonation policy does not read one state of the database: a permission moved from one role or
  organization to another during the check can be missed, and an organization manager (only with
  `Impersonation.AllowOrganizationManagers` on) can then start viewing as a member who holds more. The next renewal runs the
  policy again and ends it, at most one access token lifetime later. The account checks (administrator, disabled) are not
  concerned.
- No test runs on SQL Server or MySQL, and the CI only runs SQLite: see Database for what is run where.
- Losing the Data Protection key ring makes authenticators and recovery codes unusable until an administrator resets
  them. When every administrator uses an authenticator, no session of theirs is left and the ring cannot be restored, only
  the application can turn one off, in the database.
- The database compares permission keys, resource types and resource identifiers. Under a collation that ignores accents or
  case, a grant on the resource `abc` also opens `ABC`: when the application gives such identifiers to different resources,
  or declares such permission keys, it gives these columns a collation that tells them apart.
- Rate limit counters live in the memory of each instance: behind N instances the effective limit is N times higher,
  and a restart resets them.
- With organizations enabled, the organization check runs first in the pipeline, before the application's CORS and
  exception handling middleware: its 400 (invalid `X-Organization-Id`) and 403 (not a member) answers carry no CORS
  headers, so a client on another origin sees them as a network failure (`unreachable`).

## Not in 1.0

- Sign-in with an external provider (Google, Microsoft). The user model keeps the password optional so a provider
  can be added later without breaking stored data.
- Authenticator codes sent by e-mail.
- Organization invitations.
- Localized page texts.

## Dependencies

| Package | Licence | Why |
| --- | --- | --- |
| Microsoft.AspNetCore.App (shared framework) | MIT | Minimal APIs, authorization, Data Protection, password hasher |
| Microsoft.AspNetCore.Authentication.JwtBearer | MIT | Access token validation |
| Microsoft.EntityFrameworkCore, .Relational | MIT | Storage, provider-neutral, set-based updates |
| Microsoft.AspNetCore.Components.Authorization, .Web, .WebAssembly | MIT | Blazor client |
| Microsoft.Extensions.Http | MIT | HTTP client factory |

Tests and demo only (not dependencies of the packages):

| Package | Licence | Why |
| --- | --- | --- |
| xunit.v3 | Apache-2.0 | Test framework |
| Microsoft.Testing.Extensions.TrxReport | MIT | Test result files |
| coverlet.MTP | MIT | Coverage reports for the gates |
| bunit | MIT | Rendering the Blazor pages in tests |
| Microsoft.AspNetCore.Mvc.Testing | MIT | In-memory test server |
| Microsoft.EntityFrameworkCore.Sqlite | MIT | Test and demo database |
| Microsoft.Extensions.TimeProvider.Testing | MIT | Controlled clock in tests |
| Microsoft.AspNetCore.Components.WebAssembly.Server | MIT | Demo host serving the WebAssembly client |

## Licence

EUPL-1.2.
