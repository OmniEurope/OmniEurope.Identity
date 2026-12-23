# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog. Version numbers stay in
the 1.x series, so a minor version can contain changes that need action: its "Upgrading from" and "Breaking" sections
name them.

## [1.1.0]

This minor version contains changes that need action: read "Which 1.0.0 you have" and "Breaking" below before
upgrading.

### Which 1.0.0 you have

Two different versions are called 1.0.0:

- **`OmniEurope.Identity` 1.0.0**, under the former package names: follow "Upgrading from OmniEurope.Identity 1.0.0" first,
  then "Upgrading from LyraEuropa.Identity 1.0.0". It **needs a migration**.
- **`LyraEuropa.Identity` 1.0.0**, under the present names: follow only "Upgrading from LyraEuropa.Identity 1.0.0". It needs no
  migration.

In "Upgrading from OmniEurope.Identity 1.0.0", "1.0.0" alone means that version. In the sections after it, it means both.

### Upgrading from OmniEurope.Identity 1.0.0

1. **Replace the packages**, on the server and the client together. The new ones have other identifiers, so remove the old
   references: updating them does not lead here.

   | Remove | Add |
   | --- | --- |
   | `OmniEurope.Identity` 1.0.0 | `LyraEuropa.Identity` 1.1.0 |
   | `OmniEurope.Identity.Blazor` 1.0.0 | `LyraEuropa.Identity.Blazor` 1.1.0 |
   | `OmniEurope.Identity.Contracts` 1.0.0 | `LyraEuropa.Identity.Contracts` 1.1.0 |

   The `Microsoft.EntityFrameworkCore`, `Microsoft.AspNetCore.*` and `Microsoft.Extensions.Http` packages the project references
   itself must be at least 10.0.16 on .NET 10 and 11.0.1 on .NET 11: with an older one of those the new packages use, the restore
   stops on NU1605.
2. **Rename in the code.** The namespaces `OmniEurope.Identity`, `.Contracts`, `.Data`, `.Blazor`, `.Blazor.Components` and
   `.Blazor.Pages` become `LyraEuropa.Identity` and the same endings. Every type or method with `Omni` in its name has `Lyra`
   instead; the others (`IdentitySession`, `IIdentityEmailSender`, `IdentityRoutes`...) keep their name. Two methods also change
   namespace:

   | 1.0.0 | 1.1.0 | Namespace in 1.1.0 |
   | --- | --- | --- |
   | `AddOmniIdentity` | `AddLyraIdentity` | **`LyraEuropa.Identity.DependencyInjection`** |
   | `MapOmniIdentity` | `MapLyraIdentity` | **`LyraEuropa.Identity.Routing`** |
   | `ApplyOmniIdentityModel` | `ApplyLyraIdentityModel` | `LyraEuropa.Identity.Data` |
   | `AddOmniIdentityClient` | `AddLyraIdentityClient` | `LyraEuropa.Identity.Blazor` |
   | `AddOmniIdentityBearer` | `AddLyraIdentityBearer` | `LyraEuropa.Identity.Blazor` |
   | `OmniIdentityOptions`, `OmniIdentityDefaults` | `LyraIdentityOptions`, `LyraIdentityDefaults` | `LyraEuropa.Identity` |
   | `OmniIdentityClientOptions` | `LyraIdentityClientOptions` | `LyraEuropa.Identity.Blazor` |
   | `OmniIdentityDbContext` | `LyraIdentityDbContext` | `LyraEuropa.Identity.Data` |
   | `OmniUser`, `OmniUserToken`, `OmniUserRole`, `OmniSession`, `OmniRefreshToken`, `OmniRecoveryCode`, `OmniRole`, `OmniRolePermission`, `OmniOrganization`, `OmniOrganizationMember`, `OmniResourceGrant` | `LyraUser`, `LyraUserToken` and so on | `LyraEuropa.Identity.Data` |

   Do not replace `OmniEurope.Identity` where it is a value your configuration gives to `Jwt.Issuer` or `Jwt.Audience`: the
   tokens in use and the services that check them expect it.
3. **Rename the names written as text.** The compiler does not see them. On the server, a request that needs the old scheme or
   policy fails with a 500; in the browser, the old policy name throws when a page asks for it, and an HTTP client asked for by its
   old name is a plain one, without the access token or the browser credentials:

   | Name | 1.0.0 | 1.1.0 |
   | --- | --- | --- |
   | Authentication scheme (`LyraIdentityDefaults.AuthenticationScheme`) | `OmniIdentity` | `LyraIdentity` |
   | Policy (`LyraIdentityDefaults.SignedInPolicy`) | `OmniIdentity.SignedIn` | `LyraIdentity.SignedIn` |
   | Policy (`LyraIdentityDefaults.AdministratorPolicy`, `IdentityClientPolicies.Administrator`) | `OmniIdentity.Administrator` | `LyraIdentity.Administrator` |
   | HTTP client (`IdentityHttpClients.Session`) | `OmniEurope.Identity.Session` | `LyraEuropa.Identity.Session` |
   | HTTP client (`IdentityHttpClients.Authorized`) | `OmniEurope.Identity.Authorized` | `LyraEuropa.Identity.Authorized` |

   In the browser, `AuthenticationType` of the signed-in identity is `LyraIdentity` instead of `OmniIdentity`.
4. **Options.** All of them keep their name and default, except:
   - `Organizations.AnyUserCanCreate` (true by default) is removed: see steps 1, 2 and 4 of the next section.
   - `TwoFactor.Issuer`, the name shown in the authenticator application, is `LyraEuropa.Identity` by default instead of
     `OmniEurope.Identity`. Only an authenticator set up after the upgrade shows it; the entries people have keep their name and
     their codes. Set the option to the name of your application.
   - New, with nothing to set: `Organizations.CreatorRoleName` (`OrganizationCreator`), `Impersonation.Enabled` (false),
     `Impersonation.AllowOrganizationManagers` (false) and `Impersonation.Duration` (30 minutes).
5. **Add the migration, and apply it before the new version answers its first request.** One table is new,
   `identity_impersonations` (with your `TablePrefix` in place of `identity_`), with three indexes: on `SessionId`, on
   `OrganizationId` and `StartedAt`, and on `StartedAt`. **It is needed even with impersonation off**: every sign-in, every renewal
   and every request with an access token reads it. Without it the host starts, then these answer 500 (`no such table` on SQLite),
   and a browser that tries to renew its session meanwhile loses it: its user signs in again.
   - With migrations, after steps 1 to 4: `dotnet ef migrations add LyraIdentity110`. It creates that table and its indexes, and
     changes nothing else in the identity tables. Then apply it as usual. 1.0.0 ignores the table, so it can be created while 1.0.0
     still runs. The entity names written as text in the migrations you have (`"OmniEurope.Identity.Data.OmniUser"`) can stay.
   - With the ready-made context, first replace `OmniEurope.Identity.Data` in the `using` lines and `OmniIdentityDbContext` in the
     existing migration files and in the snapshot, and rename the file `OmniIdentityDbContextModelSnapshot.cs` to
     `LyraIdentityDbContextModelSnapshot.cs`. Under its old name, the tool writes a second snapshot and the project no longer
     compiles.
   - With `EnsureCreated`, nothing adds a table to a database that exists: take the `CREATE TABLE` and the three `CREATE INDEX` of
     `identity_impersonations` from `dotnet ef dbcontext script` (or `Database.GenerateCreateScript()`) and run them.
6. **Answers that changed**, for clients other than `LyraEuropa.Identity.Blazor`:
   - `POST session/refresh` without a session cookie (an anonymous visitor) answers **204** with no body instead of 401
     `session_expired`. A cookie the server refuses still answers 401. The 1.0.0 client does not know the 204 and fails on it
     (`JsonException`): deploy the client with the server; a page opened before needs a reload.
   - `POST organizations/{organizationId}/members` answers **204** with no body instead of 200 with the member, and the same 204
     instead of 404 `not_found` for an address without an account, or not confirmed when confirmation is required.
     `IdentityOrganizationClient.AddMemberAsync` returns `IdentityCallResult`, without a value: read the member with
     `ListMembersAsync`.
   - Every answer of the identity routes carries `Cache-Control: no-store`.
7. **An owner role that is not one.** With organizations on, the host refuses to start when no owner role exists yet and another
   role already has the name `Organizations.OwnerRoleName` (`Owner`): the message says which role to rename.
8. **Continue with the next section**, except its step 5: every other step applies to `OmniEurope.Identity` 1.0.0 too.

**What does not change**, so nobody has to sign in or set an authenticator up again when the table is there first:

- **Sessions**: the cookie (`oe_identity_session`, its path and its attributes) and the stored hashes are the same. A browser signed
  in on 1.0.0 renews its session on 1.1.0.
- **Access tokens**: the claims (`oe_admin` included), the default issuer and audience (`OmniEurope.Identity`) and the signature are
  the same. With the same `Jwt.SigningKey`, a token of 1.0.0 is accepted until it expires.
- **Authenticators and recovery codes**: the Data Protection purposes (`OmniEurope.Identity.TwoFactorSecret.v1` and
  `OmniEurope.Identity.RecoveryCodeKey.v1`) are the same, so the stored secrets still open **with the same key ring and the same
  application name**. ASP.NET Core takes that name from the content root path unless `SetApplicationName` gives it: do not move or
  rename the folder of the host in the same upgrade without setting the name to the old path.
- **Passwords**: the hash format is the same.
- **Tables**: the prefix `identity_`, and the names, columns and indexes of the existing tables.
- **Addresses**: the prefix `/api/identity`, the routes, the paths of the pages and the error codes of 1.0.0 are all there.

### Upgrading from LyraEuropa.Identity 1.0.0

1. **Who loses the right to create.** Every user who is neither an administrator nor an organization creator can no
   longer create an organization (403 `forbidden`), and the owners and managers of existing organizations can no longer
   add members by address. They keep managing the roles and the removal of the members they have.
2. **Give the right back where it is wanted.** The first start creates the `OrganizationCreator` role
   (`Organizations.CreatorRoleName`). Give it application-wide: from the users administration page, or
   `POST admin/role-assignments` with `organizationId` null. Given inside an organization, it counts for nothing.
3. **Clients that changed roles by posting the address again** move from `POST organizations/{organizationId}/members`,
   now 409 `already_member` for a member, to `PUT organizations/{organizationId}/members/{userId}/roles` with the
   complete list of roles (`IdentityOrganizationClient.SetMemberRolesAsync`).
4. **Remove `Organizations:AnyUserCanCreate` from the configuration.** Code that sets the option no longer compiles, but
   a key left in a settings file or an environment variable is ignored without any message: creation stays restricted.
5. **No migration from `LyraEuropa.Identity` 1.0.0.** The tables, columns and indexes are the same. (From
   `OmniEurope.Identity` 1.0.0, a table is missing: see step 5 of the previous section.) Rows an earlier version wrote during a
   race need no cleaning: a role assignment repeated for the same user, role and organization reads as one and is removed with its
   copies, and an owner role left by someone who is no longer a member no longer counts as an owner. An organization that
   lost its last member that way gets a new owner from an administrator.
6. **Clients that read the error of a role save** get 409 `role_name_taken` for a taken name, where they got 400
   `validation_failed`. Clients of the user administration handle one more answer, 409 `last_administrator`.
7. **An owner role named `OrganizationCreator`.** With organizations on, the host refuses to start when
   `Organizations.CreatorRoleName` equals `Organizations.OwnerRoleName`, is blank, has a leading or trailing space or more
   than 100 characters. An application that named its owner role `OrganizationCreator` sets `CreatorRoleName` to another
   name before the upgrade.
8. **Links sent before the upgrade** and not used yet (address confirmation, password reset) answer 400 `invalid_token`:
   they do not say which address they were sent to. The user asks for a new one.
9. **Accounts the application writes itself** need `NormalizedEmail` to be exactly the address, trimmed, in invariant upper
   case (`ToUpperInvariant`, a long s kept as it is). A value written another way was found when the collation of the
   database ignores case; it is no longer, nor is an account whose `Email` does not give its `NormalizedEmail`. An
   application that changes an address follows "Changing an address" in the README.
10. **An account whose address contains a long s** (`ſ`, U+017F) was stored by 1.0.0 under the address written with `s`, which
    may belong to someone else. It no longer signs in, receives a link it asks for or becomes administrator, and the
    address with `s` cannot be registered meanwhile. Look for `Email` values that contain U+017F: check the administrator
    flag and the open sessions, which the upgrade leaves as they are, then write `NormalizedEmail` with the `ſ` kept.
    Every other address 1.0.0 registered keeps its normalized form.
11. **Check who is administrator** when `BootstrapAdministrators` lists an address with letters outside ASCII: 1.0.0 also gave the
    flag to the account of an address that only shares its upper case (`νίκοσ` for `νίκος`). The upgrade leaves the flags already
    given as they are.
12. **Without required e-mail confirmation, `BootstrapAdministrators` now works, and at once.** An application that sends no
    e-mail can list an address with registration open: remove any workaround (closed registration, `EmailConfirmed` written by
    hand). Before the upgrade, check that the accounts of the listed addresses belong to the right people: the first start
    gives them the flag, confirmed or not. An application that has a mail server sets `Email.ConfirmationMode` to `Required`: in
    `Automatic` mode, a start without its e-mail sender no longer requires confirmation, and gives the flag to whoever had
    registered a listed address, confirmed or not.
13. **Take the address of a former administrator off `BootstrapAdministrators` before the upgrade.** The list promoted an account
    once; it now gives the flag at every startup and sign-in while the address is listed, so an account whose flag was removed
    gets it back at the first start.
14. **Clients that ask for a reset link as an administrator** handle one more answer, 503 `email_not_sent`. A sender that
    caught its own exceptions to protect the requests may let them out: the package then logs them and tells the administrator.
15. **A host that styles or selects the pages** replaces `oe-identity` with `lyra-identity` in its style sheets, scripts and
    browser tests (see Renamed). Nothing reports an old selector: it just stops matching.

### Breaking

- `Organizations.AnyUserCanCreate` is removed: only administrators and organization creators create organizations.
- Adding a member by its address (`POST organizations/{organizationId}/members`) needs an administrator or an
  organization creator who manages the organization; other managers, owners of existing organizations included, get
  403 `forbidden` and change roles by member identifier instead.
- `POST organizations/{organizationId}/members` only adds. The address of someone who is a member already is refused
  with 409 `already_member` (`IdentityErrorCodes.AlreadyMember`) and changes nothing, administrators included; it
  replaced the member's roles before. Roles change through the new `PUT` route below.
- Creating a role with a taken name, or renaming one to it, answers 409 `role_name_taken`
  (`IdentityErrorCodes.RoleNameTaken`) instead of 400 `validation_failed`.
- Disabling an enabled administrator, or taking its flag away, while no other administrator can sign in is refused with
  409 `last_administrator` (`IdentityErrorCodes.LastAdministrator`). One who can sign in is enabled, has a password and,
  when e-mail confirmation is required, a confirmed address.
- With organizations on, a blank, padded or too long `Organizations.CreatorRoleName`, or one equal to
  `Organizations.OwnerRoleName`, stops the start.
- A confirmation or password reset link is refused (400 `invalid_token`) once the address of the account is no longer the
  one it was sent to, and so is a link sent by 1.0.0.
- The CSS classes, element ids and form names of the client pages change their prefix (see Renamed).
- An address listed in `BootstrapAdministrators` no longer has to be confirmed when the application does not require e-mail
  confirmation: its account becomes administrator when it registers, or at startup when it exists. The host no longer refuses
  to start with such a list while registration is open. Whoever registers a listed address first is then administrator:
  require confirmation where that is not acceptable.
- An account listed in `BootstrapAdministrators` gets the administrator flag at every startup and every sign-in, no longer only
  once: a flag removed while the address is listed comes back. To remove an administrator for good, take the address off the
  list first. Taking it off removes the flag from nobody. `LyraUser.BootstrapAppliedAt` stays, as the date of the first
  promotion; no migration is needed.
- An administrator who asks for a reset link while the mail service fails gets 503 `email_not_sent`
  (`IdentityErrorCodes.EmailNotSent`) instead of an unhandled 500.

### Renamed

- The pages and components of `LyraEuropa.Identity.Blazor` use `lyra-identity` where 1.0.0 used `oe-identity`: the CSS
  classes (`lyra-identity`, `lyra-identity-login`, `lyra-identity-impersonation-banner` and the others), the element ids
  (`lyra-identity-email`, `lyra-identity-members` and the others, with the `for` and `aria-labelledby` attributes that
  point to them) and the form names. What follows the prefix does not change. A host that overrides these classes, or
  selects the classes or the ids from a script or a browser test, renames them there the same way.
- Names that stored data, tokens and sessions depend on keep the form they have in both 1.0.0 versions, with nothing to do: the
  session cookie `oe_identity_session`, the claims `oe_admin` and `oe_imp` (`oe_imp` came with
  `LyraEuropa.Identity` 1.0.0), the default token issuer and audience `OmniEurope.Identity`, and the Data Protection purposes
  `OmniEurope.Identity.TwoFactorSecret.v1` and `OmniEurope.Identity.RecoveryCodeKey.v1`.

### Added

- `IdentityMessages.DescribeForAuthenticator`, the sentence of an error answered to the authenticator form, and the
  sentences of `already_member`, `last_administrator` and `role_name_taken` in `IdentityMessages.Describe`.
- The organization creator role (`Organizations.CreatorRoleName`, `OrganizationCreator` by default), created at startup
  with the built-in permission `identity.organization.create` (`IdentityPermissions.CreateOrganization`); it counts only
  when given application-wide. A role that already uses the name is left as it is, and the startup logs a warning when it
  does not carry the permission.
- `LyraIdentity.OrganizationCreator` policy (`LyraIdentityDefaults.OrganizationCreatorPolicy`) and
  `UserProfile.CanCreateOrganizations`.
- `PUT organizations/{organizationId}/members/{userId}/roles` (`SetOrganizationMemberRolesRequest`) and
  `GET organizations/{organizationId}/roles` (`OrganizationRoleSummary`: the roles the caller may assign there, and by
  identifier and name only the other roles the members hold there), with
  `IdentityOrganizationClient.SetMemberRolesAsync` and `ListRolesAsync`. A change that takes away or adds a role the
  caller may not assign is refused with 403 `forbidden` and changes nothing; a held role kept in the request is accepted
  as it is. Administrators are not restricted.
- The organizations page shows the creation form and the add-by-address form only to administrators and organization
  creators, and lets every manager change a member's roles from its row; a held role the manager may not assign is
  shown checked and read-only, and kept.

### Security

- A failing `IIdentityEmailSender` no longer tells which addresses have an account: forgot password, resend confirmation and
  registration answered 500 for some addresses and 202 for the others. The failure is logged with the identifier of the user
  and the type of the exception, without the address, the link or the message, also when the visitor closes the connection before
  the sender fails.
- Resetting the password of an account whose address was never confirmed also removes its authenticator and recovery codes.
  Someone who opened an account with the address of another person and turned the authenticator on kept the owner of the
  mailbox out after the reset. An account whose address was confirmed keeps its authenticator.
- Changing or resetting a password is one transaction with closing the sessions and ending the pending reset links and
  second steps. An interrupted request could leave the new password with the old sessions open, or spend a reset link for
  nothing.
- A sign-in, or its second step, that was checked against the old password while the password changed no longer opens a
  session or a second step that survives the change, and the rehash of an older hash at sign-in no longer writes the old
  password over the new one. Of two changes checked against the same password, the later one is refused instead of
  replacing the first.
- Turning the authenticator on or off with a password that changes meanwhile is refused: someone who had the old password
  and an open session could otherwise lock the owner out just after the change. An administrator who resets an
  authenticator also closes the session of a second step running at that moment.
- Setting the authenticator up, which needs no password, no longer replaces the secret of an authenticator that another
  session turns on at the same moment: the owner's codes stopped working, and someone with an open session held the secret
  that worked instead. Of two requests that turn the authenticator on at the same moment, the second is refused instead of
  replacing the recovery codes answered to the first.
- Confirming an address is one transaction: an interrupted request no longer spends the link without confirming the
  address, and a password that changes while the confirmation is checked against the old one refuses it.
- An address is compared exactly before it selects an account or makes it administrator, whatever the collation of the
  database. Under a collation that ignores accents or case, an address that only looks like another one signed in to its
  account and received its links, and adding a member by address could add the look-alike.
- An address written with a long s (`ſ`, U+017F) no longer stands for the one written with `s`. Its invariant upper case is
  an ASCII `S`: whoever registered and confirmed `boſſ@example.com` became administrator when `boss@example.com` was a bootstrap
  address, received the links asked for that address, and kept its owner from registering. No character outside ASCII is
  turned into an ASCII one any more.
- An account becomes administrator only when its address is the one listed in `BootstrapAdministrators`, case ignored. Distinct
  letters outside ASCII share one upper case (`ς` and `σ`, `μ` and the micro sign `µ`, `β` and `ϐ`, `в` and `ᲀ`): whoever registered
  and confirmed `boss@νίκοσ.example` became administrator when `boss@νίκος.example` was listed. The lower case must now be the
  same too, and the startup logs a warning with the identifier of a confirmed account refused for that reason. An address
  listed in capitals never promotes an account written with a final sigma: list it as the account writes it. Signing in and
  the stored normalized addresses do not change.
- A link proves the mailbox it was sent to, and only that one. When the application changed the address of an account, a
  link sent to the previous address confirmed the new one, promoted it when it was a bootstrap address, or reset the
  password. Two addresses that only share their upper case (`νίκοσ` and `νίκος`) are two mailboxes there too; a change of case
  alone keeps the links.
- Adding a member by address adds only the account of that address, case ignored. The address `boss@νίκος.example` added the
  account of `boss@νίκοσ.example`, another mailbox, with the roles given; it now adds nobody and answers like an address
  without an account. An address typed in capitals never adds an account written with a final sigma.
- A change that waits for a lock decides on the committed account or role even when the application had loaded it on the same
  context before (a middleware of its own). A setup could replace the secret of an authenticator turned on meanwhile, a
  second step could open a session on an account disabled meanwhile, and resetting an authenticator, enabling an account,
  ending a lockout by a password reset or saving a role could answer a success without writing it.
- Two administrators who remove or disable each other at the same moment no longer leave the application without any
  administrator who can sign in.
- An ordinary user can no longer learn whether an address has an account, and its display name, by adding it to an
  organization and reading the member listing: neither creating an organization nor adding by address is open to it.
- With `Impersonation.AllowOrganizationManagers` on, an organization manager who may not create organizations can no
  longer view the application as an organization creator, in every authorization mode, `None` included; a running
  impersonation ends at the next renewal once the target becomes one.
- Saving a role no longer removes its permissions before writing them again. In between, the role seemed to carry
  nothing: an organization manager could assign it, itself included, and could view the application as someone who held
  it. A save now writes only the difference, in one transaction, and a member change locks the roles it decides on, so it
  sees a role saved at the same moment either before or after the save. Two saves of one role at the same moment no longer
  add their permissions up.
- Giving a role (`admin/role-assignments`) or a resource grant in an organization runs one after the other with its member
  changes: neither outlives a removal running at the same moment, and only a member counts as an owner. An owner role left
  behind let the last real owner leave.
- The impersonation policy reads everything it compares in one repeatable read transaction. On PostgreSQL and SQLite, a
  permission moved from one organization to another during the check is no longer missed. On SQL Server it still can be:
  see Known limitations in the README.
- Adding a member first deletes the roles and resource grants an earlier version left behind for that user in the
  organization: they do not come back with the new membership.

### Fixed

- A registration whose confirmation e-mail fails answers as usual instead of 500: the account was created all the same.
- A blank entry in `BootstrapAdministrators` counts for nothing, and the startup logs a warning, with its position and
  without its text, for an entry that is not a valid address; it was ignored without a word.
- Turning on an authenticator that is already on says so, instead of asking to set it up first, and the profile page says
  that another session changed the authenticator, instead of a missing or malformed field.
- A startup that promotes several bootstrap addresses writes one account at a time, in identifier order: it can no longer
  deadlock with an administration change that locks several accounts.
- Two roles created with, or renamed to, one name at the same moment: the later request answers 409 `role_name_taken`
  instead of failing with a 500.
- The same role assignment or resource grant sent twice at the same moment is written once, application-wide ones included,
  and a change retried by the execution strategy after a transient error no longer writes its rows twice.
- When the application had loaded the permissions, the assignments or the members on the same context, saving a role with a
  permission that another request had just removed, deleting a role that had just lost a permission or an assignment, and
  adding a member who had just been removed failed with a 500.
- The organizations page clears the members, the role editor and the "View as" form as soon as another organization is
  opened, and ignores the late answers of the previous one.

### Documentation

- The README says what each database provider guarantees and which ones are tested, and how an application deletes an account
  (what goes with the row, what stays, and which checks it must make itself) or changes its address, and what a collation
  that ignores accents or case changes. It also says that two addresses with the same upper case cannot both have an account,
  which letters a domain name treats as one while the package does not, and when the startup names an account refused as a
  bootstrap administrator.
- The threat models under `docs/security/` cover the organization creator role, adding a member by address and changing
  roles.

## [1.0.0]

`LyraEuropa.Identity` 1.0.0, formerly OmniEurope.Identity. The packages are renamed LyraEuropa.Identity,
LyraEuropa.Identity.Blazor and LyraEuropa.Identity.Contracts, and their version restarts at 1.0.0.

### Added

- `LyraEuropa.Identity.Contracts`: requests, responses, routes, error codes and claim types, no dependency.
- `LyraEuropa.Identity` server package: registration, sign-in with lockout, rotating refresh sessions with reuse
  detection, TOTP two-factor with recovery codes, e-mail confirmation and password reset links, administration of
  users, roles, role assignments and resource grants, optional organizations, three authorization modes, rate limiting
  and session cleanup. `AddLyraIdentity` (namespace `LyraEuropa.Identity.DependencyInjection`) and `MapLyraIdentity`
  (namespace `LyraEuropa.Identity.Routing`) register and map it.
- `LyraEuropa.Identity.Blazor` client package: in-memory access token with single-flight renewal before expiry,
  bearer handler, authentication state, navigation guard, typed account, administration and organization clients, and
  unstyled account, organization and administration pages.
- Impersonation (off by default, `Impersonation.Enabled`): an administrator views the application as another user with
  less or equal rights; a member who manages an organization can too, as a member of that organization, only when the
  host also turns `Impersonation.AllowOrganizationManagers` on (off by default). The impersonation token carries the
  actor in the RFC 8693 `act` claim; the policy is checked on the server at the start and at every renewal; every
  impersonation is written to the `identity_impersonations` table, which `OmniEurope.Identity` 1.0.0 did not have.
  `RequireNoImpersonation()` marks a host route as refused while viewing as someone. See the README and
  `docs/security/impersonation-threat-model.md`.
- Demo host and WebAssembly client under `samples/`.
- Coverage and CRAP gates in the CI: every line and branch of the shipped assemblies is covered, except one justified
  gap listed in `eng/coverage-exceptions.json`, and no method scores above 30.

### Security

- Organization management needs the owner role in that organization (or an administrator); members are assigned only
  roles whose permissions the caller holds in that organization.
- Bootstrap administrators need a confirmed address.
- Adding an organization member answers the same whether or not an account uses the address.
- Impersonation is reserved to administrators by default, and a kill switch ends every running impersonation.
- Every identity answer carries `Cache-Control: no-store`.
- Dependencies: the framework packages are 10.0.16 and 11.0.1, and `Microsoft.Bcl.Cryptography` is pinned to those
  versions.
