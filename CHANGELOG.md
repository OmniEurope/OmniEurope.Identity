# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog and the
project uses Semantic Versioning.

## [Unreleased]

### Added

- Impersonation (off by default, `Impersonation.Enabled`): an administrator views the application as another user
  with less or equal rights; a member who manages an organization can too, as a member of that organization, only when
  the host also turns `Impersonation.AllowOrganizationManagers` on (off by default). Routes `POST impersonation`,
  `POST impersonation/stop` and `GET impersonations` (audit trail); the impersonation token carries the actor in the
  RFC 8693 `act` claim and the impersonation id in `oe_imp`; the policy is checked on the server at the start and at
  every renewal; it ends on stop, sign-out, session revocation or expiry (`Impersonation.Duration`, 30 minutes by
  default). Every impersonation is written to the new `impersonations` table with its reason, remote address and end.
  `RequireNoImpersonation()` marks a host route as refused while viewing as someone. See the README and
  `docs/security/impersonation-threat-model.md`.
- Blazor client: `IdentityImpersonationClient`, `ImpersonationBanner`, `ViewAsForm`, `ImpersonationClaims`, the
  `/admin/impersonations` page, and "View as" on `/admin/users` and `/account/organizations`.
- Blazor client: `IdentityMessages.DescribeForTwoFactorSignIn`.
- Contracts: `OrganizationMembership.Manages` (an init property, not a constructor parameter) tells whether the user may
  manage the members of the organization; `GET organizations` and the profile set it. The Blazor organizations page
  offers "View as" only in the organizations the user manages.
- Contracts: `ImpersonationEndReasons.Disabled` (`disabled`), the end of an impersonation the host turned off.
- Contracts: `IdentityFeatures.ImpersonationByOrganizationManagers` (an init property, not a constructor parameter)
  tells whether organization managers may view as their members; the Blazor organizations page offers "View as" to a
  user who is not an administrator only when it is true.
- Coverage and CRAP gates in the CI: every line and branch of the shipped assemblies is covered, except one
  justified gap listed in `eng/coverage-exceptions.json`, and no method scores above 30.

### Changed

- Schema: a new table, `impersonations` (with the configured prefix). Add it to the host's migration.
- Contracts, breaking for binaries: `IdentityFeatures` gains `ImpersonationEnabled` (last parameter, default `false`).
  Source that calls the constructor compiles unchanged; source that deconstructs the record names one more element.
  The constructor and `Deconstruct` signatures change, so an assembly compiled against an earlier version that calls
  either fails with `MissingMethodException` until it is rebuilt against this version.
- Server: the profile, password and authenticator routes, organization creation, adding or removing a member or
  changing its roles, and every `admin/*` route, answer 403 `impersonation_restricted` to an impersonation token.
- Server, breaking for source: `AddOmniIdentity` (`OmniIdentityServiceCollectionExtensions`) moves to the namespace
  `OmniEurope.Identity.DependencyInjection` and `MapOmniIdentity` (`OmniIdentityEndpointRouteBuilderExtensions`) moves to
  `OmniEurope.Identity.Routing`; type and method names are unchanged. A host adds
  `using OmniEurope.Identity.DependencyInjection;` and `using OmniEurope.Identity.Routing;`. The root namespace no longer
  depends on the namespaces it is used by, which removes a namespace dependency cycle.
- Server, breaking for clients: `POST organizations/{organizationId}/members` answers 204 with no body instead of 200
  with the member, whether or not an account uses the address (an address no account uses changes nothing). A missing
  or malformed address is 400 `validation_failed` instead of 404, and an unknown role 404 "No such role.". Blazor
  client, breaking for source: `IdentityOrganizationClient.AddMemberAsync` returns `IdentityCallResult`; list the
  members to see who joined. The organizations page reloads the members and says the account, if any, is now a member.
  Update the client and server packages together.
- Server: `POST session/refresh` without a session cookie answers 204 with no body and sets no cookie, instead of 401
  `session_expired`, so an anonymous visitor leaves no error in the browser console. A refused cookie still answers 401
  and clears it. The Blazor client reads 204 as "no session" and still accepts the 401 of a 1.0 server; a 1.0 client
  does not read the 204, so update the client and server packages together.

### Security

- Server: impersonation is reserved to administrators by default. Any user can create an organization and add an
  existing account to it by e-mail without that account's consent, so letting organization managers view as their
  members let anyone view as any account that is not an administrator. Organization managers now view as nobody
  unless the host turns `Impersonation.AllowOrganizationManagers` on; with it on, only as members of an organization
  they manage. Withdrawing the option refuses at once the tokens of the impersonations managers started and their next
  renewal ends them (`no_longer_allowed`), even when the manager became an administrator since. Without the option,
  `GET impersonations` answers organization managers the 403 `forbidden` of any other user.
- Server: adding an organization member no longer tells whether an address has an account (it answered 404 for an
  unknown address and 200 for an existing one). The member listing still shows an added account and its display name:
  see `docs/security/organization-members.md` for that limit and what a host can do about it.
- Server: while an impersonation runs on a session, the actor's ordinary access tokens of that session are refused,
  and an impersonation token is refused as soon as its impersonation ends.
- Server: turning `Impersonation.Enabled` off is a kill switch: every running impersonation token is refused at once and
  the actor's next renewal ends the impersonation as `disabled`.
- Server: `POST impersonation` answers the same 403 `forbidden`, before any user or organization lookup and before
  validating the request, to an actor who is not an administrator, unless organization managers are allowed and the
  actor manages an organization.
- Server: with organization managers allowed, `POST impersonation` tells an organization manager nothing about
  accounts outside the organization it names (any user may create an organization by default, and manages it): an organization it does not manage, or that does
  not exist, is 403 `forbidden` whoever is named; inside it, an unknown id and an account that is not a member are the
  same 404 `not_found` ("No such member."); a member it may not view as (administrator, disabled, owner or manager,
  holding more than the manager) is 403 `forbidden` whatever the reason. Administrators keep the precise answers.
- Server: `GET organizations` and the profile read which organizations the user manages in one query instead of
  several per membership.
- Blazor client: `/account/organizations` no longer offers "View as" on the user's own row.
- Server: an organization manager reading the audit trail does not see the remote address of the impersonations an
  administrator started; the `impersonations` table records it at the start (`StartedByAdministrator`).
- Threat model: the window during which rights given to the target of a running impersonation are effective for the
  actor (until the next renewal, one access token lifetime at most) is documented.
- Dependencies: the framework packages move to 10.0.16 and 11.0.1, and `Microsoft.Bcl.Cryptography` is pinned to those versions, which removes the known high severity advisories on `Microsoft.Extensions.Validation` 10.0.15 and `Microsoft.Bcl.Cryptography` 10.0.2.
- Blazor client: a sign-out that lands while a token renewal is starting can no longer be missed; the renewal's
  token is dropped and the user stays signed out.
- Server: changing the password also ends the password reset links sent before the change.
- Server: every identity answer carries `Cache-Control: no-store` (tokens, profiles and refusals, including those of the
  authorization middleware and of the organization check).

### Fixed

- Server: the session cleanup ends quietly when the host stops it or disposes it after a failed start, instead of adding
  a "BackgroundService failed" error and a critical entry to the real cause.
- Blazor client: a renewal refused or answered after a sign-in no longer clears or replaces the token of that sign-in.
- Blazor client: a disposed session never calls the server again, and a refused renewal cancels the scheduled one.
- Blazor client: busy buttons render `aria-busy="true"` while a call is in flight and `aria-busy="false"` at rest.
- Blazor client: `RedirectToLogin` without a cascading authentication state fails at initialization with its own
  message; the profile page no longer shows "Loading." next to the reason a refused profile gives.
- Server: creating an organization reads the slugs already taken in one statement, and a creation whose slug another
  one saved first takes the next free slug instead of failing with 500 (429 `too_many_requests` after three lost races).
- Server: a role that already holds the owner role name stops the startup with a message naming the option to change,
  and two instances starting together on an empty database no longer fail on the owner role.
- Blazor client: at the authenticator step, an expired or used sign-in, a lock or a disabled account goes back to the
  password step with a fitting message, and "Use another account" leaves the step.
- Blazor client: leaving the organization worked in clears the selection, and "Work in no organization" clears it at
  any time.
- Blazor client: a renewal whose token changes the user's claims (name, administrator flag) updates the authentication
  state; the roles page shows a refused permission list.
- Demo: every answer carries a `Cache-Control` header.

## [1.0.0] - 2026-11-29

### Added

- Solution skeleton and the `OmniEurope.Identity.Contracts` package: requests, responses, routes, error codes and claim types.
- `OmniEurope.Identity` server package: registration, sign-in with lockout, rotating refresh sessions with reuse
  detection, TOTP two-factor with recovery codes, e-mail confirmation and password reset links, administration of
  users, roles, role assignments and resource grants, optional organizations, three authorization modes, rate limiting
  and session cleanup.
- `OmniEurope.Identity.Blazor` client package: in-memory access token with single-flight renewal before expiry,
  bearer handler, authentication state, navigation guard, typed account, administration and organization clients, and
  unstyled account, organization and administration pages.
- Demo host and WebAssembly client under `samples/`.
- Contracts: error codes `forbidden`, `not_found`, `too_many_requests`, and routes for the user, role and organization
  member sub-resources and the declared permissions.

### Security

- Dependencies: the framework packages move to 10.0.16 and 11.0.1, and `Microsoft.Bcl.Cryptography` is pinned to those versions, which removes the known high severity advisories on `Microsoft.Extensions.Validation` 10.0.15 and `Microsoft.Bcl.Cryptography` 10.0.2.

- Organization management in `None` mode needs the owner role in that organization (or an administrator): a plain
  member can no longer add, re-role or remove members.
- Members are assigned only roles whose permissions the caller holds in that organization, and only owners assign
  the owner role; `IdentityResource.OrganizationId` refuses a resource of another organization than the request's.
- Bootstrap administrators need a confirmed address; the host refuses to start with bootstrap addresses while
  registration is open and e-mail confirmation is not required.
- `OmniUser.BootstrapAppliedAt` stamps the bootstrap promotion so an administrator flag removed later is not granted
  again at sign-in or startup.
- An organization keeps at least one owner (new error code `last_owner`, 409), and only an owner or an administrator
  removes an owner or changes its roles.
- `OmniResourceGrant.OrganizationId` scopes resource grants to the organization they were made in; they count only
  there and are deleted when the member is removed.
- A rotated refresh token presented again within `Sessions.ReuseGrace` (20 s by default, at most 2 min) while its
  successor is unused gets an access token without a new cookie instead of revoking the session
  (`OmniRefreshToken.ReplacedByTokenId` links a token to its successor); any other reuse still revokes the session.
- Turning the authenticator on needs the current password (`TwoFactorEnableRequest.CurrentPassword`, failures count
  toward the lockout); administrators turn off a user's authenticator with `DELETE admin/users/{userId}/two-factor`
  (`IdentityRoutes.UserTwoFactor`, `IdentityAdminClient.ResetTwoFactorAsync`), which also closes the user's sessions.
- An authenticator secret the Data Protection key ring cannot decrypt is logged and its codes refused (400) instead of
  failing the sign-in with 500.
- Recovery codes have 80 bits (16 characters) and are stored as HMAC-SHA256 over the user and the code, keyed with a
  per-user key encrypted with Data Protection (`OmniUser.RecoveryCodeKey`), instead of an unsalted SHA-256.
- Removing a role assignment through `admin/role-assignments` can no longer leave an organization without an owner
  (409 `last_owner`).
- Client: the access token and the organization header go only to the identity API's origin and to
  `OmniIdentityClientOptions.TrustedOrigins`; a request is renewed and replayed only on a `WWW-Authenticate: Bearer`
  challenge; renewals start up to `RenewalJitter` early so tabs do not renew together; `AddOmniIdentityClient` throws
  outside a browser; the selected organization is cleared when the session ends; administration pages need the
  `IdentityClientPolicies.Administrator` policy.
- Rate limiting counts an IPv6 client by its /64 network.
- Sign-in bounds the address length, a member holds at most 50 roles, and the timing dummy hash comes from the
  configured password hasher.
- While e-mail confirmation is required, `POST register` answers `202 Accepted` with no body for a new and for a known
  address alike; a known enabled account gets a password reset link instead of a new account, a disabled one nothing.
  Without required confirmation the answers stay `201` and `409 email_taken`.
- Lockout counts failures and decides the lock with conditional updates on the account row: parallel attempts get no
  more tries than `Lockout.MaxFailedAttempts`, and a lock written after the account was loaded refuses a right password
  or code. A right current password (password change, authenticator on or off) now also resets the failure counter.
- Client: a server that cannot be reached gives the `unreachable` result code and an anonymous authentication state
  instead of an unhandled exception.
- Client: a renewal answered after a sign-out no longer signs the user back in; the demo layout says when the server
  did not confirm a sign-out and offers to try again.
- Confirming an address needs the password of the account (`ConfirmEmailRequest.Password`, under the lockout; a wrong
  one answers 400 `invalid_credentials` and keeps the link usable), so an account someone opened with another
  person's address is not confirmed or promoted to bootstrap administrator by the owner of the mailbox. The
  `ConfirmEmail` page asks for the password.
- With required confirmation, an account whose address is not confirmed cannot be added to an organization and is
  answered as an unknown address (404 `not_found`).
- A rotated refresh token presented again within the reuse grace after a lost response gets a new refresh token in the
  cookie that replaces the unused successor, instead of an access token alone; a request concurrent with the exchange
  still gets only the access token.
- Member changes of one organization are serialized by a transaction that first writes the organization row, so two
  owners removing or demoting each other at once cannot leave it without an owner.
- A password change or reset ends the sign-ins waiting for their second step.
- Client: `IdentityMessages` describes `last_owner` and exposes its `Fallback` sentence.
- Client: `IdentityMessages.DescribeForCurrentPassword` says "Wrong password." for a refused current password; the
  profile page and the authenticator settings use it instead of the sign-in sentence.
