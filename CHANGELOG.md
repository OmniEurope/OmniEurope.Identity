# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog and the
project uses Semantic Versioning.

## [2.0.0]

### Breaking

- `Organizations.AnyUserCanCreate` is removed: only administrators and organization creators create organizations.
- Adding a member by its address (`POST organizations/{organizationId}/members`) needs an administrator or an
  organization creator who manages the organization; other managers, owners of existing organizations included, get
  403 `forbidden` and change roles by member identifier instead.
- `POST organizations/{organizationId}/members` only adds. The address of someone who is a member already is refused
  with 409 `already_member` (`IdentityErrorCodes.AlreadyMember`) and changes nothing, administrators included; it
  replaced the member's roles before. Roles change through the new `PUT` route below.

### Added

- The organization creator role (`Organizations.CreatorRoleName`, `OrganizationCreator` by default), created at startup
  with the built-in permission `identity.organization.create`; it counts only when given application-wide.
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

- An ordinary user can no longer learn whether an address has an account, and its display name, by adding it to an
  organization and reading the member listing: neither creating an organization nor adding by address is open to it.
- With `Impersonation.AllowOrganizationManagers` on, an organization manager who may not create organizations can no
  longer view the application as an organization creator, in every authorization mode, `None` included; a running
  impersonation ends at the next renewal once the target becomes one.

### Fixed

- The organizations page clears the members, the role editor and the "View as" form as soon as another organization is
  opened, and ignores the late answers of the previous one.

## [1.0.0]

Formerly OmniEurope.Identity. The packages are renamed LyraEuropa.Identity, LyraEuropa.Identity.Blazor and
LyraEuropa.Identity.Contracts, and their version restarts at 1.0.0.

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
  impersonation is written to the `impersonations` table. `RequireNoImpersonation()` marks a host route as refused
  while viewing as someone. See the README and `docs/security/impersonation-threat-model.md`.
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
