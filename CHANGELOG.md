# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog and the
project uses Semantic Versioning.

## [Unreleased]

### Added

- Solution skeleton and the `OmniEurope.Identity.Contracts` package: requests, responses, routes, error codes and claim types.
- `OmniEurope.Identity` server package: registration, sign-in with lockout, rotating refresh sessions with reuse
  detection, TOTP two-factor with recovery codes, e-mail confirmation and password reset links, administration of
  users, roles, role assignments and resource grants, optional organizations, three authorization modes, rate limiting
  and session cleanup.
- Contracts: error codes `forbidden`, `not_found`, `too_many_requests`, and routes for the user, role and organization
  member sub-resources and the declared permissions.

### Security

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
