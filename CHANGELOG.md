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
