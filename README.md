# OmniEurope.Identity

Accounts, sign-in, sessions, optional organizations, roles and resource permissions for ASP.NET Core and Blazor.

Work in progress: nothing is published yet.

## Server (`OmniEurope.Identity`)

### Registration

```csharp
// The application's own context: call modelBuilder.ApplyOmniIdentityModel() in OnModelCreating.
builder.Services.AddDbContext<AppDbContext>(db => db.UseNpgsql(connectionString));
builder.Services.AddOmniIdentity<AppDbContext>(options =>
{
    options.Jwt.SigningKey = builder.Configuration["Identity:SigningKey"]; // at least 32 bytes, kept out of source control
    options.AuthorizationMode = IdentityAuthorizationMode.Roles;
    options.Organizations.Enabled = true;
    options.Permissions.Declare("project.read", "project.write");
    options.BootstrapAdministrators.Add("owner@example.com");
});

// Or the ready-made context holding only the identity tables:
builder.Services.AddOmniIdentity(db => db.UseSqlite(connectionString), options => { /* same options */ });

var app = builder.Build();
app.MapOmniIdentity(); // every route of IdentityRoutes below /api/identity
app.MapGet("/projects", ListProjects).RequireIdentityPermission("project.read");
```

The host refuses to start when the signing key is missing or shorter than 32 bytes, when e-mail confirmation is
`Required` without an `IIdentityEmailSender`, or when a sender is registered without `Email.PublicBaseUrl`.

### Database

The mapping uses no provider-specific feature and the package ships no migration: the application adds a migration
for the identity tables (prefixed `identity_` by default) or calls `EnsureCreated`. The schema must exist before the
host starts, because startup creates the organization owner role and applies the bootstrap administrators.

### Sessions

- Sign-in answers a short access token (JWT, HMAC SHA-256, 15 minutes by default) in the body.
- The refresh token (32 random bytes, stored only as a SHA-256 hash) travels in an HttpOnly, Secure, SameSite=Strict
  cookie whose path is `{prefix}/session`. Each refresh rotates it; presenting an already rotated token revokes the
  whole session. Sessions have an idle timeout (14 days) and an absolute lifetime (30 days).
- `session/refresh` and `session/logout` require the `X-Identity-Session` header, which forces a CORS preflight.
- Every authenticated request checks that the session is still open and the user enabled, so logout, password reset
  and disabling take effect at once (one database query per request).

### E-mail

Register an `IIdentityEmailSender` to enable e-mail confirmation and password reset. Links are built from
`Email.PublicBaseUrl` and the page paths, never from the request host. Forgot password and resend confirmation always
answer 202.

### Authorization

| Mode | Meaning |
| --- | --- |
| `None` | Every signed-in, enabled user holds every permission (administration still needs an administrator). |
| `Roles` | Union of the permissions of the user's roles: application-wide, or held in the current organization. |
| `ResourcePermissions` | Roles, plus grants of one permission on one resource. |

Administrators hold every permission. With organizations enabled, requests name their organization with the
`X-Organization-Id` header: a non-member gets 403 before any endpoint runs, and `ICurrentOrganization.Id` tells the
application which data to show. For one resource, call `IAuthorizationService.AuthorizeAsync(user, new
IdentityResource("project", id), new IdentityPermissionRequirement("project.read"))` or `IIdentityAuthorization`.

### Passwords

Passwords are hashed with the ASP.NET Core PBKDF2 hasher behind `IIdentityPasswordHasher`. To move from another
scheme, register an implementation that checks the old hashes and answers `SuccessRehashNeeded`: the password is
hashed again with the default format at the next sign-in.

### Two-factor secrets

Authenticator secrets are encrypted with ASP.NET Core Data Protection. Persist the key ring (for example
`AddDataProtection().PersistKeysToDbContext<...>()` or a shared directory) so the secrets stay readable after a
restart and on every instance.

### Behind a reverse proxy

Rate limiting is per remote address: configure the forwarded headers middleware so the address is the client's.
