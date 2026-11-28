using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using OmniEurope.Identity;
using OmniEurope.Identity.Contracts;
using OmniEurope.Identity.Demo;

// Demo host: the identity API, a small notes API protected by permissions, and the WebAssembly client, on one origin.
// Modes come from configuration, for example: dotnet run -- --Demo:AuthorizationMode=Roles --Demo:Organizations=true
var builder = WebApplication.CreateBuilder(args);
var demo = builder.Configuration.GetSection("Demo");
var dataDirectory = Path.Combine(builder.Environment.ContentRootPath, "App_Data");
Directory.CreateDirectory(dataDirectory);

builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataDirectory, "keys")));
builder.Services.AddDbContext<DemoDbContext>(db => db.UseSqlite($"Data Source={Path.Combine(dataDirectory, "demo.db")}"));
builder.Services.AddSingleton<DemoOutbox>();
builder.Services.AddSingleton<IIdentityEmailSender>(services => services.GetRequiredService<DemoOutbox>());
builder.Services.AddOmniIdentity<DemoDbContext>(options =>
{
    // A demo key made at each start: access tokens do not survive a restart, sessions do (the browser renews its token from the
    // session cookie). A real host reads its key from a secret store.
    options.Jwt.SigningKey = demo["SigningKey"] ?? Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    options.Email.PublicBaseUrl = demo["PublicBaseUrl"] ?? "http://localhost:5280";
    options.AuthorizationMode = Enum.Parse<IdentityAuthorizationMode>(demo["AuthorizationMode"] ?? nameof(IdentityAuthorizationMode.Roles));
    options.Organizations.Enabled = demo.GetValue("Organizations", true);
    options.Permissions.Declare(DemoPermissions.Read, DemoPermissions.Write);
    options.BootstrapAdministrators.Add(demo["Administrator"] ?? "admin@demo.test");
});

var app = builder.Build();
await using (var scope = app.Services.CreateAsyncScope())
{
    await scope.ServiceProvider.GetRequiredService<DemoDbContext>().Database.EnsureCreatedAsync();
}

app.MapStaticAssets();
app.MapOmniIdentity();
DemoEndpoints.Map(app);
app.MapFallbackToFile("index.html");
await app.RunAsync();
