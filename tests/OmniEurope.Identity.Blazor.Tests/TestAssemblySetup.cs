using System.Runtime.CompilerServices;

namespace OmniEurope.Identity.Blazor.Tests;

internal static class TestAssemblySetup
{
    // The tests run the WebAssembly client in a test process, not in a browser.
    [ModuleInitializer]
    internal static void AllowTheClientOutsideTheBrowser() => IdentityClientPlatform.AllowOutsideBrowserForTests = true;
}
