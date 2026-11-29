using System.Net;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using OmniEurope.Identity.Blazor.Pages;
using OmniEurope.Identity.Contracts;

namespace OmniEurope.Identity.Blazor.Tests;

public sealed class ConfirmEmailPageErrorTests : BunitContext
{
    [Fact]
    public void A_refused_token_shows_its_reason_without_the_password_reset_hint_and_keeps_the_form()
    {
        var confirmed = PageServer.Pending();
        PageServer.Use(this, (_, route) => route == IdentityRoutes.ConfirmEmail ? confirmed.Task : null);
        Services.GetRequiredService<NavigationManager>().NavigateTo("/account/confirm-email?token=used-token");
        var page = Render<ConfirmEmail>();

        page.Find("#oe-identity-password").Change("correct horse battery");
        page.Find("form").Submit();

        page.WaitForAssertion(() => Assert.True(page.Find("button").HasAttribute("disabled")));
        confirmed.SetResult(FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken));

        page.WaitForAssertion(() => Assert.Equal("This link is wrong, already used or expired.", page.Find("[role=alert]").TextContent));
        Assert.Empty(page.FindAll($"a[href='{IdentityPagePaths.ForgotPassword}']"));
        Assert.NotNull(page.Find("form"));
        Assert.Equal(string.Empty, page.Find("#oe-identity-password").GetAttribute("value") ?? string.Empty);
        Assert.False(page.Find("button").HasAttribute("disabled"));
    }
}
