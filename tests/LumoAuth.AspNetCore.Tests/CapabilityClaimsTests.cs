using System.Security.Claims;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary><see cref="LumoAuthClaimsPrincipalExtensions.HasCapability"/> matches names as the server does.</summary>
public class CapabilityClaimsTests
{
    [Fact]
    public void HasCapabilityMatchesLikeTheServer()
    {
        // The bearer handler adds one claim per entry of the token's capabilities claim (stored form).
        var identity = new ClaimsIdentity("LumoAuth");
        identity.AddClaim(new Claim(LumoAuthDefaults.CapabilityClaimType, "web:search"));
        identity.AddClaim(new Claim(LumoAuthDefaults.CapabilityClaimType, "invoices:*"));
        var principal = new ClaimsPrincipal(identity);

        Assert.True(principal.HasCapability("web.search"));
        Assert.True(principal.HasCapability("invoices:approve"));
        Assert.False(principal.HasCapability("invoices"));
        Assert.False(principal.HasCapability("invoices-approve"));
        Assert.False(principal.HasCapability("payments:read"));
        Assert.False(new ClaimsPrincipal(new ClaimsIdentity()).HasCapability("web:search"));
    }
}
