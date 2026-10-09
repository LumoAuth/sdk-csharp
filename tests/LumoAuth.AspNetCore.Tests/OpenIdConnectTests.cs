using System.Net;
using LumoAuth.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

public class OpenIdConnectTests
{
    [Fact]
    public async Task BrowsersAreSentToLumoAuthWithPkce()
    {
        var server = new LumoAuth.Tests.Support.FakeServer();
        await using var app = new TestApp(
            new() { ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:ClientSecret"] = "web-secret" },
            builder => builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc =>
            {
                oidc.RequireHttpsMetadata = false;
                oidc.BackchannelHttpHandler = server;   // discovery, token and userinfo calls hit the fake server
            }),
            bearer: false,
            server: server);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.ToString();
        Assert.StartsWith(LumoAuth.Tests.Support.FakeServer.Url + "/orgs/acme/api/v1/oauth/authorize?", location);
        Assert.Contains("client_id=web-client", location);
        Assert.Contains("response_type=code", location);
        Assert.Contains("code_challenge_method=S256", location);
        Assert.Contains("scope=openid profile email", Uri.UnescapeDataString(location).Replace('+', ' '));
        Assert.Contains("redirect_uri=http%3A%2F%2Flocalhost%2Fsignin-lumoauth", location);
        Assert.Contains(app.Server.Requests, r => r.Path == "/orgs/acme/api/v1/.well-known/openid-configuration");
        using var home = await app.GetAsync("/public");
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
    }

    [Fact]
    public void IssuerAndValidation()
    {
        Assert.Equal("https://app.lumoauth.dev/orgs/acme-corp/api/v1", LumoAuthOpenIdConnectExtensions.Issuer(new LumoAuthOptions { OrgId = "acme-corp" }));
        Assert.Equal("https://eu.lumo/orgs/a%20b/api/v1", LumoAuthOpenIdConnectExtensions.Issuer(new LumoAuthOptions { BaseUrl = "https://eu.lumo/", OrgId = "a b" }));
        Assert.Throws<Errors.LumoAuthConfigException>(() => LumoAuthOpenIdConnectExtensions.Issuer(new LumoAuthOptions { OrgId = null, BaseUrl = "https://x" }));
        var options = new Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions();
        Assert.Throws<Errors.LumoAuthConfigException>(() => LumoAuthOpenIdConnectExtensions.Configure(options, new LumoAuthOptions { OrgId = "acme" }, new LumoAuthLoginOptions()));
        LumoAuthOpenIdConnectExtensions.Configure(options, new LumoAuthOptions { OrgId = "acme", BaseUrl = "https://lumo" }, new LumoAuthLoginOptions { ClientId = "c", Scopes = new List<string> { "openid", "offline_access" } });
        Assert.Equal("https://lumo/orgs/acme/api/v1/.well-known/openid-configuration", options.MetadataAddress);
        Assert.True(options.UsePkce);
        Assert.Null(options.ClientSecret);
        Assert.Equal(new[] { "openid", "offline_access" }, options.Scope);
        Assert.Equal("sub", options.TokenValidationParameters.NameClaimType);
    }
}
