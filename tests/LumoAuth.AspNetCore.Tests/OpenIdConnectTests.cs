using System.Net;
using LumoAuth.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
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
    public async Task TheStateStaysWithinTheLimitOfLumoAuthAndWorksOnce()
    {
        // LumoAuth refuses a state longer than 255 characters. ASP.NET Core's default state carries the
        // encrypted sign-in data (return address, PKCE verifier, correlation ID): about 400 characters.
        var server = new LumoAuth.Tests.Support.FakeServer();
        await using var app = new TestApp(
            new() { ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:ClientSecret"] = "web-secret" },
            builder => builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc =>
            {
                oidc.RequireHttpsMetadata = false;
                oidc.BackchannelHttpHandler = server;
            }),
            bearer: false,
            server: server);
        using var response = await app.GetAsync("/me?tab=a%20very%20long%20return%20address%20" + new string('x', 300));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var state = QueryValue(response.Headers.Location!, "state");
        Assert.NotNull(state);
        Assert.InRange(state!.Length, 1, 255);

        // The sign-in data stays on the server and comes back once for the key.
        var format = app.App.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(LumoAuthDefaults.OpenIdConnectScheme).StateDataFormat;
        var properties = format.Unprotect(state);
        Assert.NotNull(properties);
        Assert.StartsWith("/me?tab=", properties!.RedirectUri);
        Assert.True(properties.Items.ContainsKey("code_verifier"));
        Assert.True(properties.Items.ContainsKey(".xsrf"));
        Assert.Null(format.Unprotect(state));
        Assert.Null(format.Unprotect(null));
        Assert.Null(format.Unprotect("not-a-key"));
        Assert.Null(format.Unprotect(new string('a', 32)));
    }

    [Fact]
    public async Task AStateFormatOfTheAppWins()
    {
        var server = new LumoAuth.Tests.Support.FakeServer();
        var own = new FixedStateFormat();
        await using var app = new TestApp(
            new() { ["LumoAuth:Login:ClientId"] = "web-client" },
            builder => builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc =>
            {
                oidc.RequireHttpsMetadata = false;
                oidc.BackchannelHttpHandler = server;
                oidc.StateDataFormat = own;
            }),
            bearer: false,
            server: server);
        using var response = await app.GetAsync("/me");
        Assert.Equal("own-state", QueryValue(response.Headers.Location!, "state"));
    }

    [Theory]
    [InlineData("/logout")]           // the default sign-out scheme, as in the docs quickstart
    [InlineData("/logout-oidc")]      // the OpenID Connect scheme by name
    public async Task SignOutEndsTheCookieSessionAndTheLumoAuthSession(string path)
    {
        var server = new LumoAuth.Tests.Support.FakeServer();
        await using var app = new TestApp(
            new() { ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:ClientSecret"] = "web-secret" },
            builder => builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc =>
            {
                oidc.RequireHttpsMetadata = false;
                oidc.BackchannelHttpHandler = server;
            }),
            bearer: false,
            server: server,
            endpoints: app =>
            {
                app.MapGet("/test-sign-in", (HttpContext context) => context.SignInAsync(LumoAuthDefaults.CookieScheme,
                    new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
                        new[] { new System.Security.Claims.Claim("sub", "u1") }, "test", "sub", "roles"))));
                app.MapGet("/logout", (HttpContext context) => context.SignOutAsync());
                app.MapGet("/logout-oidc", (HttpContext context) => context.SignOutAsync(LumoAuthDefaults.OpenIdConnectScheme));
            });
        using var signIn = await app.GetAsync("/test-sign-in");
        var cookie = signIn.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(".AspNetCore.LumoAuthCookie=", StringComparison.Ordinal));
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", cookie.Split(';')[0]);
        using var signOut = await app.Client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        Assert.StartsWith(LumoAuth.Tests.Support.FakeServer.Url + "/orgs/acme/api/v1/oauth/logout?", signOut.Headers.Location!.ToString());
        Assert.InRange(QueryValue(signOut.Headers.Location!, "state")!.Length, 1, 255);
        // The app's own session cookie is removed in the same answer.
        Assert.Contains(signOut.Headers.GetValues("Set-Cookie"), c => c.StartsWith(".AspNetCore.LumoAuthCookie=;", StringComparison.Ordinal)
            && c.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase));
    }

    private static string? QueryValue(Uri location, string name)
    {
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query);
        return query.TryGetValue(name, out var value) ? value.ToString() : null;
    }

    private sealed class FixedStateFormat : ISecureDataFormat<AuthenticationProperties>
    {
        public string Protect(AuthenticationProperties data) => "own-state";

        public string Protect(AuthenticationProperties data, string? purpose) => "own-state";

        public AuthenticationProperties? Unprotect(string? protectedText) => null;

        public AuthenticationProperties? Unprotect(string? protectedText, string? purpose) => null;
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
