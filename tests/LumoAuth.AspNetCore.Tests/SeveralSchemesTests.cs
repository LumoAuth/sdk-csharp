using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// An application with a cookie sign-in for its pages and bearer tokens for its API: each check runs with the token of
/// the scheme that signed the request in, and never with another one that came along.
/// </summary>
public class SeveralSchemesTests
{
    private const string CheckPath = "/api/v1/authz/check";

    private static TestApp WebAndApi(Action<WebApplicationBuilder>? more = null)
    {
        var server = new LumoAuth.Tests.Support.FakeServer();
        return new TestApp(
            new() { ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:ClientSecret"] = "web-secret" },
            builder =>
            {
                builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc =>
                {
                    oidc.RequireHttpsMetadata = false;
                    oidc.BackchannelHttpHandler = server;
                });
                builder.Services.AddAuthentication().AddLumoAuthBearer();
                more?.Invoke(builder);
            },
            bearer: false,
            server: server,
            endpoints: app =>
            {
                // A browser session of the administrator, whose saved token may not edit documents.
                app.MapGet("/test-sign-in", (HttpContext context) =>
                {
                    var properties = new AuthenticationProperties();
                    properties.StoreTokens(new[] { new AuthenticationToken { Name = "access_token", Value = "admin-token" } });
                    return context.SignInAsync(LumoAuthDefaults.CookieScheme,
                        new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", "u-admin") }, "test", "sub", "roles")), properties);
                });
                app.MapGet("/api/edit", () => "edited").RequireAuthorization(Schemes(LumoAuthDefaults.BearerScheme)).RequirePermission("document.edit");
                app.MapGet("/api/who", async (ILumoAuthorization authz) => (await authz.GetPrincipalAsync()).Name + "|" + await authz.CanAsync("document.edit"))
                    .RequireAuthorization(Schemes(LumoAuthDefaults.CookieScheme + "," + LumoAuthDefaults.BearerScheme));
                app.MapGet("/api/abac/{id}", (string id) => id).RequireAuthorization(Schemes(LumoAuthDefaults.BearerScheme)).RequireAbac("document", "read", "{id}");
            });
    }

    private static AuthorizeAttribute Schemes(string schemes) => new() { AuthenticationSchemes = schemes };

    private static async Task<string> SignInAsync(TestApp app)
    {
        using var response = await app.GetAsync("/test-sign-in");
        return response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    }

    private static Task<HttpResponseMessage> SendAsync(TestApp app, string path, string? token, string? cookie)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", app.Token(token));
        }
        if (cookie is not null)
        {
            request.Headers.Add("Cookie", cookie);
        }
        return app.Client.SendAsync(request);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ABearerCallIsCheckedWithItsOwnToken(bool withCookie)
    {
        await using var app = WebAndApi();
        var cookie = withCookie ? await SignInAsync(app) : null;
        using var response = await SendAsync(app, "/api/edit", "user-token", cookie);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var check = app.Server.Requests.Single(r => r.Path == CheckPath);
        Assert.Equal("Bearer " + app.Token("user-token"), check.Header("Authorization"));
        Assert.Null(check.Header("X-API-Key"));

        using var abac = await SendAsync(app, "/api/abac/7", "user-token", cookie);
        Assert.Equal(HttpStatusCode.OK, abac.StatusCode);
        Assert.Equal("Bearer " + app.Token("user-token"), app.Server.Last.Header("Authorization"));
    }

    [Fact]
    public async Task ACookieSessionIsCheckedWithItsTokenAndNotWithTheHeader()
    {
        await using var app = WebAndApi();
        var cookie = await SignInAsync(app);
        // /edit uses the default scheme (the cookie): nobody verified the header, so it does not count.
        using var response = await SendAsync(app, "/edit", "user-token", cookie);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode); // the cookie scheme's access-denied page
        Assert.Contains("AccessDenied", response.Headers.Location!.ToString());
        Assert.Equal("Bearer admin-token", app.Server.Requests.Single(r => r.Path == CheckPath).Header("Authorization"));
    }

    [Theory]
    [InlineData("user-token", false, "u1|True")]
    [InlineData(null, true, "u-admin|False")]
    public async Task APolicyWithBothSchemesUsesTheOneThatSignedIn(string? token, bool withCookie, string expected)
    {
        await using var app = WebAndApi();
        var authorization = token is null ? "Bearer admin-token" : "Bearer " + app.Token(token);
        using var response = await SendAsync(app, "/api/who", token, withCookie ? await SignInAsync(app) : null);
        Assert.Equal(expected, await response.Content.ReadAsStringAsync());
        Assert.Equal(authorization, app.Server.Requests.Single(r => r.Path == CheckPath).Header("Authorization"));
    }

    [Fact]
    public async Task TwoPeopleOnOneRequestAreNeverMixed()
    {
        await using var app = WebAndApi();
        using var response = await SendAsync(app, "/api/who", "user-token", await SignInAsync(app));
        var who = (await response.Content.ReadAsStringAsync()).Split('|');
        // ASP.NET Core merges both principals; whichever subject it puts first, the token is that person's.
        var expected = who[0] == "u1" ? "Bearer " + app.Token("user-token") : "Bearer admin-token";
        Assert.Equal(expected, app.Server.Requests.Single(r => r.Path == CheckPath).Header("Authorization"));
        Assert.Equal(who[0] == "u1" ? "True" : "False", who[1]);
    }

    [Fact]
    public async Task ASchemeThatForwardsToTheBearerSchemeWorks()
    {
        await using var app = WebAndApi(builder => builder.Services
            .AddAuthentication(o => { o.DefaultScheme = "smart"; o.DefaultAuthenticateScheme = "smart"; })
            .AddPolicyScheme("smart", null, o => o.ForwardDefaultSelector = context =>
                context.Request.Headers.Authorization.Count > 0 ? LumoAuthDefaults.BearerScheme : LumoAuthDefaults.CookieScheme));
        using var response = await SendAsync(app, "/edit", "user-token", await SignInAsync(app));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Bearer " + app.Token("user-token"), app.Server.Requests.Single(r => r.Path == CheckPath).Header("Authorization"));
    }
}
