using System.Net;
using System.Text.RegularExpressions;
using LumoAuth.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>The sign-out rule for app routes (logout CSRF): <c>MapLumoAuthSignOut()</c>.</summary>
public sealed class SignOutEndpointTests : IAsyncDisposable
{
    private readonly TestApp _app;
    private readonly string _session;

    public SignOutEndpointTests()
    {
        var server = new LumoAuth.Tests.Support.FakeServer();
        _app = new TestApp(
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
                    new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(new[] { new System.Security.Claims.Claim("sub", "u1") }, "test", "sub", "roles"))));
                app.MapLumoAuthSignOut();
                app.MapLumoAuthSignOut("/logout-partner", o => o.AllowedOrigins.Add("https://portal.partner.example"));
            });
        using var signIn = _app.GetAsync("/test-sign-in").GetAwaiter().GetResult();
        _session = signIn.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(".AspNetCore.LumoAuthCookie=", StringComparison.Ordinal)).Split(';')[0];
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private Task<HttpResponseMessage> Send(HttpMethod method, string path, string? site, string? origin = null, string? cookies = null, HttpContent? body = null)
    {
        var request = new HttpRequestMessage(method, path) { Content = body };
        request.Headers.Add("Cookie", _session + (cookies is null ? "" : "; " + cookies));
        if (site is not null)
        {
            request.Headers.Add("Sec-Fetch-Site", site);
        }
        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }
        return _app.Client.SendAsync(request);
    }

    private static bool EndsTheSession(HttpResponseMessage response)
        => response.StatusCode == HttpStatusCode.Redirect
           && response.Headers.Location!.ToString().StartsWith(LumoAuth.Tests.Support.FakeServer.Url + "/orgs/acme/api/v1/oauth/logout?", StringComparison.Ordinal)
           && response.Headers.GetValues("Set-Cookie").Any(c => c.StartsWith(".AspNetCore.LumoAuthCookie=;", StringComparison.Ordinal));

    [Theory]
    [InlineData("same-origin")]
    [InlineData("none")]
    public async Task ASameOriginGetSignsOutAtOnce(string site)
    {
        using var response = await Send(HttpMethod.Get, "/logout", site);
        Assert.True(EndsTheSession(response));
    }

    [Theory]
    [InlineData("cross-site")]
    [InlineData("same-site")]
    [InlineData(null)]
    public async Task ACrossSiteGetOnlyAsksAndThePageSignsOut(string? site)
    {
        using var page = await Send(HttpMethod.Get, "/logout", site);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Null(page.Headers.Location);
        Assert.Equal("no-store", page.Headers.CacheControl!.ToString());
        Assert.Contains("DENY", page.Headers.GetValues("X-Frame-Options"));
        // A form-action directive would block the redirect to LumoAuth's end-session endpoint after the POST.
        Assert.DoesNotContain("form-action", page.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        // With no-referrer the page's own POST would carry "Origin: null".
        Assert.Equal("same-origin", page.Headers.GetValues("Referrer-Policy").Single());
        Assert.DoesNotContain(page.Headers.TryGetValues("Set-Cookie", out var set) ? set : Array.Empty<string>(), c => c.StartsWith(".AspNetCore.LumoAuthCookie=", StringComparison.Ordinal));
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("<form method=\"post\" action=\"/logout\">", html, StringComparison.Ordinal);

        // The button posts the antiforgery token of the page (with its cookie): that signs out.
        var field = Regex.Match(html, "name=\"([^\"]+)\" value=\"([^\"]+)\"");
        var antiforgeryCookie = page.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]).Single(c => c.StartsWith(".AspNetCore.Antiforgery.", StringComparison.Ordinal));
        using var posted = await Send(HttpMethod.Post, "/logout", "same-origin", "http://localhost", antiforgeryCookie,
            new FormUrlEncodedContent(new Dictionary<string, string> { [field.Groups[1].Value] = System.Net.WebUtility.HtmlDecode(field.Groups[2].Value) }));
        Assert.True(EndsTheSession(posted));
    }

    [Fact]
    public async Task ACrossSitePostIsRefused()
    {
        using var forged = await Send(HttpMethod.Post, "/logout", "cross-site", "https://evil.example", body: new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.Forbidden, forged.StatusCode);
        Assert.DoesNotContain(forged.Headers.TryGetValues("Set-Cookie", out var set) ? set : Array.Empty<string>(), c => c.StartsWith(".AspNetCore.LumoAuthCookie=", StringComparison.Ordinal));
        // Even a same-origin POST needs the token: ASP.NET Core's antiforgery is the protection here.
        using var noToken = await Send(HttpMethod.Post, "/logout", "same-origin", "http://localhost", body: new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.Forbidden, noToken.StatusCode);
    }

    [Fact]
    public async Task AnAllowedOriginMayPostWithoutAToken()
    {
        using var partner = await Send(HttpMethod.Post, "/logout-partner", "cross-site", "https://portal.partner.example", body: new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.True(EndsTheSession(partner));
        using var other = await Send(HttpMethod.Post, "/logout-partner", "cross-site", "https://evil.example", body: new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.Forbidden, other.StatusCode);
        // "Origin: null" is no origin, even next to an allowed list; without the token it is refused.
        using var opaque = await Send(HttpMethod.Post, "/logout-partner", "same-origin", "null", body: new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.Forbidden, opaque.StatusCode);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("*")]
    [InlineData("https://portal.example.com/path")]
    [InlineData("javascript://portal.example.com")]
    public void AnAllowedOriginMustBeAnOrigin(string value)
    {
        var builder = Microsoft.AspNetCore.Builder.WebApplication.CreateBuilder();
        builder.Services.AddRouting();
        using var app = builder.Build();
        Assert.Throws<ArgumentException>(() => app.MapLumoAuthSignOut("/logout", o => o.AllowedOrigins.Add(value)));
    }
}
