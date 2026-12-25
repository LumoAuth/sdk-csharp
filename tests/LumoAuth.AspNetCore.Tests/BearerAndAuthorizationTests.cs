using LumoAuth.AspNetCore.Authentication;
using System.Net;
using LumoAuth.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

public class BearerAndAuthorizationTests : IAsyncLifetime
{
    private TestApp _app = null!;

    public Task InitializeAsync()
    {
        _app = new TestApp();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync() => await _app.DisposeAsync();

    [Fact]
    public async Task PublicEndpointsNeedNoToken()
    {
        using var response = await _app.GetAsync("/public");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(_app.Server.Requests);
    }

    [Fact]
    public async Task MissingOrInvalidTokensAre401()
    {
        using var missing = await _app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        Assert.Equal("Bearer realm=\"LumoAuth\"", missing.Headers.WwwAuthenticate.ToString());
        using var invalid = await _app.GetAsync("/me", "garbage");
        Assert.Equal(HttpStatusCode.Unauthorized, invalid.StatusCode);
        Assert.Equal("Bearer realm=\"LumoAuth\", error=\"invalid_token\"", invalid.Headers.WwwAuthenticate.ToString());
        // Another scheme in the header is not a credential of this scheme.
        using var basic = await _app.GetAsync("/me", "dXNlcjpwYXNz", scheme: "Basic");
        Assert.Equal(HttpStatusCode.Unauthorized, basic.StatusCode);
        Assert.Equal("Bearer realm=\"LumoAuth\"", basic.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task BearerTokensBecomePrincipalsWithRolesAndCapabilities()
    {
        using var user = await _app.GetAsync("/me", "user-token");
        Assert.Equal(HttpStatusCode.OK, user.StatusCode);
        Assert.Equal("u1|member||ada@acme.com|False", await user.Content.ReadAsStringAsync());
        using var agent = await _app.GetAsync("/me", "agent-token");
        Assert.Equal("agent_a1||web:search||True", await agent.Content.ReadAsStringAsync());
        // The tokens are verified with the organization's keys. LumoAuth is not asked about a token, and gets none.
        Assert.All(_app.Server.Requests, r => Assert.Contains("/.well-known/", r.Path));
        Assert.All(_app.Server.Requests, r => Assert.Null(r.Header("Authorization")));
        Assert.All(_app.Server.Requests, r => Assert.Null(r.Header("X-API-Key")));
    }

    [Fact]
    public async Task RolesWorkWithTheStandardAuthorizeAttribute()
    {
        using var admin = await _app.GetAsync("/admin", "admin-token");
        Assert.Equal(HttpStatusCode.OK, admin.StatusCode);
        using var member = await _app.GetAsync("/admin", "user-token");
        Assert.Equal(HttpStatusCode.Forbidden, member.StatusCode);
    }

    [Fact]
    public async Task LumoAuthRoleIdentifiersAlsoGiveTheRoleSlug()
    {
        // The token of a client with the JWT claim "User roles": the documented role identifiers.
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = TestApp.SigningKey.CreateJwt(new Dictionary<string, object?> { ["typ"] = "at+jwt" }, new
        {
            iss = LumoAuth.Tests.Support.TestIssuer.IssuerUrl, aud = TestApp.Audience, sub = "u2", iat = now, exp = now + 600,
            roles = new[] { "ROLE_USER", "ROLE_TENANT_ROLE_ACCOUNT-MANAGER", "ROLE_TENANT_ROLE_ADMIN" },
        });
        using var me = await _app.GetAsync("/me", token);
        Assert.Equal("u2|ROLE_USER,ROLE_TENANT_ROLE_ACCOUNT-MANAGER,account-manager,ROLE_TENANT_ROLE_ADMIN,admin|||False", await me.Content.ReadAsStringAsync());
        // [Authorize(Roles = "admin")] matches the role whose slug is admin.
        using var admin = await _app.GetAsync("/admin", token);
        Assert.Equal(HttpStatusCode.OK, admin.StatusCode);
        Assert.Equal(new[] { "ROLE_TENANT_ROLE_EDITOR", "editor" }, LumoAuthRoles.ClaimValues("ROLE_TENANT_ROLE_EDITOR"));
        Assert.Equal(new[] { "ROLE_USER" }, LumoAuthRoles.ClaimValues("ROLE_USER"));
        Assert.Equal(new[] { "editor" }, LumoAuthRoles.ClaimValues("editor"));
        Assert.Equal(new[] { "ROLE_TENANT_ROLE_" }, LumoAuthRoles.ClaimValues("ROLE_TENANT_ROLE_"));
        Assert.Empty(LumoAuthRoles.ClaimValues(" "));
    }

    [Fact]
    public async Task RequirePermissionChecksLiveUnderTheCallersToken()
    {
        using var allowed = await _app.GetAsync("/edit", "user-token");
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        var check = _app.Server.Requests.Single(r => r.Path == "/api/v1/authz/check");
        Assert.Equal("Bearer " + _app.Token("user-token"), check.Header("Authorization"));
        Assert.Null(check.Header("X-API-Key"));
        Assert.Equal("document.edit", check.Json().GetProperty("permission").GetString());
        Assert.False(check.Json().TryGetProperty("user_id", out _));

        using var denied = await _app.GetAsync("/edit", "admin-token");
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        using var anonymous = await _app.GetAsync("/edit");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
    }

    [Fact]
    public async Task AnyModeAndNamedPolicies()
    {
        using var either = await _app.GetAsync("/either", "user-token");
        Assert.Equal(HttpStatusCode.OK, either.StatusCode);
        Assert.Equal("/api/v1/authz/check-any", _app.Server.Last.Path);
        using var publish = await _app.GetAsync("/publish", "user-token");
        Assert.Equal(HttpStatusCode.Forbidden, publish.StatusCode);
    }

    [Fact]
    public async Task RelationAndAbacTemplatesAreFilledFromTheRoute()
    {
        using var viewer = await _app.GetAsync("/documents/42", "user-token");
        Assert.Equal(HttpStatusCode.OK, viewer.StatusCode);
        Assert.Equal("doc 42", await viewer.Content.ReadAsStringAsync());
        var relation = _app.Server.Requests.Single(r => r.Path == "/api/v1/authz/zanzibar/check").Json();
        Assert.Equal("document:42", relation.GetProperty("object").GetString());
        Assert.Equal("viewer", relation.GetProperty("relation").GetString());
        Assert.Equal("user:u1", relation.GetProperty("subject").GetString());
        using var other = await _app.GetAsync("/documents/43", "user-token");
        Assert.Equal(HttpStatusCode.Forbidden, other.StatusCode);

        using var abac = await _app.GetAsync("/abac/7", "user-token");
        Assert.Equal(HttpStatusCode.OK, abac.StatusCode);
        using var abacDenied = await _app.GetAsync("/abac/8", "user-token");
        Assert.Equal(HttpStatusCode.Forbidden, abacDenied.StatusCode);
    }

    [Fact]
    public async Task ILumoAuthorizationRunsAsTheCaller()
    {
        using var owner = await _app.GetAsync("/authz/42", "user-token");
        Assert.Equal(HttpStatusCode.OK, owner.StatusCode);
        var check = _app.Server.Requests.Single(r => r.Path == "/api/v1/authz/zanzibar/check");
        Assert.Equal("owner", check.Json().GetProperty("relation").GetString());
        Assert.Equal("Bearer " + _app.Token("user-token"), check.Header("Authorization"));
        using var principal = await _app.GetAsync("/principal", "user-token");
        Assert.Equal("u1|", await principal.Content.ReadAsStringAsync());
    }

    [Fact]
    public void ApiKeyChecksNameTheTokenSubject()
    {
        var user = LumoAuthorization.SubjectOptions("0192f3a4-0000-7000-8000-000000000001");
        Assert.Equal("0192f3a4-0000-7000-8000-000000000001", user.UserId);
        Assert.Null(user.AgentId);
        var agent = LumoAuthorization.SubjectOptions("agent_agt_c8ed16883d441af8");
        Assert.Equal("agt_c8ed16883d441af8", agent.AgentId);
        Assert.Null(agent.UserId);
    }

    [Fact]
    public async Task ALumoAuthOutageIsA503AndNeverAPass()
    {
        // The caller did nothing wrong, so the answer is not the 403 of a denial (see UpstreamFailureVectorTests).
        _app.Server.On("/api/v1/authz/check", FakeServer_Reply500());
        using var response = await _app.GetAsync("/edit", "user-token");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("{\"error\":\"temporarily_unavailable\"}", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task AnAnswerOfAnotherTypeIsNotPermission()
    {
        _app.Server.On("/api/v1/authz/check", LumoAuth.Tests.Support.FakeServer.Reply.Json(200, "{\"allowed\":\"true\"}"));
        using var text = await _app.GetAsync("/edit", "user-token");
        Assert.Equal(HttpStatusCode.Forbidden, text.StatusCode);
        // An answer that cannot be read at all is LumoAuth's fault or the network's: 502.
        _app.Server.On("/api/v1/authz/check", LumoAuth.Tests.Support.FakeServer.Reply.Json(200, "[]"));
        using var list = await _app.GetAsync("/edit", "user-token");
        Assert.Equal(HttpStatusCode.BadGateway, list.StatusCode);
        _app.Server.On("/api/v1/authz/check", _ => throw new HttpRequestException("connection refused"));
        using var down = await _app.GetAsync("/edit", "user-token");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, down.StatusCode);
    }

    [Fact]
    public async Task ATokenThatCannotBeCheckedIsA503WithoutDetails()
    {
        _app.Server.On("/orgs/acme/api/v1/.well-known/jwks.json", FakeServer_Reply500());
        using var response = await _app.GetAsync("/me", "user-token");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.Equal("{\"error\":\"temporarily_unavailable\"}", await response.Content.ReadAsStringAsync());
        using var home = await _app.GetAsync("/public", "user-token");
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
    }

    [Fact]
    public async Task PermissionsThatCannotBeListedAreA503()
    {
        await using var app = new TestApp(bearer: false, configure: b =>
            b.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer(o => o.PermissionsAsClaims = true));
        app.Server.On("/api/v1/authz/permissions", FakeServer_Reply500());
        using var response = await app.GetAsync("/me", "user-token");
        Assert.Contains(app.Server.Requests, r => r.Path == "/api/v1/authz/permissions");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    private static LumoAuth.Tests.Support.FakeServer.Reply FakeServer_Reply500() => LumoAuth.Tests.Support.FakeServer.Reply.Json(500, new { error = "boom" });

    [Fact]
    public async Task HealthCheckReportsTheInstance()
    {
        using var response = await _app.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync());
        Assert.Equal("/orgs/acme/api/v1/.well-known/openid-configuration", _app.Server.Only.Path);
        _app.Server.On("/orgs/acme/api/v1/.well-known/openid-configuration", LumoAuth.Tests.Support.FakeServer.Reply.Json(503, new { error = "maintenance" }));
        using var down = await _app.GetAsync("/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, down.StatusCode);
    }
}
