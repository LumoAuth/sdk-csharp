using System.Security.Claims;
using LumoAuth.AspNetCore;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>A minimal API app wired to a <see cref="FakeServer"/>, exercising every integration point.</summary>
public sealed class TestApp : IAsyncDisposable
{
    /// <summary>The resource identifier of the test API: the audience that its bearer scheme requires.</summary>
    public const string Audience = "https://api.acme.test";

    /// <summary>The organization's signing key in every test application.</summary>
    public static readonly LumoAuth.Jose.JwtSigningKey SigningKey = LumoAuth.Jose.JwtSigningKey.Generate("ES256", "key-1");

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string Name, string Issuer), string> Tokens = new();

    /// <summary>
    /// A signed access token for one of the test callers (<c>user-token</c>, <c>admin-token</c>, <c>agent-token</c>). Its
    /// audience is this API and the organization's issuer, so LumoAuth's own API accepts it too. Another name is
    /// returned unchanged: an opaque token, which the bearer scheme refuses.
    /// </summary>
    public static string Jwt(string name, string issuer = TestIssuer.IssuerUrl) => Tokens.GetOrAdd((name, issuer), key =>
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = key.Issuer, ["aud"] = new[] { Audience, key.Issuer }, ["iat"] = now, ["exp"] = now + 3600, ["client_id"] = "client_abc",
        };
        switch (key.Name)
        {
            case "user-token":
                claims["sub"] = "u1"; claims["email"] = "ada@acme.com"; claims["roles"] = new[] { "member" }; claims["scope"] = "orders:read abac:read";
                break;
            case "admin-token":
                claims["sub"] = "u-admin"; claims["email"] = "admin@acme.com"; claims["roles"] = new[] { "admin" }; claims["scope"] = "orders:read";
                break;
            case "agent-token":
                claims["sub"] = "agent_a1"; claims["is_agent"] = true; claims["capabilities"] = new[] { "web:search" }; claims["scope"] = "agent:act";
                break;
            default:
                return key.Name;
        }
        return SigningKey.CreateJwt(new Dictionary<string, object?> { ["typ"] = "at+jwt" }, claims);
    });

    /// <summary>The token of a test caller for this application's issuer.</summary>
    public string Token(string name) => Jwt(name, App.Services.GetRequiredService<LumoAuthClient>().Issuer);

    public FakeServer Server { get; }

    public WebApplication App { get; }

    public HttpClient Client { get; }

    public TestApp(Dictionary<string, string?>? extraConfig = null, Action<WebApplicationBuilder>? configure = null, bool bearer = true, FakeServer? server = null, Action<WebApplication>? endpoints = null)
    {
        Server = server ?? new FakeServer();
        StubServer();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        var config = new Dictionary<string, string?>
        {
            ["LumoAuth:BaseUrl"] = Url,
            ["LumoAuth:OrgId"] = "acme",
            ["LumoAuth:ApiKey"] = "test-key",
            ["LumoAuth:Audience"] = Audience,
        };
        foreach (var (k, v) in extraConfig ?? new()) { config[k] = v; }
        builder.Configuration.AddInMemoryCollection(config);
        builder.Services.AddLumoAuth(builder.Configuration);
        builder.Services.AddHttpClient(LumoAuthDefaults.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => Server);
        if (bearer)
        {
            builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();
        }
        builder.Services.AddAuthorization(o => o.AddLumoAuthPermissionPolicy("CanPublish", RequirementMode.Any, "document.publish", "document.admin"));
        builder.Services.AddHealthChecks().AddLumoAuth();
        configure?.Invoke(builder);
        App = builder.Build();
        App.UseAuthentication();
        App.UseAuthorization();
        App.MapGet("/public", () => "home");
        App.MapGet("/me", (ClaimsPrincipal user) => $"{user.Identity!.Name}|{string.Join(",", user.FindAll(LumoAuthDefaults.RoleClaimType).Select(c => c.Value))}|{string.Join(",", user.GetCapabilities())}|{user.FindFirst(ClaimTypes.Email)?.Value}|{user.IsLumoAgent()}").RequireAuthorization();
        App.MapGet("/admin", () => "admin").RequireAuthorization(new AuthorizeAttribute { Roles = "admin" });
        App.MapGet("/edit", () => "edited").RequirePermission("document.edit");
        App.MapGet("/publish", () => "published").RequireAuthorization("CanPublish");
        App.MapGet("/either", () => "either").RequirePermission(RequirementMode.Any, "document.edit", "document.admin");
        App.MapGet("/documents/{id}", (string id) => "doc " + id).RequireRelation("viewer", "document:{id}");
        App.MapGet("/abac/{id}", (string id) => "abac " + id).RequireAbac("document", "read", "{id}");
        App.MapGet("/authz/{id}", async (string id, ILumoAuthorization authz) => await authz.IsOwnerAsync("document:" + id) ? Results.Ok("owner") : Results.Forbid()).RequireAuthorization();
        App.MapGet("/authz-abac/{id}", async (string id, ILumoAuthorization authz) => await authz.AbacAsync("document", "read", id) ? Results.Ok("abac") : Results.Forbid()).RequireAuthorization();
        App.MapGet("/principal", async (ILumoAuthorization authz) => { var p = await authz.GetPrincipalAsync(); return $"{p.Name}|{p.Options.UserId}"; }).RequireAuthorization();
        App.MapHealthChecks("/health");
        endpoints?.Invoke(App);
        App.StartAsync().GetAwaiter().GetResult();
        Client = App.GetTestClient();
    }

    private void StubServer()
    {
        Server.On("/orgs/acme/api/v1/oauth/userinfo", request =>
        {
            var authorization = request.Header("Authorization");
            if (authorization == "Bearer " + Jwt("admin-token"))
            {
                return Reply.Json(new { sub = "u-admin", email = "admin@acme.com", roles = new[] { "admin" }, name = "Admin" });
            }
            if (authorization == "Bearer " + Jwt("user-token"))
            {
                return Reply.Json(new { sub = "u1", email = "ada@acme.com", roles = new[] { "member", "ROLE_TENANT_ROLE_EDITOR" }, name = "Ada" });
            }
            return Reply.Json(401, new { error = "invalid_token" });
        });
        Server.On("/api/v1/authz/check", request =>
        {
            var body = request.Json();
            var permission = body.GetProperty("permission").GetString();
            var asUser = request.Header("Authorization") == "Bearer " + Jwt("user-token");
            var forUser = request.Header("X-API-Key") == "test-key" && body.TryGetProperty("subject", out var subject) && subject.GetProperty("id").GetString() == "u1";
            var allowed = permission == "document.edit" && (asUser || forUser);
            return Reply.Json(new { allowed, permission });
        });
        Server.On("/api/v1/authz/check-any", request => Reply.Json(new { allowed = request.Json().GetProperty("permissions").EnumerateArray().Any(p => p.GetString() == "document.edit") }));
        Server.On("/api/v1/authz/zanzibar/check", request =>
        {
            var body = request.Json();
            return Reply.Json(new { allowed = body.GetProperty("object").GetString() == "document:42" && body.GetProperty("subject").GetString() == "user:u1" });
        });
        Server.On("/orgs/acme/api/v1/abac/check", request => Reply.Json(new { allowed = request.Json().GetProperty("resourceId").GetString() == "7" }));
        Server.On("/orgs/acme/api/v1/.well-known/openid-configuration", Reply.Json(new
        {
            issuer = Url + "/orgs/acme/api/v1",
            authorization_endpoint = Url + "/orgs/acme/api/v1/oauth/authorize",
            token_endpoint = Url + "/orgs/acme/api/v1/oauth/token",
            userinfo_endpoint = Url + "/orgs/acme/api/v1/oauth/userinfo",
            jwks_uri = Url + "/orgs/acme/api/v1/.well-known/jwks.json",
            end_session_endpoint = Url + "/orgs/acme/api/v1/oauth/logout",
            response_types_supported = new[] { "code" },
            subject_types_supported = new[] { "public" },
            id_token_signing_alg_values_supported = new[] { "RS256" },
            code_challenge_methods_supported = new[] { "S256" },
        }));
        Server.On("/orgs/acme/api/v1/.well-known/jwks.json", Reply.Json(new { keys = new[] { SigningKey.PublicJwk } }));
        Server.On("/api/v1/.well-known/jwks.json", Reply.Json(new { keys = new[] { SigningKey.PublicJwk } }));
    }

    /// <summary>A GET request. <paramref name="token"/> is the name of a test caller (see <see cref="Jwt"/>) or a raw token.</summary>
    public Task<HttpResponseMessage> GetAsync(string path, string? token = null, string scheme = "Bearer", string? dpop = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", scheme + " " + Token(token));
        }
        if (dpop is not null)
        {
            request.Headers.TryAddWithoutValidation("DPoP", dpop);
        }
        return Client.SendAsync(request);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await App.StopAsync();
        await App.DisposeAsync();
    }
}
