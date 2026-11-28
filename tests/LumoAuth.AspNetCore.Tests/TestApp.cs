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
        Server.On("/orgs/acme/api/v1/oauth/userinfo", request => request.Header("Authorization") switch
        {
            "Bearer admin-token" => Reply.Json(new { sub = "u-admin", email = "admin@acme.com", roles = new[] { "admin" } }),
            "Bearer user-token" => Reply.Json(new { sub = "u1", email = "ada@acme.com", roles = new[] { "member" } }),
            "Bearer agent-token" => Reply.Json(new { sub = "agent:1", agent_id = "a1", capabilities = new[] { "web:search" } }),
            _ => Reply.Json(401, new { error = "invalid_token" }),
        });
        Server.On("/api/v1/authz/check", request =>
        {
            var body = request.Json();
            var permission = body.GetProperty("permission").GetString();
            var allowed = permission == "document.edit" && request.Header("Authorization") == "Bearer user-token";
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
        Server.On("/orgs/acme/api/v1/.well-known/jwks.json", Reply.Json(new { keys = Array.Empty<object>() }));
    }

    public Task<HttpResponseMessage> GetAsync(string path, string? token = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
        {
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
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
