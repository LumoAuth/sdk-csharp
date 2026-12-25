using System.Text.Json;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// <c>vectors/permission-cache.json</c>: the .NET SDK keeps no answer of a permission, relationship, attribute or Ask
/// check. Two equal checks are two requests, so a permission that was taken away counts at the next check.
/// </summary>
public class PermissionCacheVectorTests
{
    private const string CheckPath = "/api/v1/authz/check";

    private static readonly Reply Yes = Reply.Json(new { allowed = true });
    private static readonly Reply No = Reply.Json(new { allowed = false });

    [SkippableFact]
    public void TheNetSdkOffersNoCache()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = ContractFiles.Load("vectors/permission-cache.json");
        Assert.Equal(JsonValueKind.Null, vector.GetProperty("offered_by").GetProperty("csharp").ValueKind);
        // No option of a client names a cache of answers.
        var options = typeof(LumoAuthOptions).GetProperties().Concat(typeof(LumoAgentOptions).GetProperties()).Select(p => p.Name);
        Assert.DoesNotContain(options, name => name.Contains("Cache", StringComparison.OrdinalIgnoreCase) && !name.Contains("Jwks", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task TwoEqualPermissionChecksAreTwoRequests()
    {
        var server = new FakeServer();
        server.Queue(CheckPath, Yes, No);
        using var lumo = server.NewClient();
        var options = CheckOptions.ForUser("u1");
        Assert.True(await lumo.Permissions.CheckAsync("document.edit", options));
        // The permission was taken away between the two checks: the second answer is LumoAuth's, not a kept one.
        Assert.False(await lumo.Permissions.CheckAsync("document.edit", options));
        Assert.Equal(2, server.Requests.Count(r => r.Path == CheckPath));
        Assert.Equal(server.Requests[0].Body, server.Requests[1].Body);
    }

    [Fact]
    public async Task TheSameHoldsWithAUsersTokenAndForAnAgent()
    {
        var server = new FakeServer();
        server.Queue(CheckPath, Yes, No);
        using var asUser = server.NewClient(apiKey: null, configure: o => o.AccessToken = "user-token");
        Assert.True(await asUser.Permissions.CheckAsync("document.edit"));
        Assert.False(await asUser.Permissions.CheckAsync("document.edit"));
        Assert.Equal(2, server.Requests.Count(r => r.Path == CheckPath));

        const string askPath = "/orgs/acme/api/v1/agents/ask";
        server.Queue(askPath, Yes, No);
        using var agent = server.NewAgent();
        Assert.True((await agent.AskAsync("invoices:read")).Allowed);
        Assert.False((await agent.AskAsync("invoices:read")).Allowed);
        Assert.Equal(2, server.Requests.Count(r => r.Path == askPath));
    }

    [Fact]
    public async Task RelationshipAndAttributeChecksAreNeverKept()
    {
        var server = new FakeServer();
        const string relationPath = "/api/v1/authz/zanzibar/check";
        const string abacPath = "/orgs/acme/api/v1/abac/check";
        server.Queue(relationPath, Yes, No);
        server.Queue(abacPath, Yes, No);
        using var lumo = server.NewClient();
        Assert.True(await lumo.Zanzibar.CheckAsync("document:1", "viewer", "user:u1"));
        Assert.False(await lumo.Zanzibar.CheckAsync("document:1", "viewer", "user:u1"));
        Assert.Equal(2, server.Requests.Count(r => r.Path == relationPath));

        using var asUser = server.NewClient(apiKey: null, configure: o => o.AccessToken = "user-token");
        Assert.True(await asUser.Abac.IsAllowedAsync(new AbacCheck("document", "read", "d1")));
        Assert.False(await asUser.Abac.IsAllowedAsync(new AbacCheck("document", "read", "d1")));
        Assert.Equal(2, server.Requests.Count(r => r.Path == abacPath));
    }

    [Fact]
    public async Task AnAnswerThatIsNoJsonIsNotPermission()
    {
        var server = new FakeServer();
        server.On(CheckPath, Reply.Json(200, "<html>"));
        using var lumo = server.NewClient();
        Assert.False(await lumo.Permissions.CheckAsync("document.edit"));
        var error = await Assert.ThrowsAsync<LumoAuth.Errors.LumoAuthValidationException>(() => lumo.Permissions.CheckDetailedAsync("document.edit"));
        Assert.True(error.IsUnreadableAnswer);
    }
}
