using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Mcp;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// The rules for an agent with an API key (<c>agk_…</c>): the key goes out only as <c>Authorization: Bearer</c> to
/// LumoAuth's own origin and as <c>client_id</c> at LumoAuth's token endpoint. It is never a subject token or an
/// actor token, it never goes to another server, and no error or debug form holds it.
/// </summary>
public class AgentApiKeyTests
{
    private const string Key = "agk_3f0c9a51d2";

    private readonly FakeServer _server = new();

    private LumoAgent Agent() => _server.NewAgent(configure: o => { o.ClientId = null; o.ClientSecret = null; o.ApiKey = Key; });

    [Fact]
    public async Task TheKeyIsTheCredentialOfTheAgentRoutesAndNoTokenIsRequested()
    {
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(new { allowed = true }));
        _server.On("/orgs/acme/api/v1/agents/me/approvals", Reply.Json(201, new { approval_token = "tok_1", status = "pending" }));
        _server.On("/orgs/acme/api/v1/agents/me/approvals/tok_1/redeem", Reply.Json(new { redeemed = true, use = 1 }));
        _server.On("/orgs/acme/api/v1/agents/me/tool-calls", Reply.Json(new { recorded = 1 }));
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Empty(204));
        using var agent = Agent();
        Assert.True(agent.UsesApiKey);
        Assert.Null(agent.Dpop);

        Assert.True(await agent.IsAllowedAsync("document:read"));
        await agent.Approvals.CreateAsync(new ApprovalRequest { TaskId = "t", Reason = "r" });
        await agent.Approvals.RedeemAsync("tok_1");
        await agent.ReportToolCallsAsync(new[] { ToolCallReceipt.ForCall("search", ToolCallDecision.Allowed) });
        await using (var jit = new JitContext(agent))
        {
            await jit.CreateTaskAsync(CreateTaskRequest.Named("Analyse the report"));
        }

        // A redemption of a JIT grant by its ID, and a request through the agent's own request method.
        _server.On("/orgs/acme/api/v1/jit/redeem", Reply.Json(new { redeemed = true, use = 1, max_uses = 1, uses_remaining = 0 }));
        _server.On("/orgs/acme/api/v1/agents/me", Reply.Json(new { id = "agt_1" }));
        Assert.Equal(1, (await agent.Jit.RedeemAsync(JitRedeemRequest.ForGrant("9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e"))).Use);
        (await agent.RequestRawAsync("GET", "/orgs/acme/api/v1/agents/me")).Dispose();

        Assert.Equal(8, _server.Requests.Count);
        Assert.All(_server.Requests, r =>
        {
            Assert.Equal("Bearer " + Key, r.Header("Authorization"));
            Assert.Null(r.Header("DPoP"));
            Assert.Null(r.Header("X-API-Key"));
            Assert.DoesNotContain(Key, r.Body);
        });
        Assert.DoesNotContain(_server.Requests, r => r.Path.EndsWith("/oauth/token", StringComparison.Ordinal));
    }

    [Fact]
    public async Task NoPublicCallReturnsTheKey()
    {
        using var agent = Agent();
        // A readiness check succeeds and makes no request.
        await agent.EnsureAuthenticatedAsync();
        Assert.Empty(_server.Requests);

        // A call that returns a token says that the agent has none, and names the calls that work.
        var calls = new (string Name, Func<Task> Call)[]
        {
            ("AuthenticateAsync", () => agent.AuthenticateAsync()),
            ("GetAccessTokenAsync", async () => await agent.GetAccessTokenAsync()),
            ("ApiClientConfigAsync", () => agent.Client.ApiClientConfigAsync()),
        };
        foreach (var (name, call) in calls)
        {
            var error = await Assert.ThrowsAsync<LumoAuthConfigException>(call);
            Assert.True(error.Message.Contains("no access token", StringComparison.Ordinal), name + ": " + error.Message);
            Assert.DoesNotContain(Key, error.ToString());
        }
        var refused = await Assert.ThrowsAsync<LumoAuthConfigException>(() => agent.AuthenticateAsync());
        Assert.Contains("AskAsync", refused.Message);
        Assert.Contains("Jit.RedeemAsync", refused.Message);
        Assert.Contains("EnrollAsync", refused.Message);
        Assert.Empty(_server.Requests);

        // The transport holds the key and has no member that gives it: the organization key and the bearer token are empty.
        Assert.True(agent.Client.Transport.HasAgentApiKey);
        Assert.Null(agent.Client.Transport.ApiKey);
        Assert.Null(await agent.Client.Transport.GetBearerTokenAsync(default));
        // No public member of the agent, of its client or of its transport has the key as its value.
        foreach (var target in new object[] { agent, agent.Client, agent.Client.Transport })
        {
            foreach (var property in target.GetType().GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance))
            {
                if (property.GetIndexParameters().Length == 0 && property.PropertyType == typeof(string))
                {
                    Assert.True(Key != (string?)property.GetValue(target), target.GetType().Name + "." + property.Name);
                }
            }
            Assert.DoesNotContain(Key, target.ToString());
            Assert.DoesNotContain(Key, JsonForm(target));
        }
    }

    /// <summary>What a JSON serializer makes of an object, or the text of its failure: neither may hold the key.</summary>
    private static string JsonForm(object target)
    {
        try
        {
            return System.Text.Json.JsonSerializer.Serialize(target, new System.Text.Json.JsonSerializerOptions
            {
                ReferenceHandler = System.Text.Json.Serialization.ReferenceHandler.IgnoreCycles,
            });
        }
        catch (Exception e)
        {
            return e.ToString();
        }
    }

    private static LumoAuth.Internal.ApiRequest Form(string member)
        => new LumoAuth.Internal.ApiRequest().WithForm(new Dictionary<string, string?> { ["grant_type"] = "x", [member] = Key });

    [Fact]
    public async Task TheHttpLayerRefusesAKeyInAWrongPlace()
    {
        // The second check, for a key that a caller passes by hand. No request leaves the process.
        using var lumo = _server.NewClient();
        var http = lumo.Transport;
        var refused = new (string Name, Func<Task> Call)[]
        {
            ("subject_token", () => http.SendRawAsync("POST", "/orgs/acme/api/v1/oauth/token", Form("subject_token"), default)),
            ("actor_token", () => http.SendRawAsync("POST", "/orgs/acme/api/v1/oauth/token", Form("actor_token"), default)),
            ("assertion", () => http.SendRawAsync("POST", "/orgs/acme/api/v1/oauth/token", Form("assertion"), default)),
            ("Authorization to another origin", () => http.SendRawAsync("GET", "https://other.example/x", new LumoAuth.Internal.ApiRequest().ForOtherServers().Header("Authorization", "Bearer " + Key), default)),
            ("X-API-Key to another origin", () => http.SendRawAsync("GET", "https://other.example/x", new LumoAuth.Internal.ApiRequest().ForOtherServers().Header("X-API-Key", Key), default)),
            ("a form to another origin", () => http.SendRawAsync("POST", "https://other.example/x", Form("client_id").ForOtherServers(), default)),
        };
        foreach (var (name, call) in refused)
        {
            var error = await Record.ExceptionAsync(call);
            Assert.True(error is LumoAuthConfigException, name + ": " + error?.GetType().Name);
            Assert.DoesNotContain(Key, error!.ToString());
        }
        Assert.Empty(_server.Requests);
    }

    [SkippableFact]
    public void TheKeyCasesOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var cases = ContractFiles.Load("vectors/agent-api-key.json").GetProperty("cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 5);
        foreach (var testCase in cases)
        {
            var key = testCase.GetProperty("key").GetString()!;
            var error = Record.Exception(() => new LumoAgent(new LumoAgentOptions { BaseUrl = FakeServer.Url, OrgId = "acme", ApiKey = key }).Dispose());
            if (testCase.GetProperty("valid").GetBoolean())
            {
                Assert.Null(error);
                continue;
            }
            Assert.True(error is LumoAuthConfigException, key);
            Assert.DoesNotContain(key.Trim(), error!.ToString().Replace("starts with agk_", "", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void AValueThatIsNotAnAgentApiKeyIsRefusedWithoutShowingIt()
    {
        foreach (var value in new[] { "lmk_live_51f0c9a8", "sk-51f0c9a8", "AGK_51f0c9a8", "agk_", "agk_51f0 c9a8", " agk_51f0c9a8x", "agk_51f0c9a8\u00e4", "agk_51f0c9a8\u007f", "agk_51f0\tc9a8" })
        {
            var error = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { BaseUrl = FakeServer.Url, OrgId = "acme", ApiKey = value }));
            Assert.Contains("agk_", error.Message);
            Assert.DoesNotContain(value.Trim(), error.ToString().Replace("starts with agk_", "", StringComparison.Ordinal));
        }
        var saved = Environment.GetEnvironmentVariable("LUMOAUTH_AGENT_API_KEY");
        try
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_API_KEY", "lmk_live_51f0c9a8");
            var error = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { BaseUrl = FakeServer.Url, OrgId = "acme", Home = Path.Combine(Path.GetTempPath(), "lumoauth-none-" + Guid.NewGuid().ToString("N")) }));
            Assert.DoesNotContain("lmk_live_51f0c9a8", error.ToString());
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_API_KEY", saved);
        }
    }

    [Fact]
    public void AnApiKeyWithDpopOrWithASecondMethodIsAConfigurationError()
    {
        using var dpop = DpopProofSigner.Generate();
        var withDpop = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { BaseUrl = FakeServer.Url, OrgId = "acme", ApiKey = Key, Dpop = dpop }));
        Assert.Contains("DPoP", withDpop.Message);
        Assert.DoesNotContain(Key, withDpop.ToString());
        var withSecret = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { BaseUrl = FakeServer.Url, OrgId = "acme", ClientId = "agent-client", ClientSecret = "agent-secret", ApiKey = Key }));
        Assert.DoesNotContain(Key, withSecret.ToString());
        Assert.DoesNotContain("agent-secret", withSecret.ToString());
    }

    [Fact]
    public async Task TheKeyIsNeverASubjectTokenOrAnActorToken()
    {
        using var agent = Agent();
        var calls = new (string Name, Func<Task> Call)[]
        {
            ("GetAccessTokenAsync", async () => await agent.GetAccessTokenAsync()),
            ("McpTokenAsync", () => agent.McpTokenAsync("https://mcp.example.com/mcp")),
            ("Client.Mcp.TokenAsync", () => agent.Client.Mcp.TokenAsync("https://mcp.example.com/mcp")),
            ("McpAuthHandler", () => { _ = new McpAuthHandler(agent, "https://mcp.example.com/mcp"); return Task.CompletedTask; }),
            ("RequestWorkloadGrantAsync", () => agent.RequestWorkloadGrantAsync("https://auth.tickets.example")),
            ("RequestTransactionTokenAsync", () => agent.RequestTransactionTokenAsync("incoming-token")),
            ("DelegationChain", () => { _ = new DelegationChain(agent); return Task.CompletedTask; }),
            ("JitContext.DelegateOnBehalfOfAsync", async () => { await using var jit = new JitContext(agent); await jit.DelegateOnBehalfOfAsync("user-token"); }),
            ("JitContext.CallWithEscalationAsync", async () => { await using var jit = new JitContext(agent); (await jit.CallWithEscalationAsync("GET", "https://api.example.com/orders", options: new JitContext.RequestOptions { AllowedOrigins = new[] { "https://api.example.com" } })).Dispose(); }),
            // The key as a value that the caller passes: the token endpoint never sees it in these two roles.
            ("TokenExchangeAsync subject", () => agent.Client.Auth.TokenExchangeAsync(new TokenExchangeRequest(Key))),
            ("TokenExchangeAsync actor", () => agent.Client.Auth.TokenExchangeAsync(new TokenExchangeRequest("user-token") { ActorToken = Key })),
            ("RequestWorkloadGrantAsync subject", () => agent.Client.Auth.RequestWorkloadGrantAsync(Key, "https://auth.tickets.example")),
            ("RequestTransactionTokenAsync subject", () => agent.Client.Auth.RequestTransactionTokenAsync(Key, client: ClientAuthentication.SecretPost("app", "app-secret"))),
            ("RequestIdentityAssertionAsync subject", () => agent.Client.Auth.RequestIdentityAssertionAsync(Key, "https://other.example", client: ClientAuthentication.SecretPost("app", "app-secret"))),
        };
        foreach (var (name, call) in calls)
        {
            var error = await Assert.ThrowsAsync<LumoAuthConfigException>(call);
            Assert.True(error.Message.Contains("API key", StringComparison.Ordinal), name + ": " + error.Message);
            Assert.DoesNotContain(Key, error.ToString());
        }
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task TheKeyGoesToNoOtherOrigin()
    {
        using var agent = Agent();
        foreach (var address in new[] { "https://other.example/orgs/acme/api/v1/agents/me", "//other.example/x", "@other.example/x", "http://lumo.test.other.example/x" })
        {
            var error = await Assert.ThrowsAnyAsync<LumoAuthException>(async () => (await agent.RequestRawAsync("GET", address)).Dispose());
            Assert.DoesNotContain(Key, error.ToString());
        }
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task NoErrorAndNoDebugFormHoldsTheKey()
    {
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(401, new { error = "invalid_token", error_description = "The key was revoked" }));
        using var agent = Agent();
        var refused = await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => agent.AskAsync("document:read"));
        Assert.DoesNotContain(Key, refused.ToString());
        _server.On("/orgs/acme/api/v1/agents/ask", _ => throw new HttpRequestException("connection reset"));
        var network = await Assert.ThrowsAsync<LumoAuthNetworkException>(() => agent.AskAsync("document:read"));
        Assert.DoesNotContain(Key, network.ToString());
        Assert.DoesNotContain(Key, agent.ToString());
        Assert.DoesNotContain(Key, agent.Client.ToString());
        Assert.DoesNotContain(Key, ClientAuthentication.AgentApiKey(Key).ToString());
    }
}
