using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class LumoAgentTests
{
    private readonly FakeServer _server = new();

    [Fact]
    public async Task AuthenticatesLazilyCachesAndRefreshesBeforeExpiry()
    {
        var issued = 0;
        _server.On("/orgs/acme/api/v1/oauth/token", _ => Reply.Json(new { access_token = "tok-" + ++issued, expires_in = issued == 1 ? 30 : 3600, scope = "agent:act read" }));
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(new { allowed = true }));
        var agent = _server.NewAgent(configure: o => o.Scopes = new List<string> { "agent:act", "read" });
        Assert.Empty(_server.Requests);

        Assert.True(await agent.IsAllowedAsync("x"));
        Assert.Equal("Bearer tok-1", _server.Last.Header("Authorization"));
        Assert.Equal("agent:act read", _server.Requests[0].Form()["scope"]);
        Assert.Equal(new[] { "agent:act", "read" }, agent.TokenScopes);

        // expires_in 30s is inside the 60s refresh buffer, so the next call re-authenticates.
        await agent.IsAllowedAsync("y");
        Assert.Equal("Bearer tok-2", _server.Last.Header("Authorization"));
        await agent.IsAllowedAsync("z");
        Assert.Equal("Bearer tok-2", _server.Last.Header("Authorization"));
        Assert.Equal(2, issued);

        // Concurrent callers share one token request.
        _server.Reset();
        var fresh = _server.NewAgent();
        _server.On("/orgs/acme/api/v1/oauth/token", _ => { Thread.Sleep(20); return Reply.Json(new { access_token = "shared-" + ++issued, expires_in = 3600 }); });
        var tokens = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => fresh.GetAccessTokenAsync().AsTask()));
        Assert.Single(tokens.Distinct());
        Assert.Single(_server.Requests);
    }

    [Fact]
    public async Task CapabilityGuardsMatchLikeTheServer()
    {
        // The server returns capabilities in their stored form.
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "agent:1", capabilities = new[] { "web:search", "invoices:*" } }));
        var agent = _server.NewAgent();
        Assert.True(await agent.HasCapabilityAsync("web:search"));         // stored form
        Assert.True(await agent.HasCapabilityAsync("web.search"));         // '.' is folded into ':'
        Assert.True(await agent.HasCapabilityAsync("invoices:approve"));   // through invoices:*
        Assert.True(await agent.HasCapabilityAsync("Invoices.Read.Draft"));
        Assert.False(await agent.HasCapabilityAsync("invoices"));          // a wildcard never covers its prefix
        Assert.False(await agent.HasCapabilityAsync("web-search"));        // '-' is part of a name
        await agent.RequireCapabilityAsync("web:search");
        await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => agent.RequireCapabilityAsync("email:send"));
    }

    [Fact]
    public async Task ReportUsagePostsAndRefreshesTheCachedBudget()
    {
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "agent:1", budget_policy = new { max_tokens_per_day = 1000, tokens_used_today = 0, exhausted = false } }));
        _server.On("/orgs/acme/api/v1/agents/me/usage", Reply.Json(new { recorded = new { tokens = 1000, cost_usd = 0.02 }, budget = new { max_tokens_per_day = 1000, tokens_used_today = 1000, exhausted = true } }));
        var agent = _server.NewAgent();
        await agent.CheckBudgetAsync();

        var result = await agent.ReportUsageAsync(1000, 0.02);

        Assert.Equal("POST", _server.Last.Method);
        Assert.Equal("/orgs/acme/api/v1/agents/me/usage", _server.Last.Path);
        Assert.Contains("\"tokens\":1000", _server.Last.Body);
        Assert.Contains("\"cost_usd\":0.02", _server.Last.Body);
        Assert.Equal(1000, result.Recorded.Tokens);
        Assert.True(result.Budget.Exhausted);
        var requests = _server.Requests.Count;
        await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => agent.CheckBudgetAsync());
        Assert.Equal(requests, _server.Requests.Count);

        await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.ReportUsageAsync(-1));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.ReportUsageAsync(0, 0));
    }

    [Fact]
    public async Task BudgetGuardUsesTheServersVerdict()
    {
        // Any limit counts on the server (here calls per hour), not only the daily token cap.
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "agent:1", budget_policy = new { max_api_calls_per_hour = 10, api_calls_this_hour = 10, max_tokens_per_day = 1000, tokens_used_today = 0, exhausted = true } }));
        var agent = _server.NewAgent();
        Assert.True((await agent.BudgetAsync()).ReportedExhausted);
        await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => agent.CheckBudgetAsync());

        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "agent:1", budget_policy = new { max_tokens_per_day = 100, tokens_used_today = 150, exhausted = false } }));
        await agent.InfoAsync(refresh: true);
        Assert.False((await agent.BudgetAsync()).Exhausted);
        Assert.True(new AgentBudget { MaxTokensPerDay = 100, TokensUsedToday = 100 }.Exhausted);
    }

    [Fact]
    public async Task ASpentBudgetOnTheServerRaisesTheBudgetErrorWhichIsStillARateLimit()
    {
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(429, new { error = "budget_exceeded", error_description = "The agent's budget is used up." }).Header("Retry-After", "1800"));
        var agent = _server.NewAgent();
        var refused = await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => agent.AskAsync("invoices:read"));
        Assert.IsAssignableFrom<LumoAuthRateLimitException>(refused);
        Assert.Equal(429, refused.StatusCode);
        Assert.Equal("budget_exceeded", refused.Code);
        Assert.Equal(TimeSpan.FromSeconds(1800), refused.RetryAfter);
        Assert.Equal("budget_exceeded", refused.BodyField("error"));
        Assert.Null(refused.Budget);

        // Code that catches the rate-limit error keeps working.
        var asRateLimit = await Assert.ThrowsAnyAsync<LumoAuthRateLimitException>(() => agent.AskAsync("invoices:read"));
        Assert.IsType<LumoAuthBudgetExceededException>(asRateLimit);

        // Any other 429 stays a plain rate-limit error.
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(429, new { error = "rate_limited" }));
        var limited = await Assert.ThrowsAsync<LumoAuthRateLimitException>(() => agent.AskAsync("invoices:read"));
        Assert.IsNotType<LumoAuthBudgetExceededException>(limited);

        // The local check raises the same class, without a status.
        var local = new LumoAuthBudgetExceededException(new AgentBudget { MaxTokensPerDay = 10, TokensUsedToday = 10 });
        Assert.IsAssignableFrom<LumoAuthRateLimitException>(local);
        Assert.Equal(0, local.StatusCode);
        Assert.Equal(ErrorCodes.BudgetExceeded, local.Code);
        Assert.Null(local.RetryAfter);
    }

    [Fact]
    public async Task AskResultAndBudgetHaveEveryFieldThatTheServerSends()
    {
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(new { allowed = false, action = "invoices:refund", context = new { }, reason = "Capability not granted", decided_by = "capability", audit_id = "au1", action_id = "act_0123456789abcdef01234567" }));
        var agent = _server.NewAgent();
        var answer = await agent.AskAsync("invoices:refund");
        Assert.Equal(AgentAskResult.DecidedByCapability, answer.DecidedBy);
        // The ID of the action record, which a tool-call receipt can carry.
        Assert.Equal("act_0123456789abcdef01234567", answer.ActionId);
        Assert.Equal(answer.ActionId, (ToolCallReceipt.ForCall("refund", ToolCallDecision.Denied) with { ActionId = answer.ActionId }).ActionId);

        // UserInfo budget_policy as AgentUsageService::describeBudget() builds it.
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json("""
            {"sub":"agent_ag","agent_id":"ag","budget_policy":{
              "max_steps":25,"timeout_seconds":"120",
              "max_api_calls_per_hour":500,"max_api_calls_per_day":5000,"max_tokens_per_hour":20000,"max_tokens_per_day":5000000000,
              "max_cost_per_day_usd":5.5,"max_cost_per_month_usd":50,"hard_limit":4,
              "api_calls_this_hour":12,"api_calls_today":40,"tokens_used_this_hour":20000,"tokens_used_today":3000000000,
              "cost_today_usd":1.25,"cost_this_month_usd":10.5}}
            """));
        var budget = await agent.BudgetAsync();
        Assert.Equal(500, budget.MaxApiCallsPerHour);
        Assert.Equal(5000, budget.MaxApiCallsPerDay);
        Assert.Equal(20000, budget.MaxTokensPerHour);
        // A value beyond the int range does not break the decoding: it reads as int.MaxValue, and Raw keeps the exact number.
        Assert.Equal(int.MaxValue, budget.MaxTokensPerDay);
        Assert.Equal(5_000_000_000, budget.Raw.GetProperty("max_tokens_per_day").GetInt64());
        Assert.Equal(5.5, budget.MaxCostPerDayUsd);
        Assert.Equal(50.0, budget.MaxCostPerMonthUsd);
        Assert.Equal(4.0, budget.HardLimitUsd);
        Assert.Equal(12, budget.ApiCallsThisHour);
        Assert.Equal(40, budget.ApiCallsToday);
        Assert.Equal(20000, budget.TokensUsedThisHour);
        Assert.Equal(int.MaxValue, budget.TokensUsedToday);
        Assert.Equal(1.25, budget.CostTodayUsd);
        Assert.Equal(10.5, budget.CostThisMonthUsd);
        Assert.Equal(25, budget.MaxSteps);
        Assert.Equal(120, budget.TimeoutSeconds);
        Assert.Null(budget.ReportedExhausted);
        // Without the server's verdict every limit counts: the hourly token limit is reached here.
        Assert.True(budget.Exhausted);
        Assert.Equal(25, budget.Raw.GetProperty("max_steps").GetInt32());
        await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => agent.CheckBudgetAsync());

        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "agent_ag", budget_policy = new { max_cost_per_month_usd = 50, cost_this_month_usd = 49.99, api_calls_today = 3, max_steps = "many" } }));
        var roomy = (await agent.InfoAsync(refresh: true)).BudgetPolicy!;
        Assert.Null(roomy.MaxApiCallsPerHour);
        Assert.Equal(0, roomy.MaxTokensPerDay);
        Assert.Null(roomy.MaxSteps);
        Assert.False(roomy.Exhausted);
    }

    [Fact]
    public async Task CapabilityAndBudgetGuards()
    {
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "agent:1", agent_id = "a1", capabilities = new[] { "web:search" }, budget_policy = new { max_tokens_per_day = 100, tokens_used_today = 100 } }));
        var agent = _server.NewAgent();
        await agent.RequireCapabilityAsync("web:search");
        var denied = await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => agent.RequireCapabilityAsync("email:send"));
        Assert.Equal(0, denied.StatusCode);
        Assert.Equal(ErrorCodes.PermissionDenied, denied.Code);
        var budget = await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => agent.CheckBudgetAsync());
        Assert.Equal(100, budget.Budget!.MaxTokensPerDay);
        // Info is cached: one token request plus one userinfo request.
        Assert.Equal(2, _server.Requests.Count);
        await agent.InfoAsync(refresh: true);
        Assert.Equal(3, _server.Requests.Count);
    }

    [Fact]
    public async Task RegisterFillsInTheAgentClientId()
    {
        _server.On("/orgs/acme/api/v1/agents/register", Reply.Json(new { agent_id = "a1", client_id = "agent-client" }));
        var agent = _server.NewAgent();
        var registration = await agent.RegisterAsync(new RegisterAgentRequest { Name = "Bot" });
        Assert.Equal("a1", registration.AgentId);
        Assert.Equal("agent-client", _server.Last.Json().GetProperty("client_id").GetString());
    }

    [Fact]
    public async Task IdentityAndMcpToken()
    {
        _server.On("/orgs/acme/api/v1/agents/me", Reply.Json(new { identity = new { id = 7 }, capabilities = new[] { "a" } }));
        var agent = _server.NewAgent();
        Assert.Equal("7", (await agent.IdentityAsync()).Id);
        _server.On("/orgs/acme/api/v1/oauth/token", _ => _server.Last.Form().GetValueOrDefault("grant_type") == "client_credentials"
            ? Reply.Json(new { access_token = "agent-token", expires_in = 3600 })
            : Reply.Json(new { access_token = "mcp-token", expires_in = 300 }));
        Assert.Equal("mcp-token", await agent.McpTokenAsync("https://mcp.example.com/mcp"));
        Assert.Equal("agent-token", _server.Last.Form()["subject_token"]);
        Assert.Equal("https://mcp.example.com/mcp", _server.Last.Form()["resource"]);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.McpTokenAsync("urn:mcp:x"));
    }

    [Fact]
    public async Task AuthorizeMcpToolUsesTheAgentToken()
    {
        _server.On("/orgs/acme/api/v1/agents/me/mcp/authorize", Reply.Json(403, new { allowed = false, agent_id = "agt_1", resource = new { type = "mcp_tool", id = "mcp_1/delete" } }));
        var agent = _server.NewAgent();
        var decision = await agent.AuthorizeMcpToolAsync("mcp_1", "delete");
        Assert.False(decision.Allowed);
        Assert.Equal("mcp_1/delete", decision.Resource!.Id);
        Assert.Equal("Bearer agent-token", _server.Last.Header("Authorization"));
        Assert.Equal("mcp_1", _server.Last.Json().GetProperty("server_id").GetString());
        Assert.False((await agent.Agents.AuthorizeMcpToolAsync("mcp_1", "delete")).Allowed);
    }

    [Fact]
    public async Task CredentialsAreRequiredAndFallBackToTheEnvironment()
    {
        var home = Path.Combine(Path.GetTempPath(), "lumoauth-agent-" + Guid.NewGuid().ToString("N"));
        // No credential and no stored enrollment: the agent exists, and the first call that needs a token says what is missing.
        using (var bare = new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", Home = home, HttpClient = _server.Client }))
        {
            var missing = await Assert.ThrowsAsync<LumoAuthConfigException>(() => bare.GetAccessTokenAsync().AsTask());
            Assert.Contains("LumoAgent.EnrollAsync", missing.Message);
            Assert.DoesNotContain(" AGENT_", missing.Message);
            Assert.Empty(_server.Requests);
        }
        // A secret without a client ID is a configuration error at once.
        var noId = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientSecret = "s", Home = home }));
        Assert.Contains("LUMOAUTH_AGENT_CLIENT_ID", noId.Message);
        Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions
        {
            BaseUrl = Url, OrgId = "acme", ClientId = "a", ClientSecret = "s", PrivateKey = LumoAuth.Jose.JwtSigningKey.Generate().ExportPrivateKeyPem(), Home = home,
        }));

        Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_CLIENT_ID", "env-client");
        Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_CLIENT_SECRET", "env-secret");
        Environment.SetEnvironmentVariable("LUMOAUTH_ORG_ID", "env-org");
        try
        {
            var agent = LumoAgent.FromEnvironment();
            Assert.Equal("env-client", agent.ClientId);
            Assert.Equal("env-secret", agent.ClientSecret);
            Assert.Equal("env-org", agent.OrgId);
            Assert.Equal(LumoAuthOptions.DefaultBaseUrl, agent.BaseUrl);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_CLIENT_ID", null);
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_CLIENT_SECRET", null);
            Environment.SetEnvironmentVariable("LUMOAUTH_ORG_ID", null);
        }
    }
}
