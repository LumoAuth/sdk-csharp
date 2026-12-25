using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class ResourcesTests
{
    private readonly FakeServer _server = new();

    private LumoAuthClient Lumo(string? orgId = "acme") => _server.NewClient(orgId);

    // ── permissions ───────────────────────────────────────────────────

    [Fact]
    public async Task PermissionCheckSendsSlugUserAndContext()
    {
        _server.On("/api/v1/authz/check", Reply.Json(new { allowed = true, permission = "document.edit", user_id = "42", context = new { ip = "1.2.3.4" } }));
        var detailed = await Lumo(null).Permissions.CheckDetailedAsync("document.edit", new CheckOptions { UserId = "42", Context = new { ip = "1.2.3.4" } });
        Assert.True(detailed.Allowed);
        Assert.Equal("42", detailed.UserId);
        Assert.Equal("1.2.3.4", detailed.Context["ip"].GetString());
        var body = _server.Only.Json();
        Assert.Equal("document.edit", body.GetProperty("permission").GetString());
        Assert.False(body.TryGetProperty("user_id", out _));
        Assert.Equal("user", body.GetProperty("subject").GetProperty("type").GetString());
        Assert.Equal("42", body.GetProperty("subject").GetProperty("id").GetString());
        Assert.Equal("1.2.3.4", body.GetProperty("context").GetProperty("ip").GetString());
        Assert.True(await Lumo().Permissions.CheckAsync("document.edit"));
        Assert.False(_server.Last.Json().TryGetProperty("user_id", out _));
        Assert.False(_server.Last.Json().TryGetProperty("subject", out _));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Permissions.CheckAsync(" "));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Permissions.CheckAsync("a", new CheckOptions { UserId = "u", AgentId = "agt_1" }));
    }

    [Fact]
    public async Task BulkAnyAllAndList()
    {
        _server.On("/api/v1/authz/check-bulk", Reply.Json(new { results = new Dictionary<string, bool> { ["a"] = true, ["b"] = false } }));
        _server.On("/api/v1/authz/check-any", Reply.Json(new { allowed = true, permissions = new[] { "a", "b" } }));
        _server.On("/api/v1/authz/check-all", Reply.Json(new { allowed = false, permissions = new[] { "a", "b" } }));
        _server.On("/api/v1/authz/permissions", Reply.Json(new { user_id = "u", count = 2, permissions = new object[] { new { slug = "a" }, new { slug = "b", description = "B" } } }));
        var lumo = Lumo();
        var bulk = await lumo.Permissions.CheckBulkAsync(new[] { "a", "b" });
        Assert.True(bulk.Allowed("a"));
        Assert.False(bulk.Allowed("b"));
        Assert.False(bulk.Allowed("c"));
        Assert.True(await lumo.Permissions.CheckAnyAsync(new[] { "a", "b" }));
        Assert.False(await lumo.Permissions.CheckAllAsync(new[] { "a", "b" }));
        Assert.Equal(new[] { "a", "b" }, await lumo.Permissions.ListSlugsAsync());
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Permissions.CheckAnyAsync(Array.Empty<string>()));

        // A subject override goes on the wire as `subject`, never as `user_id`, on every check route.
        await lumo.Permissions.CheckBulkAsync(new[] { "a" }, CheckOptions.ForUser("u-1"));
        AssertSubject(_server.Last.Json(), "user", "u-1");
        await lumo.Permissions.CheckAnyAsync(new[] { "a" }, CheckOptions.ForUser("u-2"));
        AssertSubject(_server.Last.Json(), "user", "u-2");
        await lumo.Permissions.CheckAllAsync(new[] { "a" }, CheckOptions.ForAgent("agt_9"));
        AssertSubject(_server.Last.Json(), "agent", "agt_9");
    }

    private static void AssertSubject(JsonElement body, string type, string id)
    {
        Assert.False(body.TryGetProperty("user_id", out _));
        Assert.Equal(type, body.GetProperty("subject").GetProperty("type").GetString());
        Assert.Equal(id, body.GetProperty("subject").GetProperty("id").GetString());
    }

    // ── zanzibar ──────────────────────────────────────────────────────

    [Fact]
    public async Task ZanzibarCheckAndExpand()
    {
        _server.On("/api/v1/authz/zanzibar/check", Reply.Json(new { allowed = true, @object = "document:1", relation = "viewer", subject = "user:bob" }));
        _server.On("/api/v1/authz/zanzibar/expand", Reply.Json(new { tree = new { type = "union", children = new[] { new { type = "leaf", subjects = new[] { "user:a", "user:b" } }, new { type = "leaf", subjects = new[] { "user:b", "group:x#member" } } } } }));
        var lumo = Lumo();
        Assert.True(await lumo.Zanzibar.IsViewerAsync("document:1", "user:bob"));
        Assert.Equal("viewer", _server.Last.Json().GetProperty("relation").GetString());
        var tree = await lumo.Zanzibar.ExpandAsync("document:1", "viewer");
        Assert.Equal(new[] { "user:a", "user:b", "group:x#member" }, tree.AllSubjects());
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Zanzibar.CheckAsync("document", "viewer", "user:bob"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Zanzibar.CheckAsync("document:1", "viewer", "bob"));
        _server.On("/api/v1/authz/zanzibar/expand", Reply.Json(new { nope = 1 }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Zanzibar.ExpandAsync("document:1", "viewer"));
    }

    // ── abac ──────────────────────────────────────────────────────────

    [Fact]
    public async Task AbacCheckBulkAndAttributes()
    {
        _server.On("/orgs/acme/api/v1/abac/check", Reply.Json(new { allowed = false, reason = "policy", matchedPolicies = new[] { new { id = "p1", name = "deny-all", effect = "deny", priority = 1 } }, extra = "field" }));
        _server.On("/orgs/acme/api/v1/abac/check-bulk", Reply.Json(new { results = new[] { new { allowed = true }, new { allowed = false } } }));
        _server.On("/orgs/acme/api/v1/abac/my-attributes", Reply.Json(new { user_id = "u1", attributes = new { department = "eng" } }));
        _server.On("/orgs/acme/api/v1/abac/resources/document/d1/attributes", Reply.Json(new { resourceType = "document", resourceId = "d1", attributes = new { classification = "secret" } }));
        _server.On("/orgs/acme/api/v1/abac/resources/document/d1/attributes/classification", Reply.Empty(204));
        _server.On("/orgs/acme/api/v1/abac/users/u1/attributes/department", Reply.Empty(204));
        _server.On("/orgs/acme/api/v1/abac/attribute-definitions", Reply.Json(new { data = new[] { new { id = "a", slug = "department", attributeType = "user", dataType = "string", isActive = true } } }));
        var lumo = Lumo();
        var decision = await lumo.Abac.CheckAsync(new AbacCheck("document", "read", "d1") { Context = new { ip = "10.0.0.1" } });
        Assert.False(decision.Allowed);
        Assert.Equal("deny", decision.MatchedPolicies[0].Effect);
        Assert.Equal("field", decision.Raw.GetProperty("extra").GetString());
        var body = _server.Last.Json();
        Assert.Equal("document", body.GetProperty("resourceType").GetString());
        Assert.Equal("read", body.GetProperty("action").GetString());
        Assert.Equal("d1", body.GetProperty("resourceId").GetString());
        Assert.Equal("10.0.0.1", body.GetProperty("environment").GetProperty("ip").GetString());
        Assert.False(body.TryGetProperty("context", out _));
        Assert.False(body.TryGetProperty("resource_type", out _));

        var bulk = await lumo.Abac.CheckBulkAsync(new[] { new AbacCheck("document", "read"), new AbacCheck("document", "delete") });
        Assert.Equal(new[] { true, false }, bulk.Select(d => d.Allowed));
        var bulkBody = _server.Last.Json();
        Assert.Equal(2, bulkBody.GetProperty("checks").GetArrayLength());
        Assert.Equal("delete", bulkBody.GetProperty("checks")[1].GetProperty("action").GetString());
        Assert.False(bulkBody.TryGetProperty("requests", out _));
        Assert.False(bulkBody.TryGetProperty("environment", out _));

        // A context shared by every check is sent once as the top-level environment.
        await lumo.Abac.CheckBulkAsync(new[] { new AbacCheck("document", "read") { Context = new { ip = "10.0.0.2" } }, new AbacCheck("document", "delete") { Context = new { ip = "10.0.0.2" } } });
        bulkBody = _server.Last.Json();
        Assert.Equal("10.0.0.2", bulkBody.GetProperty("environment").GetProperty("ip").GetString());
        Assert.False(bulkBody.GetProperty("checks")[0].TryGetProperty("environment", out _));
        await lumo.Abac.CheckBulkAsync(new[] { new AbacCheck("document", "read") }, new { region = "eu" });
        Assert.Equal("eu", _server.Last.Json().GetProperty("environment").GetProperty("region").GetString());
        var mixed = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Abac.CheckBulkAsync(new[] { new AbacCheck("document", "read") { Context = new { ip = "a" } }, new AbacCheck("document", "delete") { Context = new { ip = "b" } } }));
        Assert.Contains("one environment", mixed.Message);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Abac.CheckBulkAsync(new[] { new AbacCheck("document", "read") { Context = new { ip = "a" } }, new AbacCheck("document", "delete") }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Abac.CheckBulkAsync(Enumerable.Range(0, 101).Select(_ => new AbacCheck("d", "r"))));

        Assert.Equal("eng", (await lumo.Abac.MyAttributesAsync())["attributes"].GetProperty("department").GetString());
        Assert.Equal("secret", (await lumo.Abac.ResourceAttributesAsync("document", "d1"))["attributes"].GetProperty("classification").GetString());
        await lumo.Abac.SetResourceAttributeAsync("document", "d1", "classification", "public");
        Assert.Equal("PUT", _server.Last.Method);
        Assert.Equal("public", _server.Last.Json().GetProperty("value").GetString());
        await lumo.Abac.SetUserAttributeAsync("u1", "department", new[] { "eng", "ops" });
        Assert.Equal(2, _server.Last.Json().GetProperty("value").GetArrayLength());
        var definitions = await lumo.Abac.AttributeDefinitionsAsync(AttributeType.User);
        Assert.Equal("department", definitions[0].Slug);
        Assert.Equal("type=user", _server.Last.Query);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => Lumo(null).Abac.MyAttributesAsync());
    }

    [Fact]
    public async Task AbacCheckDecodesTheServersNumericPolicyIds()
    {
        // The server's answer, as documented: a matched policy has an integer ID. The second entry is the
        // full policy that a caller with policies.view receives.
        _server.On("/orgs/acme/api/v1/abac/check", Reply.Json("""
            {"allowed":true,"reason":"Access allowed by policy: Engineering API Access",
             "matchedPolicies":[{"id":12,"name":"Engineering API Access"},
                                {"id":81,"name":"Cardiology","slug":"cardiology","effect":"allow","priority":10,"conditions":{}}],
             "user_id":"019d6190-9bba-7b5f-a0a5-07a6d10184d2","resourceType":"api","action":"read","resourceId":"internal-api-v1"}
            """));

        var decision = await Lumo().Abac.CheckAsync(new AbacCheck("api", "read", "internal-api-v1"));
        Assert.True(decision.Allowed);
        Assert.Equal("12", decision.MatchedPolicies[0].Id);
        Assert.Null(decision.MatchedPolicies[0].Effect);
        Assert.Null(decision.MatchedPolicies[0].Priority);
        Assert.Equal("81", decision.MatchedPolicies[1].Id);
        Assert.Equal("allow", decision.MatchedPolicies[1].Effect);
        Assert.Equal(10, decision.MatchedPolicies[1].Priority);
        Assert.Equal("019d6190-9bba-7b5f-a0a5-07a6d10184d2", decision.UserId);
    }

    [Fact]
    public async Task AbacAttributeDefinitionsMatchTheServersShape()
    {
        _server.On("/orgs/acme/api/v1/abac/attribute-definitions", Reply.Json("""
            {"data":[{"id":7,"name":"Department","slug":"department","description":null,"attributeType":"user","dataType":"string",
                      "validationRules":null,"defaultValue":"none","isRequired":true,"isSystem":false,"builtIn":false,
                      "createdAt":"2026-11-27T10:00:00+00:00","updatedAt":null}],
             "pagination":{"total":1,"page":1,"limit":1,"totalPages":1,"hasNextPage":false,"hasPreviousPage":false}}
            """));

        var definition = Assert.Single(await Lumo().Abac.AttributeDefinitionsAsync());
        Assert.Equal("7", definition.Id);
        Assert.Equal("department", definition.Slug);
        Assert.True(definition.IsRequired);
        Assert.False(definition.IsSystem);
        Assert.False(definition.BuiltIn);
        Assert.Equal("none", definition.DefaultValue.GetString());
        Assert.Equal(new DateTimeOffset(2026, 11, 27, 10, 0, 0, TimeSpan.Zero), definition.CreatedAt);
        Assert.Null(definition.UpdatedAt);
    }

    [Fact]
    public async Task AConfidentialApplicationAuthenticatesItsOwnTokenExchange()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "A", expires_in = 600, issued_token_type = AuthResource.TokenTypeAccessToken }));
        var lumo = Lumo();
        var exchange = new TokenExchangeRequest("USER-TOKEN") { Resource = "https://orders.example.com", Scopes = new[] { "orders:read" } };

        // Without client authentication the exchange carries no credential of the application.
        await lumo.Auth.TokenExchangeAsync(exchange);
        Assert.Null(_server.Last.Header("Authorization"));
        Assert.False(_server.Last.Form().ContainsKey("client_id"));

        await lumo.Auth.TokenExchangeAsync(exchange with { Client = ClientAuthentication.SecretBasic("app id", "s3cr:et") });
        // RFC 6749 2.3.1: each part is form-encoded, then "id:secret" is Base64-encoded.
        Assert.Equal("Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("app+id:s3cr%3Aet")), _server.Last.Header("Authorization"));
        Assert.Null(_server.Last.Header("X-API-Key"));
        var form = _server.Last.Form();
        Assert.Equal("USER-TOKEN", form["subject_token"]);
        Assert.Equal("https://orders.example.com", form["resource"]);
        Assert.False(form.ContainsKey("client_secret"));

        await lumo.Auth.TokenExchangeAsync(exchange with { Client = ClientAuthentication.SecretPost("app", "sec") });
        Assert.Null(_server.Last.Header("Authorization"));
        Assert.Equal("app", _server.Last.Form()["client_id"]);
        Assert.Equal("sec", _server.Last.Form()["client_secret"]);

        var signed = 0;
        var jwt = ClientAuthentication.PrivateKeyJwt("app", () => "assertion-" + ++signed);
        await lumo.Auth.TokenExchangeAsync(exchange with { Client = jwt });
        await lumo.Auth.TokenExchangeAsync(exchange with { Client = jwt });
        form = _server.Last.Form();
        Assert.Equal("app", form["client_id"]);
        Assert.Equal(ClientAuthentication.AssertionTypeJwtBearer, form["client_assertion_type"]);
        Assert.Equal("assertion-2", form["client_assertion"]);
        Assert.False(form.ContainsKey("client_secret"));

        Assert.Throws<LumoAuthValidationException>(() => ClientAuthentication.SecretBasic("app", " "));
        Assert.Throws<LumoAuthValidationException>(() => ClientAuthentication.PrivateKeyJwt("", () => "x"));
        Assert.DoesNotContain("sec ", ClientAuthentication.SecretPost("app", "sec").ToString());
        Assert.Contains("ClientSecret = present", ClientAuthentication.SecretPost("app", "sec").ToString());
    }

    // ── agents ────────────────────────────────────────────────────────

    [Fact]
    public async Task AgentsAskMeRegisterInfo()
    {
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(new { allowed = true, action = "email:send", reason = "policy allows", audit_id = "aud_1" }));
        _server.On("/orgs/acme/api/v1/agents/me", Reply.Json(new { identity = new { id = "agent_1", name = "Bot" }, capabilities = new[] { "documents:read" }, workspace = new { id = "ws" } }));
        _server.On("/orgs/acme/api/v1/agents/register", Reply.Json(new { agent_id = "agent_1", client_id = "c", status = "active" }));
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "agent:1", agent_id = "agent_1", capabilities = new[] { "documents:read", "documents:write" }, budget_policy = new { max_tokens_per_day = 10, tokens_used_today = 10 }, roles = (string[]?)null }));
        var lumo = Lumo();
        var ask = await lumo.Agents.AskAsync("email:send", new { to = "cfo@acme.com" });
        Assert.True(ask.Allowed);
        Assert.Equal("aud_1", ask.AuditId);
        Assert.Equal("cfo@acme.com", _server.Last.Json().GetProperty("context").GetProperty("to").GetString());
        var me = await lumo.Agents.MeAsync();
        Assert.Equal("agent_1", me.Id);
        Assert.Equal(new[] { "documents:read" }, me.Capabilities);
        var registration = await lumo.Agents.RegisterAsync(new RegisterAgentRequest { Name = "Bot", ClientId = "c", Capabilities = new[] { "documents:read" }, JwksUri = "https://a/.well-known/jwks.json" });
        Assert.Equal("agent_1", registration.AgentId);
        Assert.Equal("https://a/.well-known/jwks.json", _server.Last.Json().GetProperty("jwks_uri").GetString());
        var info = await lumo.Agents.InfoAsync();
        Assert.True(info.IsAgent);
        Assert.Empty(info.Roles);
        Assert.True((await lumo.Agents.BudgetAsync()).Exhausted);
        Assert.Equal(new[] { "documents:read", "documents:write" }, await lumo.Agents.CapabilitiesAsync());
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.RegisterAsync(new RegisterAgentRequest { Name = "x" }));
    }

    // ── approvals ─────────────────────────────────────────────────────

    [Fact]
    public async Task ApprovalRequireApprovedDeniedAndTimeout()
    {
        _server.On("/orgs/acme/api/v1/agents/me/approvals", Reply.Json(new { status = "pending", approval_token = "apr_1", task_id = "t" }));
        _server.Queue("/orgs/acme/api/v1/agents/me/approvals/apr_1/status",
            Reply.Json(new { status = "pending" }),
            Reply.Json(new { status = "approved", approved_by = new { user_id = "u-ada" }, responded_at = "2026-10-08T10:00:00Z", impact = "high" }));
        // RequireAsync redeems the one use of the approval before it returns.
        _server.On("/orgs/acme/api/v1/agents/me/approvals/apr_1/redeem", Reply.Json(new { redeemed = true, use = 1, max_uses = 1, uses_remaining = 0 }));
        var lumo = Lumo();
        var fast = new WaitOptions(TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(5));
        var request = new ApprovalRequest { TaskId = "t", Reason = "Wire", OnBehalfOf = "ada@acme.com", Impact = ApprovalImpact.High, Meta = new { amount = 4500 } };
        var result = await lumo.Approvals.RequireAsync(request, fast);
        Assert.True(result.IsApproved);
        Assert.Equal("apr_1", result.Token);
        Assert.Equal("u-ada", result.ApprovedBy!.UserId);
        Assert.Null(result.ApprovedBy.Email);
        Assert.Equal(ApprovalImpact.High, result.Impact);
        Assert.Equal(new DateTimeOffset(2026, 10, 8, 10, 0, 0, TimeSpan.Zero), result.RespondedAt);
        Assert.Equal(1, result.Redemption!.Use);
        Assert.Equal(0, result.UsesRemaining);
        var created = _server.Requests[0].Json();
        Assert.Equal("high", created.GetProperty("impact").GetString());
        Assert.Equal(4500, created.GetProperty("meta").GetProperty("amount").GetInt32());

        _server.On("/orgs/acme/api/v1/agents/me/approvals/apr_1/status", Reply.Json(new { status = "denied", reason = "no" }));
        var denied = await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => lumo.Approvals.RequireAsync(request, fast));
        Assert.Equal("no", denied.Approval.Reason);

        _server.On("/orgs/acme/api/v1/agents/me/approvals/apr_1/status", Reply.Json(new { status = "pending" }));
        var timeout = await Assert.ThrowsAsync<LumoAuthApprovalTimeoutException>(() => lumo.Approvals.RequireAsync(request, new WaitOptions(TimeSpan.FromMilliseconds(1), TimeSpan.FromMilliseconds(20))));
        Assert.True(timeout.Approval.IsPending);
        Assert.Equal(ErrorCodes.ApprovalTimeout, timeout.Code);
    }

    [Fact]
    public async Task ApprovalCreateReturnsTheEmailFallbackWithoutAToken()
    {
        _server.On("/orgs/acme/api/v1/agents/me/approvals", Reply.Json(202, new { status = "email_fallback_sent", message = "The user has no enrolled push device. An approval email was sent to them.", task_id = "t", impact = "high" }));
        var request = new ApprovalRequest { TaskId = "t", Reason = "Wire", OnBehalfOf = "ada@acme.com" };
        var created = await Lumo().Approvals.CreateAsync(request);
        Assert.True(created.IsEmailFallbackSent);
        Assert.Equal(ApprovalResult.StatusEmailFallbackSent, created.Status);
        Assert.Null(created.Token);
        Assert.False(created.IsApproved);
        Assert.Equal("t", created.TaskId);
        Assert.StartsWith("The user has no enrolled push device", created.Message);
    }

    [Fact]
    public async Task ApprovalRequireRaisesNotDeliveredOnTheEmailFallbackAndDoesNotPoll()
    {
        _server.On("/orgs/acme/api/v1/agents/me/approvals", Reply.Json(202, new { status = "email_fallback_sent", message = "sent", task_id = "t" }));
        var request = new ApprovalRequest { TaskId = "t", Reason = "Wire", OnBehalfOf = "ada@acme.com" };
        var e = await Assert.ThrowsAsync<LumoAuthApprovalNotDeliveredException>(() => Lumo().Approvals.RequireAsync(request, new WaitOptions(TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(5))));
        Assert.Equal(LumoAuthApprovalNotDeliveredException.ReasonEmailFallbackSent, e.Reason);
        Assert.Equal(ErrorCodes.ApprovalNotDelivered, e.Code);
        Assert.Equal("t", e.TaskId);
        Assert.Equal(202, e.StatusCode);
        Assert.Single(_server.Requests);
        Assert.DoesNotContain(_server.Requests, r => r.Path.EndsWith("/status", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ApprovalNoEnrolledDeviceRaisesNotDelivered()
    {
        _server.On("/orgs/acme/api/v1/agents/me/approvals", Reply.Json(428, new { error = "no_enrolled_device", message = "The user has no enrolled push device." }));
        var request = new ApprovalRequest { TaskId = "t", Reason = "Wire", OnBehalfOf = "ada@acme.com" };
        var created = await Assert.ThrowsAsync<LumoAuthApprovalNotDeliveredException>(() => Lumo().Approvals.CreateAsync(request));
        Assert.Equal(LumoAuthApprovalNotDeliveredException.ReasonNoEnrolledDevice, created.Reason);
        Assert.Equal(428, created.StatusCode);
        Assert.Equal("t", created.TaskId);
        Assert.Equal("The user has no enrolled push device.", created.Message);
        var required = await Assert.ThrowsAsync<LumoAuthApprovalNotDeliveredException>(() => Lumo().Approvals.RequireAsync(request));
        Assert.Equal(LumoAuthApprovalNotDeliveredException.ReasonNoEnrolledDevice, required.Reason);
        Assert.DoesNotContain(_server.Requests, r => r.Path.EndsWith("/status", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ApprovalOtherErrorsKeepTheirMapping()
    {
        _server.On("/orgs/acme/api/v1/agents/me/approvals", Reply.Json(403, new { error = "delegation_not_permitted", message = "no" }));
        var request = new ApprovalRequest { TaskId = "t", Reason = "Wire", OnBehalfOf = "ada@acme.com" };
        var e = await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => Lumo().Approvals.RequireAsync(request));
        Assert.Equal("delegation_not_permitted", e.Code);
    }

    // ── jit ───────────────────────────────────────────────────────────

    [Fact]
    public async Task JitEndpoints()
    {
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1", caep_session_id = "caep", expires_at = "2026-10-08T12:00:00+02:00" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Json(new { ok = true }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/evaluate", Reply.Json(new { result = "completed" }));
        _server.On("/orgs/acme/api/v1/jit/request", Reply.Json(new { request_id = "req_1", status = "approved", granted_ttl = 300, authorization_details = new { type = "file_access" } }));
        _server.On("/orgs/acme/api/v1/jit/request/req_1/status", Reply.Json(new { request_id = "req_1", status = "pending" }));
        _server.On("/orgs/acme/api/v1/jit/request/req_1/token", Reply.Json(new { access_token = "jit-token", expires_in = 300 }));
        _server.On("/orgs/acme/api/v1/jit/pending", Reply.Json(new { pending_requests = new[] { new { request_id = "req_2", status = "pending" } }, count = 1, data = new[] { new { request_id = "req_2", status = "pending" } }, pagination = new { total = 1 } }));
        var lumo = Lumo();
        var task = await lumo.Jit.CreateTaskAsync(CreateTaskRequest.Named("Analyse").OnBehalfOfUser("ada@acme.com"));
        Assert.Equal("task_1", task.TaskId);
        Assert.Equal(new DateTimeOffset(2026, 10, 8, 10, 0, 0, TimeSpan.Zero), task.ExpiresAt);
        Assert.Equal("ada@acme.com", _server.Last.Json().GetProperty("on_behalf_of").GetString());
        var request = await lumo.Jit.RequestAsync(new PermissionRequest("task_1", new { type = "file_access", actions = new[] { "read" } }) { Justification = "why", Ttl = 5000 });
        Assert.True(request.IsApproved);
        Assert.Equal("file_access", request.AuthorizationDetails["type"].GetString());
        var sent = _server.Last.Json();
        Assert.Equal(900, sent.GetProperty("requested_ttl").GetInt32());
        Assert.Equal("why", sent.GetProperty("justification").GetString());
        Assert.True((await lumo.Jit.StatusAsync("req_1")).IsPending);
        Assert.Equal("jit-token", (await lumo.Jit.TokenAsync("req_1")).AccessToken);
        Assert.Equal("req_2", Assert.Single(await lumo.Jit.PendingAsync()).RequestId);
        _server.On("/orgs/acme/api/v1/jit/pending", Reply.Json(new[] { new { request_id = "req_3", status = "pending" } }));
        Assert.Equal("req_3", Assert.Single(await lumo.Jit.PendingAsync()).RequestId);
        _server.On("/orgs/acme/api/v1/jit/pending", Reply.Json(new { pending_requests = Array.Empty<object>(), count = 0, data = Array.Empty<object>() }));
        Assert.Empty(await lumo.Jit.PendingAsync());
        Assert.Equal("completed", (await lumo.Jit.EvaluateTaskAsync("task_1", new EvaluateTaskRequest(TaskResult.Failed, "boom")))["result"].GetString());
        Assert.Equal("failed", _server.Last.Json().GetProperty("result").GetString());
        await lumo.Jit.CompleteTaskAsync("task_1");
        Assert.Equal("/orgs/acme/api/v1/jit/task/task_1/complete", _server.Last.Path);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Jit.RequestAsync(new PermissionRequest("task_1", new { })));
    }

    // ── auth ──────────────────────────────────────────────────────────

    [Fact]
    public void AuthorizationUrl()
    {
        var url = Lumo().Auth.AuthorizationUrl(new AuthorizationUrlRequest("cid", "https://app/cb") { State = "s t", CodeChallenge = "ch", Prompt = "consent", Extra = new Dictionary<string, string> { ["audience"] = "x" } });
        Assert.StartsWith(Url + "/orgs/acme/api/v1/oauth/authorize?response_type=code&client_id=cid&redirect_uri=https%3A%2F%2Fapp%2Fcb&scope=openid%20profile%20email&state=s%20t&code_challenge=ch&code_challenge_method=S256&prompt=consent&audience=x", url);
        Assert.Throws<LumoAuthValidationException>(() => Lumo().Auth.AuthorizationUrl(new AuthorizationUrlRequest("", "https://app/cb")));
    }

    [Fact]
    public async Task TokenGrantsAuthenticateThroughTheFormBody()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "at", refresh_token = "rt", token_type = "Bearer", expires_in = 60, scope = "a b" }));
        var lumo = Lumo();
        var token = await lumo.Auth.ExchangeCodeAsync(new CodeExchangeRequest("code", "https://app/cb", "cid") { ClientSecret = "sec", CodeVerifier = "ver" });
        Assert.Equal(new[] { "a", "b" }, token.Scopes);
        var form = _server.Last.Form();
        Assert.Equal("authorization_code", form["grant_type"]);
        Assert.Equal("ver", form["code_verifier"]);
        Assert.Equal("sec", form["client_secret"]);
        Assert.Null(_server.Last.Header("X-API-Key"));
        Assert.Null(_server.Last.Header("Authorization"));
        Assert.StartsWith("application/x-www-form-urlencoded", _server.Last.Header("Content-Type"));

        await lumo.Auth.ClientCredentialsAsync("c", "s", new[] { "x" });
        Assert.Equal("client_credentials", _server.Last.Form()["grant_type"]);
        Assert.Equal("x", _server.Last.Form()["scope"]);

        await lumo.Auth.RefreshTokenAsync(new RefreshTokenRequest("rt", "c", "s"));
        Assert.Equal("refresh_token", _server.Last.Form()["grant_type"]);

        await lumo.Auth.TokenExchangeAsync(new TokenExchangeRequest("subj") { ActorToken = "act", Audience = "urn:mcp:x", Scopes = new[] { "read" } });
        form = _server.Last.Form();
        Assert.Equal(AuthResource.GrantTypeTokenExchange, form["grant_type"]);
        Assert.Equal(AuthResource.TokenTypeAccessToken, form["subject_token_type"]);
        Assert.Equal(AuthResource.TokenTypeAccessToken, form["actor_token_type"]);
        Assert.Equal("urn:mcp:x", form["audience"]);

        // An ID token (or workload JWT) is declared as such; the actor default stays access_token.
        await lumo.Auth.TokenExchangeAsync(new TokenExchangeRequest("idt") { SubjectTokenType = AuthResource.TokenTypeIdToken, ActorToken = "act" });
        form = _server.Last.Form();
        Assert.Equal(AuthResource.TokenTypeIdToken, form["subject_token_type"]);
        Assert.Equal(AuthResource.TokenTypeAccessToken, form["actor_token_type"]);
        Assert.False(form.ContainsKey("resource"));

        // The RFC 8707 resource indicator binds the delegated token's aud.
        await lumo.Delegation.ExchangeForResourceAsync("subj", "act", "https://api.example.com", new[] { "read" });
        form = _server.Last.Form();
        Assert.Equal("https://api.example.com", form["resource"]);
        Assert.Equal("read", form["scope"]);

        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { token_type = "Bearer" }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.ClientCredentialsAsync("c", "s"));
    }

    [Fact]
    public async Task RevokeAndUserInfo()
    {
        _server.On("/orgs/acme/api/v1/oauth/revoke", Reply.Empty(200));
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "u1", email = "a@b.c", roles = new[] { "admin" }, department = "eng" }));
        var lumo = Lumo();
        await lumo.Auth.RevokeAsync(RevokeRequest.ForRefreshToken("rt", "c", "s"));
        Assert.Equal("refresh_token", _server.Last.Form()["token_type_hint"]);
        Assert.Null(_server.Last.Header("X-API-Key"));
        var me = await lumo.Auth.UserInfoAsync("user-token");
        Assert.Equal("Bearer user-token", _server.Last.Header("Authorization"));
        Assert.Equal("eng", me.Claim("department")!.Value.GetString());
        Assert.False(me.IsAgent);
        await lumo.Auth.UserInfoAsync();
        Assert.Equal("test-key", _server.Last.Header("X-API-Key"));
    }

    [Fact]
    public async Task McpTokenExchangesTheBearerToken()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "mcp-token", token_type = "Bearer", expires_in = 300, scope = "read" }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "agent-token");
        var token = await lumo.Mcp.TokenDetailedAsync("https://mcp.example.com/mcp");
        Assert.Equal("mcp-token", token.AccessToken);
        Assert.Equal(new[] { "read" }, token.Scopes);
        var form = _server.Last.Form();
        Assert.Equal("agent-token", form["subject_token"]);
        Assert.Equal("https://mcp.example.com/mcp", form["resource"]);
        Assert.Equal("https://mcp.example.com/mcp", form["audience"]);
        await lumo.Mcp.TokenAsync("http://localhost:8080/mcp");
        Assert.Equal("http://localhost:8080/mcp", _server.Last.Form()["resource"]);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => Lumo().Mcp.TokenAsync("https://mcp.example.com/mcp"));
    }

    [Theory]
    [InlineData("urn:mcp:financial-data")]
    [InlineData("server_123")]
    [InlineData("ftp://mcp.example.com/mcp")]
    [InlineData("https://mcp.example.com/mcp#frag")]
    [InlineData("/mcp")]
    [InlineData(" ")]
    public async Task McpTokenRefusesAServerIdThatIsNotAnHttpUrl(string serverId)
    {
        var lumo = _server.NewClient(configure: o => o.AccessToken = "agent-token");
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Mcp.TokenAsync(serverId));
        Assert.Contains("https URL", e.Message);
        Assert.Contains("RFC 8707", e.Message);
        Assert.Empty(_server.Requests);
    }

    private const string ToolPath = "/orgs/acme/api/v1/mcp/servers/mcp_0123456789abcdef01234567/tools/authorize";

    [Fact]
    public async Task McpAuthorizeToolAllowsAndSendsTheContractBody()
    {
        _server.On(ToolPath, Reply.Json(new
        {
            allowed = true,
            subject = new { type = "user", id = "5f0c-user" },
            resource = new { type = "mcp_tool", id = "mcp_0123456789abcdef01234567/search_web" },
        }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "mcp-server-cc-token");
        var decision = await lumo.Mcp.AuthorizeToolAsync("mcp_0123456789abcdef01234567", McpSubjectType.User, "5f0c-user", "search_web");
        Assert.True(decision.Allowed);
        Assert.Equal("user", decision.Subject!.Type);
        Assert.Equal("5f0c-user", decision.Subject.Id);
        Assert.Equal("mcp_tool", decision.Resource!.Type);
        Assert.Equal("mcp_0123456789abcdef01234567/search_web", decision.Resource.Id);
        Assert.True(decision.Raw.GetProperty("allowed").GetBoolean());
        var request = _server.Only;
        Assert.Equal("POST", request.Method);
        Assert.Equal(ToolPath, request.Path);
        Assert.Equal("Bearer mcp-server-cc-token", request.Header("Authorization"));
        Assert.Null(request.Header("X-API-Key"));
        Assert.StartsWith("application/json", request.Header("Content-Type"));
        var body = request.Json();
        Assert.Equal("user", body.GetProperty("subject").GetProperty("type").GetString());
        Assert.Equal("5f0c-user", body.GetProperty("subject").GetProperty("id").GetString());
        Assert.Equal("search_web", body.GetProperty("tool").GetString());
        Assert.Equal(2, body.EnumerateObject().Count());
        Assert.Equal(2, body.GetProperty("subject").EnumerateObject().Count());
    }

    [Fact]
    public async Task McpAuthorizeToolUrlEncodesTheServerId()
    {
        _server.On("/orgs/acme/api/v1/mcp/servers/mcp%20a%3Fb/tools/authorize", Reply.Json(new { allowed = true }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "cc");
        Assert.True((await lumo.Mcp.AuthorizeToolAsync("mcp a?b", McpSubjectType.Agent, "agent_agt_1", "t")).Allowed);
        Assert.Equal("/orgs/acme/api/v1/mcp/servers/mcp%20a%3Fb/tools/authorize", _server.Only.Path);
        Assert.Equal("agent", _server.Only.Json().GetProperty("subject").GetProperty("type").GetString());
        Assert.Equal("agent_agt_1", _server.Only.Json().GetProperty("subject").GetProperty("id").GetString());
    }

    [Fact]
    public async Task McpAuthorizeToolDenyIsADecisionNotAnException()
    {
        _server.On(ToolPath, Reply.Json(403, new
        {
            allowed = false,
            subject = new { type = "agent", id = "agt_1" },
            resource = new { type = "mcp_tool", id = "mcp_0123456789abcdef01234567/delete_all" },
        }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "cc");
        var decision = await lumo.Mcp.AuthorizeToolAsync("mcp_0123456789abcdef01234567", McpSubjectType.Agent, "agt_1", "delete_all");
        Assert.False(decision.Allowed);
        Assert.Equal("agt_1", decision.Subject!.Id);
        Assert.Equal("mcp_0123456789abcdef01234567/delete_all", decision.Resource!.Id);
    }

    [Theory]
    [InlineData("insufficient_scope")]
    [InlineData("forbidden")]
    public async Task McpAuthorizeToolOtherForbiddenResponsesThrow(string code)
    {
        _server.On(ToolPath, Reply.Json(403, new { error = code, error_description = "no" }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "cc");
        var e = await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(
            () => lumo.Mcp.AuthorizeToolAsync("mcp_0123456789abcdef01234567", McpSubjectType.User, "u", "t"));
        Assert.Equal(403, e.StatusCode);
        Assert.Equal(code, e.Code);
    }

    [Fact]
    public async Task McpAuthorizeToolMapsErrorStatuses()
    {
        var lumo = _server.NewClient(configure: o => o.AccessToken = "cc");
        Task<McpToolDecision> Call() => lumo.Mcp.AuthorizeToolAsync("mcp_0123456789abcdef01234567", McpSubjectType.User, "u", "t");
        _server.On(ToolPath, Reply.Json(403, new { allowed = true, error = "forbidden" }));
        await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(Call);
        _server.On(ToolPath, Reply.Json(404, new { error = "not_found" }));
        await Assert.ThrowsAsync<LumoAuthNotFoundException>(Call);
        _server.On(ToolPath, Reply.Json(401, new { error = "invalid_token" }));
        Assert.Equal("invalid_token", (await Assert.ThrowsAsync<LumoAuthAuthenticationException>(Call)).Code);
        _server.On(ToolPath, Reply.Json(400, new { error = "invalid_request" }));
        Assert.Equal(400, (await Assert.ThrowsAsync<LumoAuthApiException>(Call)).StatusCode);
        _server.On(ToolPath, Reply.Json(429, new { error = "too_many_requests" }).Header("Retry-After", "7"));
        Assert.Equal(TimeSpan.FromSeconds(7), (await Assert.ThrowsAsync<LumoAuthRateLimitException>(Call)).RetryAfter);
    }

    [Theory]
    [InlineData("mcp_1", "robot", "u", "t")]
    [InlineData("mcp_1", "user", " ", "t")]
    [InlineData(" ", "user", "u", "t")]
    [InlineData("https://mcp.example.com/mcp", "user", "u", "t")]
    [InlineData("mcp:1", "user", "u", "t")]
    [InlineData("mcp#1", "user", "u", "t")]
    [InlineData("mcp*", "user", "u", "t")]
    [InlineData("mcp_1", "user", "u", "")]
    [InlineData("mcp_1", "user", "u", "a/b")]
    [InlineData("mcp_1", "user", "u", "a:b")]
    [InlineData("mcp_1", "user", "u", "a#b")]
    [InlineData("mcp_1", "user", "u", "*")]
    public async Task McpAuthorizeToolValidatesBeforeSending(string serverId, string subjectType, string subjectId, string tool)
    {
        var lumo = _server.NewClient(configure: o => o.AccessToken = "cc");
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Mcp.AuthorizeToolAsync(serverId, subjectType, subjectId, tool));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Mcp.AuthorizeToolAsync("mcp_1", "user", "u", new string('x', 81)));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task McpAuthorizeToolAcceptsAnEightyCharacterTool()
    {
        _server.On("/orgs/acme/api/v1/mcp/servers/mcp_1/tools/authorize", Reply.Json(new { allowed = true }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "cc");
        Assert.True((await lumo.Mcp.AuthorizeToolAsync("mcp_1", "user", "u", new string('x', 80))).Allowed);
    }

    private const string AgentToolPath = "/orgs/acme/api/v1/agents/me/mcp/authorize";

    [Fact]
    public async Task AgentAuthorizeMcpToolAllowsAndSendsTheContractBody()
    {
        _server.On(AgentToolPath, Reply.Json(new { allowed = true, agent_id = "agt_1", resource = new { type = "mcp_tool", id = "mcp_1/search" } }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "agk_live_key");
        var decision = await lumo.Agents.AuthorizeMcpToolAsync("mcp_1", "search");
        Assert.True(decision.Allowed);
        Assert.Equal("agt_1", decision.AgentId);
        Assert.Equal("mcp_tool", decision.Resource!.Type);
        Assert.Equal("mcp_1/search", decision.Resource.Id);
        var request = _server.Only;
        Assert.Equal("POST", request.Method);
        Assert.Equal(AgentToolPath, request.Path);
        Assert.Equal("Bearer agk_live_key", request.Header("Authorization"));
        var body = request.Json();
        Assert.Equal("mcp_1", body.GetProperty("server_id").GetString());
        Assert.Equal("search", body.GetProperty("tool").GetString());
        Assert.Equal(2, body.EnumerateObject().Count());
    }

    [Fact]
    public async Task AgentAuthorizeMcpToolDenyAndErrors()
    {
        var lumo = _server.NewClient(configure: o => o.AccessToken = "agent-token");
        _server.On(AgentToolPath, Reply.Json(403, new { allowed = false, agent_id = "agt_1", resource = new { type = "mcp_tool", id = "mcp_1/delete" } }));
        var denied = await lumo.Agents.AuthorizeMcpToolAsync("mcp_1", "delete");
        Assert.False(denied.Allowed);
        Assert.Equal("agt_1", denied.AgentId);
        _server.On(AgentToolPath, Reply.Json(403, new { error = "agent_required", message = "agent credential required" }));
        Assert.Equal("agent_required", (await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => lumo.Agents.AuthorizeMcpToolAsync("mcp_1", "delete"))).Code);
        _server.On(AgentToolPath, Reply.Json(404, new { error = "unknown_server" }));
        Assert.Equal("unknown_server", (await Assert.ThrowsAsync<LumoAuthNotFoundException>(() => lumo.Agents.AuthorizeMcpToolAsync("mcp_9", "delete"))).Code);
        _server.On(AgentToolPath, Reply.Json(400, new { error = "invalid_request" }));
        await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.Agents.AuthorizeMcpToolAsync("mcp_1", "delete"));
        _server.Reset();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.AuthorizeMcpToolAsync("", "t"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.AuthorizeMcpToolAsync("https://mcp.example.com/mcp", "t"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.AuthorizeMcpToolAsync("mcp_1", " "));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.AuthorizeMcpToolAsync("mcp_1", "a*"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.AuthorizeMcpToolAsync("mcp_1", new string('x', 81)));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public void ModelsDecodeLeniently()
    {
        var info = Internal.Json.Convert<UserInfo>(JsonDocument.Parse("""{"sub":"u","roles":null,"capabilities":["x"],"budget_policy":null}""").RootElement, "t")!;
        Assert.Empty(info.Roles);
        Assert.Equal(new[] { "x" }, info.Capabilities);
        Assert.Null(info.BudgetPolicy);
        Assert.Equal("u", info.Raw.GetProperty("sub").GetString());
        var approval = Internal.Json.Convert<ApprovalResult>(JsonDocument.Parse("""{"status":"approved","impact":"extreme","expires_at":"not a date"}""").RootElement, "t")!;
        Assert.Equal(ApprovalImpact.Medium, approval.Impact);
        Assert.Null(approval.ExpiresAt);
        Assert.Equal("critical", ApprovalImpact.Critical.ToWire());
        Assert.Equal(ApprovalImpact.Low, ApprovalImpactConverter.Parse("LOW"));
    }
}
