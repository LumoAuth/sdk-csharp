using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class AgentFeaturesTests
{
    private const string Api = "/orgs/acme/api/v1";
    private const string Traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    private readonly FakeServer _server = new();

    // ── traceparent ───────────────────────────────────────────────────

    [Fact]
    public async Task AskSendsTheTraceparentOfTheCall()
    {
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true, action = "invoice:refund" }));
        using var agent = _server.NewAgent();
        await agent.AskAsync("invoice:refund", new { id = "INV-1001" }, new AgentCallOptions { Traceparent = Traceparent });
        var ask = _server.Requests.Single(r => r.Path == Api + "/agents/ask");
        Assert.Equal(Traceparent, ask.Header("traceparent"));
        Assert.Equal("invoice:refund", ask.Json().GetProperty("action").GetString());

        _server.Reset();
        Assert.True(await agent.IsAllowedAsync("invoice:refund", null, new AgentCallOptions { Traceparent = Traceparent }));
        Assert.Equal(Traceparent, _server.Last.Header("traceparent"));
        _server.Reset();
        // Without the option the SDK starts a trace: the header is always present.
        await agent.AskAsync("invoice:refund");
        Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", _server.Last.Header("traceparent"));

        _server.On(Api + "/agents/me/mcp/authorize", Reply.Json(new { allowed = true, agent_id = "agt_1", resource = new { type = "mcp_tool", id = "mcp_1/search" } }));
        _server.Reset();
        await agent.AuthorizeMcpToolAsync("mcp_1", "search", new AgentCallOptions { Traceparent = Traceparent });
        Assert.Equal(Traceparent, _server.Last.Header("traceparent"));
    }

    [Theory]
    [InlineData("not-a-trace")]
    [InlineData("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("00-00000000000000000000000000000000-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")]
    public async Task AMalformedTraceparentIsIgnoredAndNeverSent(string traceparent)
    {
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        using var lumo = _server.NewClient();
        await lumo.Agents.AskAsync("a:b", null, new AgentCallOptions { Traceparent = traceparent });
        var sent = _server.Only.Header("traceparent");
        Assert.NotEqual(traceparent, sent);
        Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", sent);
    }

    // ── token vault ───────────────────────────────────────────────────

    [Fact]
    public async Task TheVaultListsConnectionsAndHandsOutAProviderToken()
    {
        _server.On(Api + "/agents/me/connections", Reply.Json(new
        {
            agent = new { agent_id = "agt_1", name = "inbox-agent", status = "active" },
            connections = new object[]
            {
                new { connection_id = "conn_1", name = "Google Workspace", provider = "google", provider_label = "Google", grant_mode = "authorization_code",
                      scopes = new[] { "openid", "email" }, user_delegated = true, machine_grant_status = (string?)null, linked_users = 12 },
                new { connection_id = "conn_2", name = "Slack bot", provider = "slack", provider_label = "Slack", grant_mode = "client_credentials",
                      scopes = Array.Empty<string>(), user_delegated = false, machine_grant_status = "not_established", linked_users = (int?)null },
            },
            data = Array.Empty<object>(),
        }));
        _server.On(Api + "/agents/me/connections/conn_1/token", Reply.Json(new { access_token = "ya29.provider-token", token_type = "Bearer", expires_at = "2026-07-01T13:45:00+00:00", scopes = new[] { "email" } }));
        using var agent = _server.NewAgent();
        var list = await agent.ListConnectionsAsync();
        Assert.Equal("agt_1", list.Agent.AgentId);
        Assert.Equal(2, list.Connections.Count);
        Assert.True(list.Connections[0].UserDelegated);
        Assert.Equal(12, list.Connections[0].LinkedUsers);
        Assert.Equal("not_established", list.Connections[1].MachineGrantStatus);
        Assert.Null(list.Connections[1].LinkedUsers);
        Assert.Equal("Bearer agent-token", _server.Requests.Single(r => r.Path == Api + "/agents/me/connections").Header("Authorization"));

        var token = await agent.GetConnectionTokenAsync("conn_1", "alice@acme.com");
        var sent = _server.Requests.Single(r => r.Path.EndsWith("/token", StringComparison.Ordinal) && r.Path.Contains("conn_1", StringComparison.Ordinal));
        Assert.Equal("POST", sent.Method);
        Assert.Equal("alice@acme.com", sent.Json().GetProperty("user_id").GetString());
        Assert.Equal("ya29.provider-token", token.AccessToken);
        Assert.Equal(new DateTimeOffset(2026, 7, 1, 13, 45, 0, TimeSpan.Zero), token.ExpiresAt);
        Assert.DoesNotContain("ya29", token.ToString(), StringComparison.Ordinal);

        // A machine connection: an empty body.
        _server.On(Api + "/agents/me/connections/conn_2/token", Reply.Json(new { access_token = "xoxb", token_type = "Bearer", expires_at = (string?)null, scopes = Array.Empty<string>() }));
        Assert.Null((await agent.GetConnectionTokenAsync("conn_2")).ExpiresAt);
        Assert.Equal("{}", _server.Last.Body);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.GetConnectionTokenAsync(" "));
    }

    [Fact]
    public async Task VaultRefusalsKeepLumoAuthsCode()
    {
        using var agent = _server.NewAgent();
        _server.On(Api + "/agents/me/connections/conn_1/token", Reply.Json(404, new { error = "grant_not_found" }));
        var missing = await Assert.ThrowsAsync<LumoAuthNotFoundException>(() => agent.GetConnectionTokenAsync("conn_1", "bob@acme.com"));
        Assert.Equal("grant_not_found", missing.Code);
        _server.On(Api + "/agents/me/connections/conn_1/token", Reply.Json(403, new { error = "agent_not_allowed" }));
        Assert.Equal("agent_not_allowed", (await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => agent.GetConnectionTokenAsync("conn_1"))).Code);
        _server.On(Api + "/agents/me/connections/conn_1/token", Reply.Json(409, new { error = "grant_revoked" }));
        Assert.Equal(409, (await Assert.ThrowsAsync<LumoAuthApiException>(() => agent.GetConnectionTokenAsync("conn_1"))).StatusCode);
        _server.On(Api + "/agents/me/connections/conn_1/token", Reply.Json(429, new { error = "budget_exceeded" }).Header("Retry-After", "30"));
        await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => agent.GetConnectionTokenAsync("conn_1"));
    }

    // ── workload attestation ──────────────────────────────────────────

    [Fact]
    public async Task AttestationSendsNoClientCredentialAndNarrowsTheScope()
    {
        _server.On(Api + "/agents/agt_1/attest", Reply.Json(new
        {
            access_token = "attested-token", token_type = "Bearer", expires_in = 900, scope = "invoices:read",
            identity = new { provider = "github", subject = "repo:acme/agent:ref:refs/heads/main", issuer = "https://token.actions.githubusercontent.com" },
        }));
        using var lumo = _server.NewClient();
        var result = await lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_1", "oidc-jwt") { Scopes = new[] { "invoices:read" } });
        var sent = _server.Only;
        Assert.Null(sent.Header("X-API-Key"));
        Assert.Null(sent.Header("Authorization"));
        Assert.Null(sent.Header("DPoP"));
        Assert.Equal("oidc-jwt", sent.Json().GetProperty("attestation_token").GetString());
        Assert.Equal("invoices:read", sent.Json().GetProperty("scope").GetString());
        Assert.Equal("attested-token", result.AccessToken);
        Assert.Equal(900, result.ExpiresIn);
        Assert.Equal("github", result.Identity["provider"].GetString());
        Assert.DoesNotContain("attested-token", result.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("oidc-jwt", new WorkloadAttestationRequest("agt_1", "oidc-jwt").ToString(), StringComparison.Ordinal);

        _server.Reset();
        await lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_1", "oidc-jwt"));
        Assert.False(_server.Only.Json().TryGetProperty("scope", out _));

        _server.On(Api + "/agents/agt_1/attest", Reply.Json(401, new { error = "attestation_rejected" }));
        Assert.Equal("attestation_rejected", (await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_1", "x")))).Code);
        _server.On(Api + "/agents/agt_1/attest", Reply.Json(429, new { error = "budget_exceeded" }));
        await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_1", "x")));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_1", "")));
    }

    [Fact]
    public async Task ADpopBoundAttestationRetriesOnceWithTheServersNonce()
    {
        using var dpop = DpopProofSigner.Generate();
        _server.Queue(Api + "/agents/agt_1/attest",
            Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "srv-nonce"),
            Reply.Json(new { access_token = "bound", token_type = "DPoP", expires_in = 900, identity = new { provider = "k8s" } }));
        using var lumo = _server.NewClient(apiKey: null, configure: o => { o.CredentialOptional = true; o.Dpop = dpop; });
        var result = await lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_1", "oidc-jwt"));
        Assert.Equal("DPoP", result.TokenType);
        Assert.Equal(2, _server.Requests.Count);
        Assert.False(Jwt.Claims(_server.Requests[0].Header("DPoP")!).TryGetProperty("nonce", out _));
        var retry = Jwt.Claims(_server.Requests[1].Header("DPoP")!);
        Assert.Equal("srv-nonce", retry.GetProperty("nonce").GetString());
        Assert.False(retry.TryGetProperty("ath", out _));
        Assert.Equal(_server.Requests[0].Body, _server.Requests[1].Body);
    }

    // ── private_key_jwt agent ─────────────────────────────────────────

    [Fact]
    public async Task APrivateKeyAgentSignsAnAssertionForEveryTokenRequest()
    {
        using var signer = ClientAssertionSigner.Generate("ES256", "agent-2026-11");
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "agent-token", token_type = "Bearer", expires_in = 3600 }));
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        using var agent = new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientId = "agt_0123", ClientAssertionSigner = signer, HttpClient = _server.Client });
        Assert.Equal("", agent.ClientSecret);
        await agent.AskAsync("a:b");
        await agent.AuthenticateAsync();
        var tokenRequests = _server.Requests.Where(r => r.Path == Api + "/oauth/token").ToArray();
        Assert.Equal(2, tokenRequests.Length);
        var assertions = tokenRequests.Select(r => r.Form()).ToArray();
        foreach (var form in assertions)
        {
            Assert.Equal("client_credentials", form["grant_type"]);
            Assert.Equal("agt_0123", form["client_id"]);
            Assert.Equal(ClientAssertionSigner.AssertionType, form["client_assertion_type"]);
            Assert.False(form.ContainsKey("client_secret"));
            var claims = Jwt.Claims(form["client_assertion"]);
            Assert.Equal("agt_0123", claims.GetProperty("iss").GetString());
            Assert.Equal(Url + Api, claims.GetProperty("aud").GetString());
            Assert.Equal("client-authentication+jwt", Jwt.Header(form["client_assertion"]).GetProperty("typ").GetString());
            Assert.True(Jws.Verify(Jws.Decode(form["client_assertion"]), signer.Jwk));
        }
        Assert.NotEqual(Jwt.Claims(assertions[0]["client_assertion"]).GetProperty("jti").GetString(), Jwt.Claims(assertions[1]["client_assertion"]).GetProperty("jti").GetString());
        Assert.Equal("agt_0123", Jwt.Claims(agent.CreateClientAssertion()).GetProperty("sub").GetString());
    }

    [Fact]
    public async Task ANonceRetryOfTheTokenRequestSignsANewAssertion()
    {
        // LumoAuth spends the assertion's jti on the first try, so the retry with the nonce needs a new assertion.
        using var signer = ClientAssertionSigner.Generate("ES256", "k");
        using var dpop = DpopProofSigner.Generate();
        _server.Queue(Api + "/oauth/token",
            Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "as-nonce"),
            Reply.Json(new { access_token = "bound", token_type = "DPoP", expires_in = 3600 }));
        using var agent = new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientId = "agt_k", ClientAssertionSigner = signer, Dpop = dpop, HttpClient = _server.Client });
        await agent.AuthenticateAsync();
        var attempts = _server.Requests.Where(r => r.Path == Api + "/oauth/token").ToArray();
        Assert.Equal(2, attempts.Length);
        var jtis = attempts.Select(a => Jwt.Claims(a.Form()["client_assertion"]).GetProperty("jti").GetString()).ToArray();
        Assert.NotEqual(jtis[0], jtis[1]);
        Assert.Equal("as-nonce", Jwt.Claims(attempts[1].Header("DPoP")!).GetProperty("nonce").GetString());
        Assert.NotEqual(Jwt.Claims(attempts[0].Header("DPoP")!).GetProperty("jti").GetString(), Jwt.Claims(attempts[1].Header("DPoP")!).GetProperty("jti").GetString());
        Assert.Equal("DPoP", agent.TokenType);
    }

    [Fact]
    public void APrivateKeyFromTheEnvironmentWinsOverALeftoverSecret()
    {
        using var key = JwtSigningKey.Generate("EdDSA");
        Environment.SetEnvironmentVariable(LumoAgentOptions.EnvPrivateKey, key.ExportPrivateKeyPem());
        Environment.SetEnvironmentVariable(LumoAgentOptions.EnvKeyId, "env-kid");
        Environment.SetEnvironmentVariable(LumoAgentOptions.EnvClientSecret, "leftover-secret");
        try
        {
            using var agent = new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientId = "agt_env" });
            Assert.Equal("", agent.ClientSecret);
            Assert.Equal("env-kid", agent.ClientAssertionSigner!.KeyId);
            Assert.Equal("EdDSA", agent.ClientAssertionSigner.Algorithm);
            // An option always wins over the environment (sdk-contract env.json): the key of the environment is not read.
            using var withSecret = new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientId = "agt_env", ClientSecret = "explicit" });
            Assert.Equal("explicit", withSecret.ClientSecret);
            Assert.Null(withSecret.ClientAssertionSigner);
            // Two methods in the options are still a configuration error.
            Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientId = "agt_env", ClientSecret = "explicit", PrivateKey = key.ExportPrivateKeyPem() }));
        }
        finally
        {
            Environment.SetEnvironmentVariable(LumoAgentOptions.EnvPrivateKey, null);
            Environment.SetEnvironmentVariable(LumoAgentOptions.EnvKeyId, null);
            Environment.SetEnvironmentVariable(LumoAgentOptions.EnvClientSecret, null);
        }
        using var plain = new LumoAgent(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientId = "a", ClientSecret = "s" });
        Assert.Throws<LumoAuthConfigException>(() => plain.CreateClientAssertion());
    }

    // ── DPoP agent ────────────────────────────────────────────────────

    [Fact]
    public async Task ADpopAgentBindsItsTokenAndProvesEveryRequest()
    {
        using var dpop = DpopProofSigner.Generate();
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "bound-token", token_type = "DPoP", expires_in = 3600 }));
        _server.Queue(Api + "/agents/ask",
            Reply.Json(401, new { error = "use_dpop_nonce" }).Header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"").Header("DPoP-Nonce", "rs-nonce"),
            Reply.Json(new { allowed = true }));
        using var agent = _server.NewAgent(configure: o => o.Dpop = dpop);
        Assert.True(await agent.IsAllowedAsync("a:b"));
        Assert.Equal("DPoP", agent.TokenType);

        var token = _server.Requests.Single(r => r.Path == Api + "/oauth/token");
        var tokenProof = Jwt.Claims(token.Header("DPoP")!);
        Assert.False(tokenProof.TryGetProperty("ath", out _));
        Assert.Equal(Url + Api + "/oauth/token", tokenProof.GetProperty("htu").GetString());

        var asks = _server.Requests.Where(r => r.Path == Api + "/agents/ask").ToArray();
        Assert.Equal(2, asks.Length);
        Assert.All(asks, a => Assert.Equal("DPoP bound-token", a.Header("Authorization")));
        Assert.Equal(DpopProofSigner.AccessTokenHash("bound-token"), Jwt.Claims(asks[0].Header("DPoP")!).GetProperty("ath").GetString());
        Assert.Equal("rs-nonce", Jwt.Claims(asks[1].Header("DPoP")!).GetProperty("nonce").GetString());
        Assert.Equal(dpop.Thumbprint, new LumoAuth.AAuth.Jwk
        {
            Kty = "EC",
            Crv = Jwt.Header(asks[1].Header("DPoP")!).GetProperty("jwk").GetProperty("crv").GetString(),
            X = Jwt.Header(asks[1].Header("DPoP")!).GetProperty("jwk").GetProperty("x").GetString(),
            Y = Jwt.Header(asks[1].Header("DPoP")!).GetProperty("jwk").GetProperty("y").GetString(),
        }.Thumbprint());

        // The MCP exchange is bound too.
        _server.Reset();
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "mcp-token", token_type = "DPoP", expires_in = 300 }));
        var mcp = await agent.Mcp.TokenDetailedAsync("https://mcp.example.com/mcp");
        Assert.Equal("DPoP", mcp.TokenType);
        Assert.NotNull(_server.Only.Header("DPoP"));
        Assert.Equal("https://mcp.example.com/mcp", _server.Only.Form()["resource"]);
    }

    [Fact]
    public async Task ATokenThatTheServerDidNotBindTravelsAsBearer()
    {
        using var dpop = DpopProofSigner.Generate();
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "plain-token", token_type = "Bearer", expires_in = 3600 }));
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        using var agent = _server.NewAgent(configure: o => o.Dpop = dpop);
        await agent.AskAsync("a:b");
        var ask = _server.Requests.Single(r => r.Path == Api + "/agents/ask");
        Assert.Equal("Bearer plain-token", ask.Header("Authorization"));
        Assert.Null(ask.Header("DPoP"));
    }
}
