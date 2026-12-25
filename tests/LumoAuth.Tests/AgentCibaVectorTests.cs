using System.Text.Json;
using System.Text.Json.Nodes;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary><c>vectors/agent-ciba.json</c>: an agent asks a named user for authorization and collects the token.</summary>
public sealed class AgentCibaVectorTests
{
    private const string Start = "/orgs/acme/api/v1/oauth/bc-authorize";
    private const string Token = "/orgs/acme/api/v1/oauth/token";
    private const string ClientCredentials = "{\"access_token\":\"AGENT_ACCESS_TOKEN\",\"token_type\":\"Bearer\",\"expires_in\":3600}";

    private readonly FakeServer _server = new();

    private static JsonElement Vector() => ContractFiles.Load("vectors/agent-ciba.json");

    private IEnumerable<Recorded> Polls => _server.Requests.Where(r => r.Path == Token && r.Form().GetValueOrDefault("grant_type") == "urn:openid:params:grant-type:ciba");

    /// <summary>The token endpoint: the agent's own token for client credentials, and <paramref name="poll"/> for the CIBA grant.</summary>
    private void TokenEndpoint(Func<Recorded, Reply> poll)
        => _server.On(Token, r => r.Form().GetValueOrDefault("grant_type") == "client_credentials" ? Reply.Json(ClientCredentials) : poll(r));

    private static UserAuthorizationRequest Request(JsonElement input) => new()
    {
        LoginHint = input.TryGetProperty("login_hint", out var login) && login.ValueKind == JsonValueKind.String ? login.GetString() : null,
        IdTokenHint = input.TryGetProperty("id_token_hint", out var idToken) && idToken.ValueKind == JsonValueKind.String ? idToken.GetString() : null,
        AuthorizationDetails = input.TryGetProperty("authorization_details", out var details) && details.ValueKind != JsonValueKind.Null ? details : null,
        BindingMessage = input.TryGetProperty("binding_message", out var message) ? message.GetString() : null,
        RequestedExpiry = input.TryGetProperty("requested_expiry", out var expiry) ? expiry.GetInt32() : null,
        RequestedTtl = input.TryGetProperty("requested_ttl", out var ttl) ? ttl.GetInt32() : null,
    };

    private static readonly UserAuthorizationRequest Simple = new() { LoginHint = "ada@acme.com", AuthorizationDetails = new { type = "email_access", actions = new[] { "send" } } };

    [SkippableFact]
    public async Task TheStartSendsTheFormOfTheVectorWithTheAgentsToken()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var testCase = Vector().GetProperty("start_case");
        TokenEndpoint(_ => Reply.Json(400, new { error = "authorization_pending" }));
        _server.On(Start, Reply.Json(testCase.GetProperty("answer").GetRawText()));
        using var agent = _server.NewAgent();

        var started = await agent.StartUserAuthorizationAsync(Request(testCase.GetProperty("input")));

        var request = _server.Requests.Single(r => r.Path == Start);
        Assert.Equal("POST", request.Method);
        Assert.Equal(testCase.GetProperty("authorization_header").GetString(), request.Header("Authorization"));
        var form = request.Form();
        var expected = testCase.GetProperty("form");
        Assert.Equal(expected.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal), form.Keys.OrderBy(n => n, StringComparer.Ordinal));
        foreach (var member in expected.EnumerateObject())
        {
            if (member.Name == "authorization_details")
            {
                Assert.True(JsonNode.DeepEquals(JsonNode.Parse(member.Value.GetString()!), JsonNode.Parse(form[member.Name]!)), form[member.Name]);
            }
            else
            {
                Assert.Equal(member.Value.GetString(), form[member.Name]);
            }
        }
        // The agent is the initiator: the form names no client and no scope.
        foreach (var never in new[] { "client_id", "client_secret", "agent_id", "scope" })
        {
            Assert.DoesNotContain(never, form.Keys);
        }
        var result = testCase.GetProperty("result");
        Assert.Equal(result.GetProperty("auth_req_id").GetString(), started.AuthReqId);
        Assert.Equal(result.GetProperty("expires_in").GetInt32(), started.ExpiresIn);
        Assert.Equal(result.GetProperty("interval").GetInt32(), started.Interval);

        // Only what the caller gave is sent. A list with exactly one object counts as that object.
        _server.On(Start, Reply.Json(new { auth_req_id = "r2" }));
        var second = await agent.StartUserAuthorizationAsync(new UserAuthorizationRequest { IdTokenHint = "ID.TOKEN", AuthorizationDetails = new[] { new { type = "email_access" } } });
        Assert.Equal(new[] { "authorization_details", "id_token_hint" }, _server.Last.Form().Keys.OrderBy(n => n, StringComparer.Ordinal));
        Assert.Equal("{\"type\":\"email_access\"}", _server.Last.Form()["authorization_details"]);
        // The defaults when the answer names none.
        Assert.Equal(300, second.ExpiresIn);
        Assert.Equal(5, second.Interval);

        // An answer without auth_req_id is no success.
        foreach (var body in new[] { "{}", "{\"auth_req_id\":\"\"}", "{\"auth_req_id\":7}", "[]" })
        {
            _server.On(Start, Reply.Json(body));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.StartUserAuthorizationAsync(Simple));
        }
    }

    [SkippableFact]
    public async Task AnInvalidStartIsRefusedBeforeAnyRequest()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        using var agent = _server.NewAgent();
        var ran = 0;
        foreach (var input in Vector().GetProperty("invalid_start_inputs").EnumerateArray())
        {
            var request = Request(input);
            if (!input.TryGetProperty("authorization_details", out _))
            {
                request = request with { AuthorizationDetails = new { type = "email_access" } }; // the case is about the hints
            }
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.StartUserAuthorizationAsync(request));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.RequireUserAuthorizationAsync(request));
            ran++;
        }
        Assert.True(ran >= 6);
        foreach (var request in new[]
                 {
                     Simple with { BindingMessage = new string('m', 256) },
                     Simple with { AuthorizationDetails = new { type = "" } },
                     Simple with { AuthorizationDetails = new { type = 7 } },
                     Simple with { AuthorizationDetails = "email_access" },
                     Simple with { RequestedExpiry = 0 },
                 })
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.StartUserAuthorizationAsync(request));
        }
        Assert.Empty(_server.Requests);
        // 255 characters are allowed.
        _server.On(Start, Reply.Json(new { auth_req_id = "r" }));
        await agent.StartUserAuthorizationAsync(Simple with { BindingMessage = new string('m', 255) });
    }

    [SkippableFact]
    public async Task EachPollCaseOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("poll_cases").EnumerateArray())
        {
            _server.Reset();
            var status = testCase.GetProperty("status").GetInt32();
            var body = testCase.GetProperty("body");
            TokenEndpoint(_ => Reply.Json(status, body.GetRawText()));
            using var agent = _server.NewAgent();
            var expected = testCase.GetProperty("poll").GetString()!;
            var error = body.TryGetProperty("error", out var code) ? code.GetString() : null;

            if (expected.StartsWith("pending", StringComparison.Ordinal))
            {
                var poll = await agent.PollUserAuthorizationAsync("9d1c5f2e6b");
                Assert.False(poll.IsComplete);
                Assert.Null(poll.Token);
                Assert.Equal(error == "slow_down" ? UserAuthorizationPoll.StatusSlowDown : UserAuthorizationPoll.StatusPending, poll.Status);
                Assert.Equal(body.TryGetProperty("error_description", out var description) ? description.GetString() : null, poll.Description);
            }
            else if (expected.Contains("ApprovalDenied", StringComparison.Ordinal))
            {
                await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => agent.PollUserAuthorizationAsync("9d1c5f2e6b"));
            }
            else if (expected.Contains("ApprovalTimeout", StringComparison.Ordinal))
            {
                await Assert.ThrowsAsync<LumoAuthApprovalTimeoutException>(() => agent.PollUserAuthorizationAsync("9d1c5f2e6b"));
            }
            else if (expected.Contains("LumoAuthApiError", StringComparison.Ordinal))
            {
                var thrown = await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => agent.PollUserAuthorizationAsync("9d1c5f2e6b"));
                Assert.Equal(error, thrown.Code);
            }
            else if (expected.Contains("LumoAuthValidationError", StringComparison.Ordinal))
            {
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.PollUserAuthorizationAsync("9d1c5f2e6b"));
            }
            else
            {
                var poll = await agent.PollUserAuthorizationAsync("9d1c5f2e6b");
                var token = poll.Token!;
                Assert.True(poll.IsComplete);
                Assert.Equal(UserAuthorizationPoll.StatusComplete, poll.Status);
                Assert.Equal(body.GetProperty("access_token").GetString(), token.AccessToken);
                Assert.Equal(body.GetProperty("token_type").GetString(), token.TokenType);
                Assert.Equal(body.GetProperty("expires_in").GetInt32(), token.ExpiresIn);
                Assert.Equal(body.GetProperty("jit_request_id").GetString(), token.JitRequestId);
                Assert.Equal(body.GetProperty("task_id").GetString(), token.TaskId);
                Assert.True(JsonNode.DeepEquals(JsonNode.Parse(body.GetProperty("authorization_details").GetRawText()), JsonNode.Parse(JsonSerializer.Serialize(token.AuthorizationDetails))));
                // The token is not in the debug form of the result.
                Assert.DoesNotContain(token.AccessToken, token.ToString());
                Assert.DoesNotContain(token.AccessToken, poll.ToString());
            }
            Assert.Single(Polls); // one poll is one request, also after an error
            ran++;
        }
        Assert.True(ran >= 7);
        using var other = _server.NewAgent();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => other.PollUserAuthorizationAsync(" "));
    }

    [SkippableFact]
    public async Task ThePollAuthenticatesAsTheAgentDoesForItsOwnTokens()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var forms = Vector().GetProperty("poll_forms").EnumerateArray().ToDictionary(f => f.GetProperty("credential").GetString()!, f => f);
        TokenEndpoint(_ => Reply.Json(400, new { error = "authorization_pending" }));

        // A client secret.
        using (var agent = _server.NewAgent(configure: o => { o.ClientId = "agt_report_bot"; o.ClientSecret = "AGENT_SECRET"; }))
        {
            await agent.PollUserAuthorizationAsync("9d1c5f2e6b");
            var expected = forms["client_secret"].GetProperty("form").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
            Assert.Equal(expected.OrderBy(p => p.Key, StringComparer.Ordinal), Polls.Single().Form().OrderBy(p => p.Key, StringComparer.Ordinal));
            Assert.Null(Polls.Single().Header("Authorization"));
            Assert.Single(_server.Requests); // a poll needs no token of the agent
        }

        // A private key: a new assertion for each request, and a DPoP proof when the agent has a signer.
        _server.Reset();
        TokenEndpoint(_ => Reply.Json(400, new { error = "authorization_pending" }));
        using (var signer = ClientAssertionSigner.Generate("ES256", keyId: "k1"))
        using (var dpop = DpopProofSigner.Generate())
        using (var agent = _server.NewAgent(configure: o => { o.ClientId = "agt_report_bot"; o.ClientSecret = null; o.ClientAssertionSigner = signer; o.Dpop = dpop; }))
        {
            await agent.PollUserAuthorizationAsync("9d1c5f2e6b");
            await agent.PollUserAuthorizationAsync("9d1c5f2e6b");
            var expected = forms["private_key_jwt"].GetProperty("form");
            var first = Polls.First().Form();
            var second = Polls.Last().Form();
            Assert.Equal(expected.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal), first.Keys.OrderBy(n => n, StringComparer.Ordinal));
            Assert.Equal(expected.GetProperty("client_assertion_type").GetString(), first["client_assertion_type"]);
            Assert.Equal("agt_report_bot", first["client_id"]);
            Assert.NotEqual(first["client_assertion"], second["client_assertion"]);
            Assert.Equal("agt_report_bot", Jwt.Claims(first["client_assertion"]!).GetProperty("sub").GetString());
            Assert.Null(Polls.First().Header("Authorization"));
            var proof = Polls.First().Header("DPoP");
            Assert.NotNull(proof);
            Assert.Equal("http://lumo.test" + Token, Jwt.Claims(proof!).GetProperty("htu").GetString());
            Assert.False(Jwt.Claims(proof!).TryGetProperty("ath", out _));
        }

        // An API key: the key is the client_id, and no token is requested.
        _server.Reset();
        TokenEndpoint(_ => Reply.Json(400, new { error = "authorization_pending" }));
        _server.On(Start, Reply.Json(new { auth_req_id = "9d1c5f2e6b" }));
        using (var agent = _server.NewAgent(configure: o => { o.ClientId = null; o.ClientSecret = null; o.ApiKey = "agk_3f0c9a"; }))
        {
            await agent.StartUserAuthorizationAsync(Simple);
            Assert.Equal("Bearer agk_3f0c9a", _server.Last.Header("Authorization"));
            Assert.DoesNotContain("client_id", _server.Last.Form().Keys);
            await agent.PollUserAuthorizationAsync("9d1c5f2e6b");
            var expected = forms["api_key"].GetProperty("form").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
            Assert.Equal(expected.OrderBy(p => p.Key, StringComparer.Ordinal), Polls.Single().Form().OrderBy(p => p.Key, StringComparer.Ordinal));
            Assert.Null(Polls.Single().Header("Authorization"));
            Assert.Null(Polls.Single().Header("DPoP"));
            Assert.Equal(2, _server.Requests.Count);
        }
    }

    [SkippableFact]
    public async Task RequireWaitsAndReturnsOnlyWithAToken()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var cases = Vector().GetProperty("poll_cases").EnumerateArray().ToList();
        JsonElement Body(string error) => cases.First(c => c.GetProperty("body").TryGetProperty("error", out var e) && e.GetString() == error).GetProperty("body");
        var approved = cases.First(c => c.GetProperty("body").TryGetProperty("access_token", out _)).GetProperty("body");
        var answers = new Queue<Reply>(new[]
        {
            Reply.Json(400, Body("authorization_pending").GetRawText()),
            Reply.Json(400, Body("slow_down").GetRawText()),
            Reply.Json(400, Body("authorization_pending").GetRawText()),
            Reply.Json(200, approved.GetRawText()),
        });
        TokenEndpoint(_ => answers.Dequeue());
        _server.On(Start, Reply.Json(new { auth_req_id = "9d1c5f2e6b", expires_in = 300, interval = 5 }));
        using var agent = _server.NewAgent();
        var time = new ManualTimeProvider();
        var seen = new List<string?>();
        UserAuthorizationStart? shown = null;

        var token = await agent.RequireUserAuthorizationAsync(Simple, new UserAuthorizationWaitOptions { TimeProvider = time, OnPending = seen.Add, OnStarted = s => shown = s });

        Assert.Equal("JIT.TOKEN.VALUE", token.AccessToken);
        Assert.Equal("jit_5f2e", token.JitRequestId);
        Assert.Equal(new[] { 5d, 5d, 10d, 10d }, time.Delays.Select(d => d.TotalSeconds));
        Assert.Equal(new[] { "Waiting for the user.", null, "Waiting for the user." }, seen);
        Assert.Equal("9d1c5f2e6b", shown!.AuthReqId);
        Assert.Equal(4, Polls.Count()); // no poll after the token answer
        // The start and every poll carry one trace ID.
        var traces = _server.Requests.Where(r => r.Path == Start || Polls.Contains(r)).Select(r => TraceContext.TraceIdOf(r.Header("traceparent")!)).Distinct().ToList();
        Assert.Single(traces);

        // A refusal, an expiry, another error and a 200 answer without a token end the wait with an error.
        foreach (var (body, status, type) in new (string, int, Type)[]
                 {
                     (Body("access_denied").GetRawText(), 400, typeof(LumoAuthApprovalDeniedException)),
                     (Body("expired_token").GetRawText(), 400, typeof(LumoAuthApprovalTimeoutException)),
                     (Body("invalid_grant").GetRawText(), 400, typeof(LumoAuthApiException)),
                     ("{\"token_type\":\"Bearer\"}", 200, typeof(LumoAuthValidationException)),
                 })
        {
            _server.Reset();
            TokenEndpoint(_ => Reply.Json(status, body));
            _server.On(Start, Reply.Json(new { auth_req_id = "r" }));
            var thrown = await Assert.ThrowsAnyAsync<LumoAuthException>(() => agent.RequireUserAuthorizationAsync(Simple, new UserAuthorizationWaitOptions { TimeProvider = new ManualTimeProvider() }));
            Assert.IsAssignableFrom(type, thrown);
            Assert.Single(Polls);
        }

        // Nobody answers: the wait ends when expires_in seconds have passed.
        _server.Reset();
        TokenEndpoint(_ => Reply.Json(400, new { error = "authorization_pending" }));
        _server.On(Start, Reply.Json(new { auth_req_id = "r", expires_in = 20, interval = 5 }));
        var clock = new ManualTimeProvider();
        await Assert.ThrowsAsync<LumoAuthApprovalTimeoutException>(() => agent.RequireUserAuthorizationAsync(Simple, new UserAuthorizationWaitOptions { TimeProvider = clock }));
        Assert.Equal(4, Polls.Count());

        // A transport error is an error of the call.
        _server.Reset();
        TokenEndpoint(_ => throw new HttpRequestException("connection refused"));
        _server.On(Start, Reply.Json(new { auth_req_id = "r" }));
        await Assert.ThrowsAsync<LumoAuthNetworkException>(() => agent.RequireUserAuthorizationAsync(Simple, new UserAuthorizationWaitOptions { TimeProvider = new ManualTimeProvider() }));
    }
}
