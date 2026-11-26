using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// Personal Agent Protocol Session verification (<c>lumo.Poppy</c>). The contract cases
/// (<c>sdk-contract/vectors/poppy-verification.json</c>) fix the body that the SDK sends and what it
/// makes of each answer. The inline cases run even without the contract checkout.
/// </summary>
public class PoppyTests
{
    private const string VerifyPath = "/orgs/acme/api/v1/poppy/sessions/verify";
    private const string StatusPath = "/orgs/acme/api/v1/poppy/sessions/status";
    private const string EndPath = "/orgs/acme/api/v1/poppy/sessions/end";

    private const string ClientId = "shop-api";

    // Characters that percent-encoding would change: the credentials go on the wire as they are.
    private const string ClientSecret = "s3cr3t:/+%&ü";

    private static readonly string ExpectedBasic = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(ClientId + ":" + ClientSecret));

    private static readonly object VerifiedAnswer = new
    {
        active = true,
        client_id = "https://agent.example/agent.json",
        client_name = "Example Agent",
        user_id = "usr_Q7c1vK",
        agent_id = (string?)null,
        session = new Dictionary<string, object> { ["id"] = 4821, ["sid"] = "Yx2b7Qd_Kp8mR3vT1nWc4A", ["new"] = true, ["started_at"] = "2026-11-26T10:15:00+00:00" },
        signed_in = false,
        version = "1.0",
        extensions = new Dictionary<string, string>(),
    };

    private readonly FakeServer _server = new();

    /// <summary>A client that also holds an API key and a bearer token, to prove that neither is sent.</summary>
    private LumoAuthClient Lumo() => _server.NewClient(configure: o =>
    {
        o.AccessToken = "user-token";
        o.ClientId = ClientId;
        o.ClientSecret = ClientSecret;
    });

    private static bool HasContract => ContractFiles.Dir() is not null;

    private static JsonElement Vector() => ContractFiles.Load("vectors/poppy-verification.json");

    // ── contract vector ───────────────────────────────────────────────

    [SkippableFact]
    public async Task ContractRequestCases()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var vector = Vector();
        Assert.Equal(vector.GetProperty("forwarded_headers").EnumerateArray().Select(h => h.GetString()), PoppyResource.ForwardedHeaders);
        var cases = vector.GetProperty("request_cases");
        Assert.NotEqual(0, cases.GetArrayLength());
        foreach (var c in cases.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var origin = c.GetProperty("public_origin").GetString()!;
            var incoming = c.GetProperty("incoming");
            var method = incoming.GetProperty("method").GetString()!;
            var target = incoming.GetProperty("target").GetString()!;
            var headers = incoming.GetProperty("headers").EnumerateArray()
                .Select(pair => new KeyValuePair<string, string>(pair[0].GetString()!, pair[1].GetString()!)).ToList();
            var options = Options(c.GetProperty("options"));
            var expected = c.GetProperty("expected_body");

            // The pure builder.
            AssertJsonEqual(expected, Json.ToElement(PoppyResource.BuildVerifyBody(origin, method, target, headers, options)), $"{name}: BuildVerifyBody");

            // The same request on the wire, from the raw target and from a ready URL.
            _server.Reset();
            _server.On(VerifyPath, Reply.Json(VerifiedAnswer));
            Assert.True((await Lumo().Poppy.VerifyRequestAsync(origin, method, target, headers, options)).Active, name);
            AssertPoppyCall(_server.Only, VerifyPath, expected, name!);

            _server.Reset();
            var url = expected.GetProperty("url").GetString() + "?page=2#top";
            Assert.True((await Lumo().Poppy.VerifyRequestAsync(new PoppyRequest(method, url, headers), options)).Active, name);
            AssertPoppyCall(_server.Only, VerifyPath, expected, name + " (PoppyRequest)");
        }
    }

    [SkippableFact]
    public async Task ContractAnswerCases()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var cases = Vector().GetProperty("answer_cases");
        Assert.NotEqual(0, cases.GetArrayLength());
        var request = new PoppyRequest("GET", "https://shop.example.com/api/orders", new Dictionary<string, string> { ["Poppy-Session"] = "session.jwt", ["Poppy-Version"] = "1.0" });
        foreach (var c in cases.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var expect = c.GetProperty("expect");
            _server.Reset();
            _server.On(VerifyPath, ReplyOf(c.GetProperty("answer")));
            var outcome = expect.GetProperty("outcome").GetString();
            if (outcome == "error")
            {
                var error = await Assert.ThrowsAnyAsync<LumoAuthException>(() => Lumo().Poppy.VerifyRequestAsync(request));
                AssertErrorClass(expect, error, name);
                AssertPoppyCall(_server.Only, VerifyPath, null, name);
                continue;
            }
            var result = await Lumo().Poppy.VerifyRequestAsync(request);
            AssertPoppyCall(_server.Only, VerifyPath, null, name);
            AssertJsonEqual(c.GetProperty("answer").GetProperty("body"), result.Raw, $"{name}: Raw");
            if (outcome == "verified")
            {
                Assert.True(result.Active, name);
                Assert.Equal(expect.GetProperty("client_id").GetString(), result.ClientId);
                Assert.Equal(expect.GetProperty("client_name").GetString(), result.ClientName);
                Assert.Equal(expect.GetProperty("user_id").GetString(), result.UserId);
                Assert.Equal(expect.GetProperty("agent_id").GetString(), result.AgentId);
                Assert.Equal(expect.GetProperty("session_id").GetInt64(), result.Session!.Id);
                Assert.Equal(expect.GetProperty("sid").GetString(), result.Session.Sid);
                Assert.Equal(expect.GetProperty("session_new").GetBoolean(), result.Session.IsNew);
                Assert.Equal(ModelHelpers.ParseInstant(expect.GetProperty("started_at").GetString()), result.Session.StartedAt);
                Assert.NotNull(result.Session.StartedAt);
                Assert.Equal(expect.GetProperty("signed_in").GetBoolean(), result.SignedIn);
                Assert.Equal(expect.GetProperty("version").GetString(), result.Version);
                Assert.Equal(StringMap(expect.GetProperty("extensions")), result.Extensions);
                var account = expect.GetProperty("account");
                if (account.ValueKind == JsonValueKind.Null)
                {
                    Assert.Null(result.Account);
                }
                else
                {
                    Assert.Equal(account.GetProperty("sub").GetString(), result.Account!.Sub);
                    Assert.Equal(account.GetProperty("scope").GetString(), result.Account.Scope);
                    Assert.Equal(account.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()), result.Account.Scopes);
                    Assert.Equal(account.GetProperty("aud").EnumerateArray().Select(s => s.GetString()), result.Account.Aud);
                    Assert.Equal(account.GetProperty("exp").GetInt64(), result.Account.Exp);
                    Assert.Equal(account.GetProperty("token_type").GetString(), result.Account.TokenType);
                }
                Assert.Null(result.Error);
                Assert.Null(result.Response);
            }
            else
            {
                Assert.Equal("refused", outcome);
                Assert.False(result.Active, name);
                Assert.Equal(expect.GetProperty("error").GetString(), result.Error);
                Assert.Equal(expect.GetProperty("error_description").GetString(), result.ErrorDescription);
                Assert.Equal(expect.GetProperty("scope").GetString(), result.Scope);
                var relay = expect.GetProperty("relay");
                Assert.Equal(relay.GetProperty("status").GetInt32(), result.Response!.Status);
                Assert.Equal(StringMap(relay.GetProperty("headers")), result.Response.Headers);
                if (relay.GetProperty("body").ValueKind == JsonValueKind.Null)
                {
                    Assert.Null(result.Response.Body);
                }
                else
                {
                    AssertJsonEqual(relay.GetProperty("body"), result.Response.Body!.Value, $"{name}: relay body");
                }
                Assert.Null(result.Session);
                Assert.Null(result.ClientId);
                Assert.Null(result.Account);
                Assert.False(result.SignedIn);
            }
        }
    }

    [SkippableFact]
    public async Task ContractSessionStatusCases()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var cases = Vector().GetProperty("session_status_cases");
        Assert.NotEqual(0, cases.GetArrayLength());
        foreach (var c in cases.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var request = c.GetProperty("request");
            var expect = c.GetProperty("expect");
            _server.Reset();
            _server.On(StatusPath, ReplyOf(c.GetProperty("answer")));
            var status = await Lumo().Poppy.GetSessionStatusAsync(request.GetProperty("personal_agent").GetString()!, request.GetProperty("sid").GetString()!);
            AssertPoppyCall(_server.Only, StatusPath, request, name);
            Assert.Equal(expect.GetProperty("status").GetString(), status.Status);
            Assert.Equal(status.Status == "active", status.IsActive);
            Assert.Equal(expect.GetProperty("user_id").GetString(), status.UserId);
            Assert.Equal(expect.GetProperty("agent_id").GetString(), status.AgentId);
            Assert.Equal(expect.GetProperty("account").GetString(), status.Account);
            Assert.Equal(expect.GetProperty("signed_in").GetBoolean(), status.SignedIn);
            Assert.Equal(ModelHelpers.ParseInstant(expect.GetProperty("last_seen_at").GetString()), status.LastSeenAt);
            Assert.Equal(expect.GetProperty("last_seen_at").ValueKind == JsonValueKind.Null, status.LastSeenAt is null);
            AssertJsonEqual(c.GetProperty("answer").GetProperty("body"), status.Raw, $"{name}: Raw");
        }
    }

    [SkippableFact]
    public async Task ContractEndSessionCases()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var cases = Vector().GetProperty("end_session_cases");
        Assert.NotEqual(0, cases.GetArrayLength());
        foreach (var c in cases.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var request = c.GetProperty("request");
            var expect = c.GetProperty("expect");
            _server.Reset();
            _server.On(EndPath, ReplyOf(c.GetProperty("answer")));
            Task<bool> Call() => Lumo().Poppy.EndSessionAsync(request.GetProperty("personal_agent").GetString()!, request.GetProperty("sid").GetString()!);
            if (expect.TryGetProperty("error_class", out _))
            {
                AssertErrorClass(expect, await Assert.ThrowsAnyAsync<LumoAuthException>(Call), name);
            }
            else
            {
                Assert.Equal(expect.GetProperty("ended").GetBoolean(), await Call());
            }
            AssertPoppyCall(_server.Only, EndPath, request, name);
        }
    }

    // ── inline rules ──────────────────────────────────────────────────

    [Fact]
    public void BuildVerifyBodyFollowsTheRequestRules()
    {
        var headers = new[]
        {
            new KeyValuePair<string, string>("Host", "evil.example"),
            new KeyValuePair<string, string>("POPPY-SESSION", "jwt"),
            new KeyValuePair<string, string>("Poppy-Extensions", "a;v=\"1\""),
            new KeyValuePair<string, string>("Cookie", "sid=abc"),
            new KeyValuePair<string, string>("poppy-extensions", ""),
            new KeyValuePair<string, string>("poppy-extensions", "b;v=\"2\""),
            new KeyValuePair<string, string>("X-Forwarded-Host", "evil.example"),
        };
        var body = Json.ToElement(PoppyResource.BuildVerifyBody("https://shop.example.com//", "post", "/a%2Fb/../c//d?x=1#y", headers,
            new PoppyVerifyOptions { RequiredScope = " orders:read ", RequiredScopes = new[] { "orders:write", " " }, Resource = "https://shop.example.com", AllowReplay = true }));
        Assert.Equal("POST", body.GetProperty("method").GetString());
        Assert.Equal("https://shop.example.com/a%2Fb/../c//d", body.GetProperty("url").GetString());
        Assert.Equal(new[] { "poppy-session", "poppy-extensions" }, body.GetProperty("headers").EnumerateObject().Select(h => h.Name));
        Assert.Equal("jwt", body.GetProperty("headers").GetProperty("poppy-session").GetString());
        Assert.Equal("a;v=\"1\", b;v=\"2\"", body.GetProperty("headers").GetProperty("poppy-extensions").GetString());
        Assert.Equal("orders:read orders:write", body.GetProperty("required_scope").GetString());
        Assert.Equal("https://shop.example.com", body.GetProperty("resource").GetString());
        Assert.True(body.GetProperty("allow_replay").GetBoolean());

        // An absolute-form target loses its scheme and authority; nothing of it reaches the URL.
        var absolute = Json.ToElement(PoppyResource.BuildVerifyBody("https://shop.example.com", "GET", "http://internal-7.svc/api/cart?x=1", headers));
        Assert.Equal("https://shop.example.com/api/cart", absolute.GetProperty("url").GetString());
        Assert.Equal(3, absolute.EnumerateObject().Count());
        Assert.Equal("https://shop.example.com/", Json.ToElement(PoppyResource.BuildVerifyBody("https://shop.example.com", "GET", "http://internal-7.svc", headers)).GetProperty("url").GetString());
        Assert.Equal("https://shop.example.com/a/http://b", Json.ToElement(PoppyResource.BuildVerifyBody("https://shop.example.com", "GET", "/a/http://b", headers)).GetProperty("url").GetString());

        Assert.Throws<LumoAuthValidationException>(() => PoppyResource.BuildVerifyBody(" ", "GET", "/", headers));
        Assert.Throws<LumoAuthValidationException>(() => PoppyResource.BuildVerifyBody("https://shop.example.com", " ", "/", headers));
    }

    [Fact]
    public async Task VerifyRequestSendsBasicAndOnlyTheProtocolHeaders()
    {
        _server.On(VerifyPath, Reply.Json(VerifiedAnswer));
        var headers = new Dictionary<string, string>
        {
            ["Poppy-Session"] = "session.jwt",
            ["Poppy-Version"] = "1.0",
            ["Authorization"] = "Bearer agent.access.token",
            ["Cookie"] = "sid=abc",
            ["X-API-Key"] = "must-not-leave",
        };
        var who = await Lumo().Poppy.VerifyRequestAsync(new PoppyRequest("get", "https://shop.example.com/api/orders?page=2", headers), PoppyVerifyOptions.ForScopes("orders:read", "orders:write"));
        Assert.True(who.Active);
        Assert.Equal("https://agent.example/agent.json", who.ClientId);
        Assert.Equal(4821, who.Session!.Id);
        Assert.True(who.Session.IsNew);
        Assert.False(who.SignedIn);
        Assert.Null(who.Account);
        Assert.Empty(who.Extensions);

        var request = _server.Only;
        Assert.Equal("POST", request.Method);
        Assert.Equal(ExpectedBasic, request.Header("Authorization"));
        Assert.Null(request.Header("X-API-Key"));
        Assert.Null(request.Header("Cookie"));
        Assert.StartsWith("application/json", request.Header("Content-Type"));
        Assert.DoesNotContain("must-not-leave", request.Body);
        Assert.DoesNotContain("sid=abc", request.Body);
        Assert.DoesNotContain(ClientId, request.Body);
        var body = request.Json();
        Assert.Equal("GET", body.GetProperty("method").GetString());
        Assert.Equal("https://shop.example.com/api/orders", body.GetProperty("url").GetString());
        Assert.Equal("Bearer agent.access.token", body.GetProperty("headers").GetProperty("authorization").GetString());
        Assert.Equal(3, body.GetProperty("headers").EnumerateObject().Count());
        Assert.Equal("orders:read orders:write", body.GetProperty("required_scope").GetString());
        Assert.Equal(4, body.EnumerateObject().Count());
    }

    [Fact]
    public async Task MissingCredentialsFailBeforeAnyRequest()
    {
        var headers = new Dictionary<string, string> { ["Poppy-Session"] = "jwt" };
        foreach (var lumo in new[]
                 {
                     _server.NewClient(),
                     _server.NewClient(configure: o => o.ClientId = ClientId),
                     _server.NewClient(configure: o => { o.ClientId = " "; o.ClientSecret = ClientSecret; }),
                 })
        {
            var e = await Assert.ThrowsAsync<LumoAuthConfigException>(() => lumo.Poppy.VerifyRequestAsync(new PoppyRequest("GET", "https://shop.example.com/", headers)));
            Assert.Contains("poppy:verify", e.Message);
            await Assert.ThrowsAsync<LumoAuthConfigException>(() => lumo.Poppy.VerifyRequestAsync("https://shop.example.com", "GET", "/", headers));
            await Assert.ThrowsAsync<LumoAuthConfigException>(() => lumo.Poppy.GetSessionStatusAsync("https://agent.example/agent.json", "sid"));
            await Assert.ThrowsAsync<LumoAuthConfigException>(() => lumo.Poppy.EndSessionAsync("https://agent.example/agent.json", "sid"));
        }
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task ClientCredentialsAloneAreEnoughToBuildAClient()
    {
        _server.On(EndPath, Reply.Json(new { ended = true }));
        using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, OrgId = "acme", ClientId = ClientId, ClientSecret = ClientSecret, HttpClient = _server.Client });
        Assert.True(await lumo.Poppy.EndSessionAsync("https://agent.example/agent.json", "sid"));
        Assert.Equal(ExpectedBasic, _server.Only.Header("Authorization"));

        // A client for one user keeps the application's credentials for these calls.
        Assert.True(await lumo.WithAccessToken("user-token").Poppy.EndSessionAsync("https://agent.example/agent.json", "sid"));
        Assert.Equal(ExpectedBasic, _server.Last.Header("Authorization"));

        Assert.Throws<LumoAuthConfigException>(() => new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, OrgId = "acme", ClientId = ClientId, HttpClient = _server.Client }));
    }

    [Theory]
    [InlineData("", "sid")]
    [InlineData(" ", "sid")]
    [InlineData("https://agent.example/agent.json", "")]
    [InlineData("https://agent.example/agent.json", " ")]
    public async Task SessionCallsRefuseEmptyArgumentsBeforeSending(string personalAgent, string sid)
    {
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Poppy.GetSessionStatusAsync(personalAgent, sid));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Poppy.EndSessionAsync(personalAgent, sid));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task VerifyRequestRefusesAnEmptyMethodOrUrlBeforeSending()
    {
        var headers = new Dictionary<string, string>();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Poppy.VerifyRequestAsync(new PoppyRequest(" ", "https://shop.example.com/", headers)));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Poppy.VerifyRequestAsync(new PoppyRequest("GET", " ", headers)));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Poppy.VerifyRequestAsync(" ", "GET", "/", headers));
        Assert.Empty(_server.Requests);
    }

    public static IEnumerable<object[]> AnswersThatAreNeverVerified()
    {
        var session = new Dictionary<string, object> { ["id"] = 1, ["sid"] = "s", ["new"] = false };
        var account = new { sub = "u", scope = "a", aud = new[] { "x" }, exp = 1, token_type = "Bearer" };
        yield return new object[] { 200, "[]" };
        yield return new object[] { 200, "" };
        yield return new object[] { 200, "not json" };
        yield return new object[] { 200, Json.EncodeToString(new { active = 1, client_id = "c", user_id = "u", session }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = true, client_id = "c", user_id = "u", session = new { id = "1", sid = "s" } }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = true, client_id = "c", user_id = "u", session = new { id = 1 } }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = true, user_id = "u", session }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = true, client_id = "c", session }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = true, client_id = "c", user_id = "u", session, signed_in = true }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = true, client_id = "c", user_id = "u", session, signed_in = false, account }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = true, client_id = "c", user_id = "u", session, signed_in = true, account = "u" }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = false, error = "invalid_session", response = new { status = 200, headers = new { }, body = (object?)null } }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = false, error = "invalid_session", response = new { status = "400", headers = new { } } }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = false, error = "invalid_session", response = new { status = 400, headers = new { a = 1 } } }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = false, error = "invalid_session", response = new { status = 400, headers = new { }, body = "text" } }) };
        yield return new object[] { 200, Json.EncodeToString(new { active = false, response = new { status = 400, headers = new { } } }) };
        // Only 200 is an answer: another success status is never read as verified.
        yield return new object[] { 201, Json.EncodeToString(VerifiedAnswer) };
        yield return new object[] { 204, "" };
    }

    [Theory]
    [MemberData(nameof(AnswersThatAreNeverVerified))]
    public async Task VerifyRequestFailsClosedOnAnyOtherShape(int status, string body)
    {
        _server.On(VerifyPath, Reply.Json(status, body));
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Poppy.VerifyRequestAsync(
            new PoppyRequest("GET", "https://shop.example.com/", new Dictionary<string, string> { ["Poppy-Session"] = "secret.session.jwt" })));
        Assert.DoesNotContain("secret.session.jwt", e.Message);
        Assert.DoesNotContain(ClientSecret, e.Message);
    }

    [Fact]
    public async Task OtherStatusesAreTheUsualApiErrors()
    {
        var lumo = Lumo();
        Task<PoppyVerification> Call() => lumo.Poppy.VerifyRequestAsync(new PoppyRequest("GET", "https://shop.example.com/", new Dictionary<string, string>()));
        _server.On(VerifyPath, Reply.Json(400, new { error = "invalid_request", error_description = "\"url\" is required" }));
        var bad = await Assert.ThrowsAsync<LumoAuthApiException>(Call);
        Assert.Equal(400, bad.StatusCode);
        Assert.Equal("invalid_request", bad.Code);
        _server.On(VerifyPath, Reply.Json(500, new { error = "server_error" }));
        Assert.Equal(500, (await Assert.ThrowsAsync<LumoAuthApiException>(Call)).StatusCode);
        _server.On(VerifyPath, Reply.Empty(302).Header("Location", "https://elsewhere.example/"));
        Assert.Equal(302, (await Assert.ThrowsAsync<LumoAuthApiException>(Call)).StatusCode);
        // An error status never becomes a result, even with a well-formed body.
        _server.On(VerifyPath, Reply.Json(403, VerifiedAnswer));
        await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(Call);

        _server.On(StatusPath, Reply.Json(403, new { error = "insufficient_scope" }));
        await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => lumo.Poppy.GetSessionStatusAsync("https://agent.example/agent.json", "sid"));
        _server.On(StatusPath, Reply.Json(new { status = "active" }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Poppy.GetSessionStatusAsync("https://agent.example/agent.json", "sid"));
        _server.On(EndPath, Reply.Json(new { ended = "true" }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Poppy.EndSessionAsync("https://agent.example/agent.json", "sid"));
        _server.On(EndPath, Reply.Json(new { }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Poppy.EndSessionAsync("https://agent.example/agent.json", "sid"));
    }

    // ── helpers ───────────────────────────────────────────────────────

    /// <summary>
    /// Every call authenticates with HTTP Basic and nothing else, sends JSON, and never puts the
    /// credentials in the body.
    /// </summary>
    private static void AssertPoppyCall(Recorded request, string path, JsonElement? expectedBody, string name)
    {
        Assert.True("POST" == request.Method, $"{name}: POST");
        Assert.True(path == request.Path, $"{name}: path");
        Assert.True(ExpectedBasic == request.Header("Authorization"), $"{name}: the Authorization header is the Basic value");
        Assert.True(request.Header("X-API-Key") is null, $"{name}: no API key is sent");
        Assert.True(request.Header("Content-Type")?.StartsWith("application/json", StringComparison.Ordinal) == true, $"{name}: Content-Type");
        var body = request.Json();
        Assert.Equal(JsonValueKind.Object, body.ValueKind);
        Assert.False(body.TryGetProperty("client_id", out _), $"{name}: no client_id in the body");
        Assert.False(body.TryGetProperty("client_secret", out _), $"{name}: no client_secret in the body");
        Assert.DoesNotContain("user-token", request.Body);
        Assert.DoesNotContain("test-key", request.Body);
        if (expectedBody is { } expected)
        {
            AssertJsonEqual(expected, body, $"{name}: request body");
        }
    }

    private static void AssertErrorClass(JsonElement expect, LumoAuthException error, string name)
    {
        var expected = expect.GetProperty("error_class").GetString();
        switch (expected)
        {
            case "LumoAuthAuthenticationError":
                Assert.True(error is LumoAuthAuthenticationException { StatusCode: 401 }, name);
                break;
            case "LumoAuthPermissionDeniedError":
                Assert.True(error is LumoAuthPermissionDeniedException { StatusCode: 403 }, name);
                break;
            case "LumoAuthNotFoundError":
                Assert.True(error is LumoAuthNotFoundException { StatusCode: 404 }, name);
                break;
            case "LumoAuthRateLimitError":
                Assert.True(error is LumoAuthRateLimitException { StatusCode: 429 }, name);
                break;
            case "LumoAuthError":
                // A 200 answer with an unusable shape: an SDK error that is not an API error.
                Assert.True(error is not LumoAuthApiException, name);
                break;
            default:
                Assert.Fail($"{name}: unknown error class {expected}");
                break;
        }
        if (expect.TryGetProperty("retry_after", out var retryAfter))
        {
            Assert.Equal(TimeSpan.FromSeconds(retryAfter.GetInt32()), ((LumoAuthRateLimitException)error).RetryAfter);
        }
    }

    private static Reply ReplyOf(JsonElement answer)
    {
        var reply = Reply.Json(answer.GetProperty("status").GetInt32(), answer.GetProperty("body").GetRawText());
        if (answer.TryGetProperty("headers", out var headers))
        {
            foreach (var header in headers.EnumerateObject())
            {
                reply = reply.Header(header.Name, header.Value.GetString()!);
            }
        }
        return reply;
    }

    private static PoppyVerifyOptions Options(JsonElement options)
    {
        var result = new PoppyVerifyOptions();
        if (options.TryGetProperty("required_scope", out var scope))
        {
            result = scope.ValueKind == JsonValueKind.Array
                ? result with { RequiredScopes = scope.EnumerateArray().Select(s => s.GetString()!).ToArray() }
                : result with { RequiredScope = scope.GetString() };
        }
        if (options.TryGetProperty("resource", out var resource))
        {
            result = result with { Resource = resource.GetString() };
        }
        if (options.TryGetProperty("allow_replay", out var replay))
        {
            result = result with { AllowReplay = replay.GetBoolean() };
        }
        return result;
    }

    private static Dictionary<string, string> StringMap(JsonElement node) => node.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal);

    private static void AssertJsonEqual(JsonElement expected, JsonElement actual, string name)
    {
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(expected.GetRawText()), JsonNode.Parse(actual.GetRawText())),
            $"{name}: expected {expected.GetRawText()} but got {actual.GetRawText()}");
    }
}
