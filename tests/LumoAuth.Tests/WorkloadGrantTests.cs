using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// Workload Authorization Grant (draft-carleton-workload-authz-grant-02). Two calls: an agent asks LumoAuth for a
/// grant that names it at another authorization server (<c>RequestWorkloadGrantAsync</c>), and a grant is presented
/// at a token endpoint for an access token (<c>RedeemWorkloadGrantAsync</c>).
/// <para>The contract tests run <c>sdk-contract/vectors/workload-grant.json</c> through the SDK. They skip when the
/// contract is not checked out next to sdk-csharp (<c>LUMO_SDK_CONTRACT</c> overrides). The behaviour tests below
/// them need no contract.</para>
/// </summary>
public class WorkloadGrantTests
{
    private const string TokenPath = "/orgs/acme/api/v1/oauth/token";
    private const string TokenUrl = Url + TokenPath;
    private const string Audience = "https://auth.tickets.example";
    private const string Resource = "https://tickets.example/mcp";
    private const string Elsewhere = "https://auth.tickets.example/oauth/token";
    private const string Wag = "urn:ietf:params:oauth:token-type:wag";
    private const string Grant = "GRANT.JWT.VALUE";

    private static readonly object GrantAnswer = new
    {
        access_token = Grant,
        issued_token_type = Wag,
        token_type = "N_A",
        expires_in = 300,
        scope = "tickets:read tickets:write",
    };

    private static readonly object TokenAnswer = new { access_token = "at-resource", token_type = "Bearer", expires_in = 900, scope = "tickets:read" };

    private static readonly object BoundTokenAnswer = new { access_token = "at-resource", token_type = "DPoP", expires_in = 900, scope = "tickets:read" };

    private static readonly string[] ClientFields = { "client_id", "client_secret", "client_assertion", "client_assertion_type" };

    private readonly FakeServer _server = new();

    /// <summary>A client that holds an API key, a bearer token and an application's credentials: neither call may send any of them.</summary>
    private LumoAuthClient Lumo(Action<LumoAuthOptions>? configure = null) => _server.NewClient(configure: o =>
    {
        o.AccessToken = "user-token";
        o.ClientId = "shop-api";
        o.ClientSecret = "shop-secret";
        configure?.Invoke(o);
    });

    private static bool HasContract => ContractFiles.Dir() is not null;

    private static JsonElement Vector() => ContractFiles.Load("vectors/workload-grant.json");

    private static void AssertNoCredentials(Recorded request)
    {
        Assert.Null(request.Header("Authorization"));
        Assert.Null(request.Header("X-API-Key"));
        var form = request.Form();
        Assert.All(ClientFields, field => Assert.False(form.ContainsKey(field), field + " is not sent"));
    }

    private static Dictionary<string, string> FormOf(JsonElement spec)
        => spec.GetProperty("form").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal);

    private static string[]? ScopesOf(JsonElement input)
        => input.TryGetProperty("scopes", out var scopes) ? scopes.EnumerateArray().Select(s => s.GetString()!).ToArray() : null;

    private static string PathOf(string url) => new Uri(url).AbsolutePath;

    // ── The contract ──────────────────────────────────────────────────

    [SkippableFact]
    public void TheConstantsMatchTheContract()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var constants = Vector().GetProperty("constants");
        Assert.Equal(4, constants.EnumerateObject().Count());
        foreach (var constant in constants.EnumerateObject())
        {
            var name = constant.Value.GetProperty("names").GetProperty("csharp").GetString()!.Split('.');
            Assert.Equal(nameof(AuthResource), name[0]);
            var field = typeof(AuthResource).GetField(name[1], BindingFlags.Public | BindingFlags.Static);
            Assert.True(field is { IsLiteral: true }, $"{constant.Name}: AuthResource.{name[1]} is a public constant");
            Assert.Equal(constant.Value.GetProperty("value").GetString(), field!.GetRawConstantValue());
        }
        Assert.Equal(AuthResource.WorkloadGrantTokenType, constants.GetProperty("token_type").GetProperty("value").GetString());
        Assert.Equal(AuthResource.WorkloadGrantAssertionType, constants.GetProperty("assertion_type").GetProperty("value").GetString());
        Assert.Equal(AuthResource.JwtBearerGrant, constants.GetProperty("grant_type").GetProperty("value").GetString());
        Assert.Equal(AuthResource.WorkloadGrantProfile, constants.GetProperty("grant_profile").GetProperty("value").GetString());
    }

    [SkippableFact]
    public void TheGrantTokenTypeIsNotASubjectOrActorTokenType()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var types = ContractFiles.Load("token-types.json").GetProperty("types").EnumerateObject().Select(t => t.Value.GetProperty("urn").GetString()!).ToArray();
        Assert.DoesNotContain(AuthResource.WorkloadGrantTokenType, types);
        var tokenTypes = typeof(AuthResource).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.Name.StartsWith("TokenType", StringComparison.Ordinal))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToArray();
        Assert.Equal(types.Order(), tokenTypes.Order());
    }

    [SkippableFact]
    public void TheMethodsOfTheContractExist()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        foreach (var method in Vector().GetProperty("methods").EnumerateObject())
        {
            var onAuth = method.Value.GetProperty("auth").GetProperty("csharp").GetString()!.Split('.');
            Assert.Equal("Auth", onAuth[0]);
            Assert.Equal(typeof(AuthResource), typeof(LumoAuthClient).GetProperty(onAuth[0])!.PropertyType);
            Assert.Contains(typeof(AuthResource).GetMethods(), m => m.Name == onAuth[1] && m.IsPublic);
            var onAgent = method.Value.GetProperty("agent").GetProperty("csharp").GetString()!.Split('.');
            Assert.Equal(nameof(LumoAgent), onAgent[0]);
            Assert.Contains(typeof(LumoAgent).GetMethods(), m => m.Name == onAgent[1] && m.IsPublic);
        }
    }

    [SkippableFact]
    public void TheCapabilityIsClaimed()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var capabilities = ContractFiles.Load("features.json").GetProperty("sdks").GetProperty("csharp").GetProperty("capabilities");
        Assert.Contains("workload_authorization_grant", capabilities.EnumerateArray().Select(c => c.GetString()));
    }

    [SkippableTheory]
    [InlineData("request")]
    [InlineData("request_with_scopes")]
    public async Task RequestSendsTheFormOfTheContract(string name)
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var spec = Vector().GetProperty("cases").GetProperty(name);
        var input = spec.GetProperty("input");
        _server.On(TokenPath, Reply.Json(spec.GetProperty("answer").GetRawText()));
        using var lumo = Lumo();

        var grant = await lumo.Auth.RequestWorkloadGrantAsync(input.GetProperty("subject_token").GetString()!, input.GetProperty("audience").GetString()!, ScopesOf(input));

        var sent = _server.Only;
        Assert.Equal("POST", sent.Method);
        Assert.Equal(TokenUrl, sent.Url);
        Assert.Equal(FormOf(spec), sent.Form());
        AssertNoCredentials(sent);
        Assert.Null(sent.Header("DPoP"));
        var result = spec.GetProperty("result");
        Assert.Equal(result.GetProperty("grant").GetString(), grant.Grant);
        Assert.Equal(result.GetProperty("expires_in").GetInt32(), grant.ExpiresIn);
        Assert.Equal(result.GetProperty("scope").GetString(), grant.Scope);
        Assert.Equal(result.GetProperty("audience").GetString(), grant.Audience);
    }

    [SkippableFact]
    public async Task AnAnswerThatIsNotAGrantIsNeverReturnedAsOne()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var refused = Vector().GetProperty("refused_answers_of_request");
        Assert.NotEqual(0, refused.GetArrayLength());
        using var lumo = Lumo();
        foreach (var entry in refused.EnumerateArray())
        {
            _server.On(TokenPath, Reply.Json(entry.GetProperty("answer").GetRawText()));
            var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestWorkloadGrantAsync("AGENT_ACCESS_TOKEN", Audience));
            Assert.True(e.Message.Contains(Wag, StringComparison.Ordinal), entry.GetProperty("why").GetString());
            Assert.DoesNotContain("X.Y.Z", e.ToString(), StringComparison.Ordinal);
        }
        Assert.Equal(refused.GetArrayLength(), _server.Requests.Count);
    }

    [SkippableFact]
    public async Task RedeemSendsTheFormOfTheContract()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var spec = Vector().GetProperty("cases").GetProperty("redeem");
        var input = spec.GetProperty("input");
        _server.On(TokenPath, Reply.Json(spec.GetProperty("answer").GetRawText()));
        using var lumo = Lumo();

        var token = await lumo.Auth.RedeemWorkloadGrantAsync(input.GetProperty("assertion").GetString()!, input.GetProperty("resource").GetString()!);

        var sent = _server.Only;
        Assert.Equal("POST", sent.Method);
        Assert.Equal(TokenUrl, sent.Url);
        Assert.Equal(FormOf(spec), sent.Form());
        AssertNoCredentials(sent);
        AssertTokenIs(spec.GetProperty("answer"), token);
    }

    [SkippableFact]
    public async Task RedeemAtAnotherAuthorizationServer()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var spec = Vector().GetProperty("cases").GetProperty("redeem_elsewhere");
        var input = spec.GetProperty("input");
        var url = spec.GetProperty("url").GetString()!;
        _server.On(PathOf(url), Reply.Json(spec.GetProperty("answer").GetRawText()));
        using var lumo = Lumo();

        var token = await lumo.Auth.RedeemWorkloadGrantAsync(
            input.GetProperty("assertion").GetString()!,
            input.GetProperty("resource").GetString()!,
            ScopesOf(input),
            input.GetProperty("token_endpoint").GetString());

        // One request, to that URL and nowhere else.
        var sent = _server.Only;
        Assert.Equal("POST", sent.Method);
        Assert.Equal(url, sent.OriginalUrl);
        Assert.Equal(FormOf(spec), sent.Form());
        AssertNoCredentials(sent);
        AssertTokenIs(spec.GetProperty("answer"), token);
    }

    [SkippableFact]
    public async Task TheTokenEndpointsOfTheContract()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var endpoints = Vector().GetProperty("token_endpoints");
        using var lumo = Lumo();
        var accepted = endpoints.GetProperty("accepted").EnumerateArray().Select(u => u.GetString()!).ToArray();
        Assert.NotEmpty(accepted);
        foreach (var url in accepted)
        {
            _server.On(PathOf(url), Reply.Json(TokenAnswer));
            await lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: url);
            // The URL goes to the HttpClient as the caller wrote it.
            Assert.Equal(url, _server.Last.OriginalUrl);
            AssertNoCredentials(_server.Last);
        }
        Assert.Equal(accepted.Length, _server.Requests.Count);
        var refused = endpoints.GetProperty("refused").EnumerateArray().Select(u => u.GetString()!).ToArray();
        Assert.NotEmpty(refused);
        foreach (var url in refused)
        {
            var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: url));
            Assert.DoesNotContain(Grant, e.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("secret", e.ToString(), StringComparison.Ordinal);
        }
        // A refused URL is never requested.
        Assert.Equal(accepted.Length, _server.Requests.Count);
    }

    private static void AssertTokenIs(JsonElement answer, TokenResponse token)
    {
        Assert.Equal(answer.GetProperty("access_token").GetString(), token.AccessToken);
        Assert.Equal(answer.GetProperty("token_type").GetString(), token.TokenType);
        Assert.Equal(answer.GetProperty("expires_in").GetInt32(), token.ExpiresIn);
        Assert.Equal(answer.GetProperty("scope").GetString(), token.Scope);
        Assert.Null(token.RefreshToken);
    }

    // ── Request ───────────────────────────────────────────────────────

    [Fact]
    public async Task RequestReturnsTheGrant()
    {
        _server.On(TokenPath, Reply.Json(GrantAnswer));
        using var lumo = Lumo();

        var grant = await lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience);

        Assert.Equal(new WorkloadGrant(Grant, 300, "tickets:read tickets:write", Audience), grant);
        Assert.Equal(new[] { "tickets:read", "tickets:write" }, grant.Scopes);
        Assert.Equal(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["requested_token_type"] = Wag,
            ["audience"] = Audience,
            ["subject_token"] = "agent-token",
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
        }, _server.Only.Form());
        AssertNoCredentials(_server.Only);
        // A grant is a credential: not in a log line.
        Assert.DoesNotContain(Grant, grant.ToString(), StringComparison.Ordinal);
        Assert.Equal("WorkloadGrant { Grant = present, ExpiresIn = 300, Scope = tickets:read tickets:write, Audience = https://auth.tickets.example }", grant.ToString());
    }

    [Fact]
    public async Task RequestJoinsTheScopesInTheCallersOrder()
    {
        _server.On(TokenPath, Reply.Json(GrantAnswer));
        using var lumo = Lumo();

        await lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience, new[] { "b", "a" });
        Assert.Equal("b a", _server.Last.Form()["scope"]);
        await lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience, new List<string> { "a", "", "b" });
        Assert.Equal("a b", _server.Last.Form()["scope"]);
        await lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience, Array.Empty<string>());
        Assert.False(_server.Last.Form().ContainsKey("scope"));
        await lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience, scopes: null);
        Assert.False(_server.Last.Form().ContainsKey("scope"));
    }

    [Fact]
    public async Task RequestDeclaresAnotherSubjectTokenTypeWhenTheCallerNamesOne()
    {
        _server.On(TokenPath, Reply.Json(GrantAnswer));
        using var lumo = Lumo();

        await lumo.Auth.RequestWorkloadGrantAsync("platform.jwt", Audience, subjectTokenType: AuthResource.TokenTypeJwt);

        Assert.Equal(AuthResource.TokenTypeJwt, _server.Only.Form()["subject_token_type"]);
    }

    [Theory]
    [InlineData("https://Auth.Tickets.example/")]
    [InlineData("https://auth.tickets.example:443/a/../b?x=%2F ")]
    public async Task TheAudienceIsSentAsGiven(string audience)
    {
        _server.On(TokenPath, Reply.Json(GrantAnswer));
        using var lumo = Lumo();

        var grant = await lumo.Auth.RequestWorkloadGrantAsync("agent-token", audience);

        Assert.Equal(audience, _server.Only.Form()["audience"]);
        Assert.Equal(audience, grant.Audience);
    }

    [Theory]
    [InlineData("", Audience)]
    [InlineData("agent-token", "")]
    [InlineData(null, Audience)]
    [InlineData("agent-token", null)]
    public async Task RequestNeedsATokenAndAnAudience(string? token, string? audience)
    {
        using var lumo = Lumo();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestWorkloadGrantAsync(token!, audience!));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task ARefusalReachesTheCallerUnchanged()
    {
        _server.On(TokenPath, Reply.Json(400, new { error = "invalid_target", error_description = "This agent gets no Workload Authorization Grant for this authorization server." }));
        using var lumo = Lumo();

        var e = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience));

        Assert.Equal("invalid_target", e.Code);
        Assert.Equal(400, e.StatusCode);
        Assert.Contains("this authorization server", e.Message, StringComparison.Ordinal);
        Assert.Single(_server.Requests);
    }

    [Fact]
    public async Task ASpentBudgetIsTheUsualException()
    {
        _server.On(TokenPath, Reply.Json(429, new { error = "budget_exceeded", error_description = "The agent's budget is spent." }));
        using var lumo = Lumo();

        var e = await Assert.ThrowsAsync<LumoAuthBudgetExceededException>(() => lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience));

        Assert.Equal(429, e.StatusCode);
        Assert.Single(_server.Requests);
    }

    [Fact]
    public async Task RequestWithDpopSendsAProofWithoutAthAndRetriesOnANonce()
    {
        using var signer = DpopProofSigner.Generate();
        _server.Queue(TokenPath,
            Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "n-1"),
            Reply.Json(GrantAnswer));
        using var lumo = Lumo(o => o.Dpop = signer);

        var grant = await lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience);

        Assert.Equal(Grant, grant.Grant);
        Assert.Equal(2, _server.Requests.Count);
        var first = Jwt.Claims(_server.Requests[0].Header("DPoP")!);
        var second = Jwt.Claims(_server.Requests[1].Header("DPoP")!);
        Assert.Equal(TokenUrl, first.GetProperty("htu").GetString());
        Assert.Equal("POST", first.GetProperty("htm").GetString());
        Assert.False(first.TryGetProperty("ath", out _));
        Assert.Equal("n-1", second.GetProperty("nonce").GetString());
        Assert.False(second.TryGetProperty("ath", out _));
        Assert.All(_server.Requests, AssertNoCredentials);
    }

    // ── Redeem ────────────────────────────────────────────────────────

    [Fact]
    public async Task RedeemTakesTheGrantObject()
    {
        _server.On(TokenPath, Reply.Json(TokenAnswer));
        using var lumo = Lumo();

        var token = await lumo.Auth.RedeemWorkloadGrantAsync(new WorkloadGrant(Grant, 300, null, Audience), Resource);

        Assert.Equal("at-resource", token.AccessToken);
        Assert.Equal(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = Grant,
            ["resource"] = Resource,
        }, _server.Only.Form());
        AssertNoCredentials(_server.Only);
    }

    [Theory]
    [InlineData("", Resource)]
    [InlineData(Grant, "")]
    [InlineData(null, Resource)]
    [InlineData(Grant, null)]
    public async Task RedeemNeedsAGrantAndOneResource(string? assertion, string? resource)
    {
        using var lumo = Lumo();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemWorkloadGrantAsync(assertion!, resource!));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemWorkloadGrantAsync(assertion!, resource!, tokenEndpoint: Elsewhere));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemWorkloadGrantAsync(new WorkloadGrant(assertion!), resource!));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task RedeemNeedsAGrantObject()
    {
        using var lumo = Lumo();
        await Assert.ThrowsAsync<ArgumentNullException>(() => lumo.Auth.RedeemWorkloadGrantAsync((WorkloadGrant)null!, Resource));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task RedeemIsNotRetriedAfterARefusal()
    {
        _server.On(TokenPath, Reply.Json(400, new { error = "invalid_grant", error_description = "The assertion was already used." }));
        using var signer = DpopProofSigner.Generate();
        using var lumo = Lumo(o => o.Dpop = signer);

        var e = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource));

        Assert.Equal("invalid_grant", e.Code);
        Assert.Equal("The assertion was already used.", e.Message);
        Assert.DoesNotContain(Grant, e.ToString(), StringComparison.Ordinal);
        Assert.Single(_server.Requests);
    }

    [Fact]
    public async Task ARefusalWithANonceThatIsNotANonceChallengeIsNotRetried()
    {
        // Only use_dpop_nonce is retried: a DPoP-Nonce header on another refusal does not send the grant again.
        _server.On(PathOf(Elsewhere), Reply.Json(400, new { error = "invalid_grant" }).Header("DPoP-Nonce", "n-1"));
        using var signer = DpopProofSigner.Generate();
        using var lumo = Lumo(o => o.Dpop = signer);

        var e = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: Elsewhere));

        Assert.Equal("invalid_grant", e.Code);
        Assert.Single(_server.Requests);
    }

    [Fact]
    public async Task AnAnswerWithoutAnAccessTokenIsNotAToken()
    {
        _server.On(TokenPath, Reply.Json(new { token_type = "Bearer", expires_in = 900 }));
        using var lumo = Lumo();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource));
        Assert.Single(_server.Requests);
    }

    [Fact]
    public async Task RedeemWithDpopSignsForTheEndpointItPostsTo()
    {
        using var signer = DpopProofSigner.Generate();
        _server.Queue(PathOf(Elsewhere),
            Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "n-1"),
            Reply.Json(BoundTokenAnswer));
        using var lumo = Lumo(o => o.Dpop = signer);

        var token = await lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: Elsewhere);

        Assert.Equal("DPoP", token.TokenType);
        Assert.Equal(2, _server.Requests.Count);
        var proofs = _server.Requests.Select(r => Jwt.Claims(r.Header("DPoP")!)).ToArray();
        Assert.Equal(Elsewhere, proofs[0].GetProperty("htu").GetString());
        Assert.Equal("POST", proofs[0].GetProperty("htm").GetString());
        Assert.False(proofs[0].TryGetProperty("ath", out _));
        Assert.Equal("n-1", proofs[1].GetProperty("nonce").GetString());
        Assert.Equal(Elsewhere, proofs[1].GetProperty("htu").GetString());
        // The same grant on the retry: the server does not spend it on a nonce challenge.
        Assert.All(_server.Requests, r => Assert.Equal(Grant, r.Form()["assertion"]));
        Assert.All(_server.Requests, r => Assert.Equal(Elsewhere, r.OriginalUrl));
        Assert.All(_server.Requests, AssertNoCredentials);
    }

    [Fact]
    public async Task TheHtuOfAProofLeavesOutTheQueryOfTheTokenEndpoint()
    {
        using var signer = DpopProofSigner.Generate();
        _server.On("/token", Reply.Json(BoundTokenAnswer));
        using var lumo = Lumo(o => o.Dpop = signer);

        await lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: "https://auth.tickets.example:8443/token?tenant=7");

        Assert.Equal("https://auth.tickets.example:8443/token?tenant=7", _server.Only.OriginalUrl);
        Assert.Equal("tenant=7", _server.Only.Query);
        Assert.Equal("https://auth.tickets.example:8443/token", Jwt.Claims(_server.Only.Header("DPoP")!).GetProperty("htu").GetString());
    }

    [Fact]
    public async Task RedeemOnACustomDomainUsesItsTokenEndpoint()
    {
        _server.On("/api/v1/oauth/token", Reply.Json(TokenAnswer));
        using var lumo = new LumoAuthClient(new LumoAuthOptions { CustomDomain = "auth.acme.com", ApiKey = "test-key", HttpClient = _server.Client });

        await lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource);

        Assert.Equal("https://auth.acme.com/api/v1/oauth/token", _server.Only.Url);
        AssertNoCredentials(_server.Only);
    }

    [Theory]
    [InlineData(" https://auth.tickets.example/oauth/token")]
    [InlineData("https://auth.tickets.example/oauth/token ")]
    [InlineData("https://auth.tickets.example/oauth/token\n")]
    [InlineData("\thttps://auth.tickets.example/oauth/token")]
    [InlineData("https://auth.tickets.example/oauth token")]
    [InlineData("https://auth.tickets.example/oauth/token\u007f")]
    [InlineData("https://user:secret@auth.tickets.example/oauth/token")]
    [InlineData("https://user@auth.tickets.example/oauth/token")]
    [InlineData("https://@auth.tickets.example/oauth/token")]
    [InlineData("http://user@localhost:8000/token")]
    [InlineData("HTTP://auth.tickets.example/oauth/token")]
    [InlineData("HTTPS://auth.tickets.example/oauth/token")]
    [InlineData("Https://auth.tickets.example/oauth/token")]
    [InlineData("Http://localhost:8000/token")]
    [InlineData("http://localhost.evil.example/token")]
    [InlineData("http://127.0.0.1.evil.example/token")]
    [InlineData("file:///etc/passwd")]
    public async Task ATokenEndpointThatIsNotAnAcceptableUrlIsRefusedBeforeAnyRequest(string url)
    {
        using var lumo = Lumo();
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: url));
        // Neither the grant nor a password in the URL is in the message.
        Assert.DoesNotContain(Grant, e.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret", e.ToString(), StringComparison.Ordinal);
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task TheClientsDefaultCredentialHeadersAreNotSent()
    {
        _server.On(TokenPath, Reply.Json(GrantAnswer));
        _server.On(PathOf(Elsewhere), Reply.Json(TokenAnswer));
        using var lumo = Lumo(o =>
        {
            o.DefaultHeaders["Authorization"] = "Bearer header-token";
            o.DefaultHeaders["x-api-key"] = "header-key";
            o.DefaultHeaders["X-Tenant"] = "acme";
        });

        await lumo.Auth.RequestWorkloadGrantAsync("agent-token", Audience);
        AssertNoCredentials(_server.Last);
        Assert.Equal("acme", _server.Last.Header("X-Tenant"));

        _server.On(TokenPath, Reply.Json(TokenAnswer));
        await lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource);
        AssertNoCredentials(_server.Last);
        Assert.Equal("acme", _server.Last.Header("X-Tenant"));

        // Another authorization server gets none of the headers that are meant for LumoAuth.
        await lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: Elsewhere);
        AssertNoCredentials(_server.Last);
        Assert.Null(_server.Last.Header("X-Tenant"));
        Assert.Equal("application/x-www-form-urlencoded; charset=utf-8", _server.Last.Header("Content-Type"));
    }

    [Fact]
    public async Task TheSdksOwnHttpClientDoesNotFollowARedirectOfARedeemCall()
    {
        // A real socket: the HttpClient that the SDK builds must not send the grant on to the address of a redirect.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var seen = new ConcurrentQueue<string>();
        using var stop = new CancellationTokenSource();
        var serving = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using var connection = await listener.AcceptTcpClientAsync(stop.Token);
                    var line = await ReadRequestAsync(connection.GetStream(), stop.Token);
                    seen.Enqueue(line);
                    const string body = "{\"access_token\":\"from-elsewhere\"}";
                    var answer = line.StartsWith("POST /token ", StringComparison.Ordinal)
                        ? $"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{port}/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        : $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}";
                    await connection.GetStream().WriteAsync(Encoding.ASCII.GetBytes(answer), stop.Token);
                }
                catch (Exception) when (stop.IsCancellationRequested)
                {
                    break;
                }
            }
        });
        try
        {
            using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, OrgId = "acme", ApiKey = "test-key", Timeout = TimeSpan.FromSeconds(10) });

            var e = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.Auth.RedeemWorkloadGrantAsync(Grant, Resource, tokenEndpoint: $"http://127.0.0.1:{port}/token"));

            Assert.Equal(307, e.StatusCode);
            Assert.DoesNotContain(Grant, e.ToString(), StringComparison.Ordinal);
            Assert.Equal(new[] { "POST /token HTTP/1.1" }, seen.ToArray());
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            await serving;
        }
    }

    /// <summary>Reads one HTTP request (head and body) and returns its request line.</summary>
    private static async Task<string> ReadRequestAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var received = new List<byte>();
        var buffer = new byte[4096];
        var headEnd = -1;
        var length = 0;
        while (headEnd < 0 || received.Count < headEnd + 4 + length)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0)
            {
                break;
            }
            received.AddRange(buffer.AsSpan(0, read).ToArray());
            if (headEnd < 0)
            {
                var text = Encoding.ASCII.GetString(received.ToArray());
                headEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (headEnd >= 0)
                {
                    var header = text[..headEnd].Split("\r\n").FirstOrDefault(h => h.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                    length = header is null ? 0 : int.Parse(header["Content-Length:".Length..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
                }
            }
        }
        return Encoding.ASCII.GetString(received.ToArray()).Split("\r\n")[0];
    }

    // ── The agent client ──────────────────────────────────────────────

    private static readonly object AgentToken = new { access_token = "at-1", token_type = "Bearer", expires_in = 3600 };

    private static readonly object BoundAgentToken = new { access_token = "at-1", token_type = "DPoP", expires_in = 3600 };

    private LumoAgent Agent(IDpopProofProvider? dpop = null)
        => new(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", ClientId = "agt_client", ClientSecret = "agt_secret", Dpop = dpop, HttpClient = _server.Client });

    [Fact]
    public async Task TheAgentSignsInAndRequestsAGrantWithItsOwnToken()
    {
        _server.Queue(TokenPath, Reply.Json(AgentToken), Reply.Json(GrantAnswer));
        using var agent = Agent();

        var grant = await agent.RequestWorkloadGrantAsync(Audience, new[] { "tickets:read" });

        Assert.Equal(Grant, grant.Grant);
        Assert.Equal(Audience, grant.Audience);
        Assert.Equal(2, _server.Requests.Count);
        Assert.Equal("client_credentials", _server.Requests[0].Form()["grant_type"]);
        var sent = _server.Last;
        Assert.Equal("POST", sent.Method);
        Assert.Equal(TokenUrl, sent.Url);
        Assert.Equal(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["requested_token_type"] = Wag,
            ["audience"] = Audience,
            ["subject_token"] = "at-1",
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
            ["scope"] = "tickets:read",
        }, sent.Form());
        AssertNoCredentials(sent);
        Assert.Null(sent.Header("DPoP"));
    }

    [Fact]
    public async Task TheAgentReusesTheTokenItHolds()
    {
        _server.Queue(TokenPath, Reply.Json(AgentToken), Reply.Json(GrantAnswer));
        using var agent = Agent();

        await agent.RequestWorkloadGrantAsync(Audience);
        await agent.RequestWorkloadGrantAsync(Audience);

        // One sign-in, then one request for each grant: a grant is never kept.
        Assert.Equal(3, _server.Requests.Count);
        Assert.Equal(new[] { "client_credentials", AuthResource.GrantTypeTokenExchange, AuthResource.GrantTypeTokenExchange }, _server.Requests.Select(r => r.Form()["grant_type"]));
    }

    [Fact]
    public async Task TheAgentCannotRequestAGrantWhenItCannotSignIn()
    {
        _server.On(TokenPath, Reply.Json(401, new { error = "invalid_client" }));
        using var agent = Agent();

        var e = await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => agent.RequestWorkloadGrantAsync(Audience));

        Assert.Equal("invalid_client", e.Code);
        Assert.Single(_server.Requests);
        Assert.Equal("client_credentials", _server.Only.Form()["grant_type"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public async Task TheAgentNeedsAnAudience(string? audience)
    {
        using var agent = Agent();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.RequestWorkloadGrantAsync(audience!));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task ADpopAgentProvesItsKeyOnBothCalls()
    {
        using var signer = DpopProofSigner.Generate();
        _server.Queue(TokenPath, Reply.Json(BoundAgentToken), Reply.Json(GrantAnswer));
        _server.On(PathOf(Elsewhere), Reply.Json(BoundTokenAnswer));
        using var agent = Agent(signer);

        var grant = await agent.RequestWorkloadGrantAsync(Audience);
        var token = await agent.RedeemWorkloadGrantAsync(grant, Resource, tokenEndpoint: Elsewhere);

        Assert.Equal(3, _server.Requests.Count);
        var request = _server.Requests[1];
        var redeem = _server.Requests[2];
        var requestProof = Jwt.Claims(request.Header("DPoP")!);
        var redeemProof = Jwt.Claims(redeem.Header("DPoP")!);
        Assert.Equal(TokenUrl, requestProof.GetProperty("htu").GetString());
        Assert.False(requestProof.TryGetProperty("ath", out _));
        Assert.Equal(Elsewhere, redeemProof.GetProperty("htu").GetString());
        Assert.False(redeemProof.TryGetProperty("ath", out _));
        foreach (var proof in new[] { request.Header("DPoP")!, redeem.Header("DPoP")! })
        {
            var jwk = Jwt.Header(proof).GetProperty("jwk");
            Assert.Equal(signer.Jwk.X, jwk.GetProperty("x").GetString());
            Assert.Equal(signer.Jwk.Y, jwk.GetProperty("y").GetString());
            Assert.False(jwk.TryGetProperty("d", out _));
        }
        AssertNoCredentials(request);
        AssertNoCredentials(redeem);
        Assert.Equal(Elsewhere, redeem.OriginalUrl);
        Assert.Equal(Grant, redeem.Form()["assertion"]);
        Assert.Equal("DPoP", token.TokenType);
    }

    [Fact]
    public async Task AnAgentWithABearerTokenSendsNoProofWithTheRequest()
    {
        // The agent has a key, but LumoAuth answered Bearer: the token is not bound.
        using var signer = DpopProofSigner.Generate();
        _server.Queue(TokenPath, Reply.Json(AgentToken), Reply.Json(GrantAnswer));
        using var agent = Agent(signer);

        await agent.RequestWorkloadGrantAsync(Audience);

        Assert.Equal(2, _server.Requests.Count);
        Assert.Null(_server.Last.Header("DPoP"));
        AssertNoCredentials(_server.Last);
    }

    [Fact]
    public async Task AnAgentWithAKeyAlwaysSendsAProofWithTheRedeemCall()
    {
        using var signer = DpopProofSigner.Generate();
        _server.On(TokenPath, Reply.Json(TokenAnswer));
        using var agent = Agent(signer);

        await agent.RedeemWorkloadGrantAsync(Grant, Resource);

        // No sign-in: the grant is the only credential of the call.
        Assert.Equal(TokenUrl, Jwt.Claims(_server.Only.Header("DPoP")!).GetProperty("htu").GetString());
        AssertNoCredentials(_server.Only);
    }

    [Fact]
    public async Task TheAgentRedeemsAtItsOwnOrganizationByDefault()
    {
        _server.On(TokenPath, Reply.Json(TokenAnswer));
        using var agent = Agent();

        var token = await agent.RedeemWorkloadGrantAsync(Grant, Resource, new[] { "tickets:read" });

        var sent = _server.Only;
        Assert.Equal("POST", sent.Method);
        Assert.Equal(TokenUrl, sent.Url);
        Assert.Equal(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = Grant,
            ["resource"] = Resource,
            ["scope"] = "tickets:read",
        }, sent.Form());
        AssertNoCredentials(sent);
        Assert.Null(sent.Header("DPoP"));
        Assert.Equal("at-resource", token.AccessToken);
        Assert.Equal("Bearer", token.TokenType);
        Assert.Equal(900, token.ExpiresIn);
        Assert.Equal("tickets:read", token.Scope);
    }

    [Fact]
    public void TheTypeIsPublic()
    {
        Assert.True(typeof(WorkloadGrant).IsPublic);
        Assert.Equal("LumoAuth.Models", typeof(WorkloadGrant).Namespace);
    }
}
