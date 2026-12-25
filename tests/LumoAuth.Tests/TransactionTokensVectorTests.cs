using System.Text.Json;
using System.Text.Json.Nodes;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using LumoAuth.Tokens;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary><c>vectors/transaction-tokens.json</c>: the request of a transaction token and its local check.</summary>
public sealed class TransactionTokensVectorTests
{
    private const string Token = "/orgs/acme/api/v1/oauth/token";

    private readonly FakeServer _server = new();

    private static JsonElement Vector() => ContractFiles.Load("vectors/transaction-tokens.json");

    private LumoAuthClient Application() => _server.NewClient(configure: o => { o.ClientId = "gateway-client"; o.ClientSecret = "gateway-secret"; });

    private static Dictionary<string, string> Expected(JsonElement form) => form.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);

    private static Dictionary<string, string> WithoutClient(IReadOnlyDictionary<string, string> form)
        => form.Where(p => p.Key is not ("client_id" or "client_secret" or "client_assertion" or "client_assertion_type")).ToDictionary(p => p.Key, p => p.Value);

    [SkippableFact]
    public async Task TheRequestSendsTheFormOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        Assert.Equal(AuthResource.TransactionTokenType, vector.GetProperty("constants").GetProperty("token_type").GetProperty("value").GetString());
        Assert.Equal(AuthResource.TransactionTokenTyp, vector.GetProperty("constants").GetProperty("typ").GetProperty("value").GetString());
        Assert.Equal(TransactionTokenVerifier.AudienceSuffix, vector.GetProperty("constants").GetProperty("audience_suffix").GetProperty("value").GetString());
        var cases = vector.GetProperty("cases");
        var full = cases.GetProperty("request");
        _server.On(Token, Reply.Json(full.GetProperty("answer").GetRawText()));
        using var lumo = Application();

        var input = full.GetProperty("input");
        var txn = await lumo.Auth.RequestTransactionTokenAsync(
            input.GetProperty("subject_token").GetString()!,
            purpose: input.GetProperty("purpose").GetString(),
            scopes: input.GetProperty("scope").EnumerateArray().Select(s => s.GetString()!));

        var form = _server.Only.Form();
        var expected = Expected(full.GetProperty("form"));
        var sent = WithoutClient(form);
        Assert.Equal(expected.Keys.OrderBy(k => k, StringComparer.Ordinal), sent.Keys.OrderBy(k => k, StringComparer.Ordinal));
        foreach (var (name, value) in expected)
        {
            if (name == "azd")
            {
                Assert.True(JsonNode.DeepEquals(JsonNode.Parse(value), JsonNode.Parse(sent[name])), sent[name]);
            }
            else
            {
                Assert.Equal(value, sent[name]);
            }
        }
        // The application authenticates, and its API key does not go to the token endpoint.
        Assert.Equal("gateway-client", form["client_id"]);
        Assert.Equal("gateway-secret", form["client_secret"]);
        Assert.Null(_server.Only.Header("Authorization"));
        Assert.Null(_server.Only.Header("X-API-Key"));
        foreach (var never in new[] { "resource", "audience", "actor_token", "scope", "requested_token_lifetime" })
        {
            Assert.DoesNotContain(never, form.Keys);
        }
        var result = full.GetProperty("result");
        Assert.Equal(result.GetProperty("token").GetString(), txn.Token);
        Assert.Equal(result.GetProperty("expires_in").GetInt32(), txn.ExpiresIn);
        Assert.Equal(result.GetProperty("issued_token_type").GetString(), txn.IssuedTokenType);
        Assert.DoesNotContain(txn.Token, txn.ToString()); // not in the debug form

        // Only the subject token.
        _server.Reset();
        _server.On(Token, Reply.Json(full.GetProperty("answer").GetRawText()));
        await lumo.Auth.RequestTransactionTokenAsync("USER_ACCESS_TOKEN");
        Assert.Equal(Expected(cases.GetProperty("request_minimal").GetProperty("form")).OrderBy(p => p.Key, StringComparer.Ordinal), WithoutClient(_server.Only.Form()).OrderBy(p => p.Key, StringComparer.Ordinal));

        // Two scopes are joined with one space in azd.scope.
        var two = cases.GetProperty("request_two_scopes");
        await lumo.Auth.RequestTransactionTokenAsync("USER_ACCESS_TOKEN", scopes: two.GetProperty("input").GetProperty("scope").EnumerateArray().Select(s => s.GetString()!));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(two.GetProperty("azd").GetRawText()), JsonNode.Parse(_server.Last.Form()["azd"])));

        // Another subject token type, and a client authentication of the call.
        await lumo.Auth.RequestTransactionTokenAsync("ID.TOKEN", subjectTokenType: AuthResource.TokenTypeIdToken, client: ClientAuthentication.SecretPost("other-client", "other-secret"));
        Assert.Equal(AuthResource.TokenTypeIdToken, _server.Last.Form()["subject_token_type"]);
        Assert.Equal("other-client", _server.Last.Form()["client_id"]);

        // An answer that is not a transaction token.
        foreach (var body in new[]
                 {
                     cases.GetProperty("wrong_issued_type").GetProperty("answer").GetRawText(),
                     "{\"issued_token_type\":\"urn:ietf:params:oauth:token-type:txn_token\"}",
                     "{\"access_token\":\"\",\"issued_token_type\":\"urn:ietf:params:oauth:token-type:txn_token\"}",
                     "{\"access_token\":\"T\"}",
                 })
        {
            _server.On(Token, Reply.Json(body));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestTransactionTokenAsync("USER_ACCESS_TOKEN"));
        }

        // The errors of the server are the usual classes.
        _server.On(Token, Reply.Json(400, new { error = "invalid_request", error_description = "Transaction tokens are not enabled." }));
        var refused = await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => lumo.Auth.RequestTransactionTokenAsync("USER_ACCESS_TOKEN"));
        Assert.Equal("invalid_request", refused.Code);
    }

    [Fact]
    public async Task ABadInputIsRefusedBeforeAnyRequest()
    {
        using var lumo = Application();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestTransactionTokenAsync(""));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestTransactionTokenAsync("T", subjectTokenType: AuthResource.TokenTypeRefreshToken));
        foreach (var purpose in new[] { "", "two words", new string('p', 65), "tab\there", "caf\u00e9", "line\n" })
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestTransactionTokenAsync("T", purpose: purpose));
        }
        // No application credential.
        using var plain = _server.NewClient();
        var error = await Assert.ThrowsAsync<LumoAuthConfigException>(() => plain.Auth.RequestTransactionTokenAsync("T"));
        Assert.Contains("LUMOAUTH_CLIENT_ID", error.Message);
        Assert.Empty(_server.Requests);
        // 64 characters are allowed.
        _server.On(Token, Reply.Json(new { access_token = "X", issued_token_type = AuthResource.TransactionTokenType }));
        await lumo.Auth.RequestTransactionTokenAsync("T", purpose: new string('p', 64));
    }

    [Fact]
    public async Task AnAgentMakesTheCallAsItself()
    {
        using var agent = _server.NewAgent();
        _server.On(Token, Reply.Json(new { access_token = "TXN", issued_token_type = AuthResource.TransactionTokenType, expires_in = 300 }));
        var txn = await agent.RequestTransactionTokenAsync("USER_ACCESS_TOKEN", purpose: "schedule-meeting");
        Assert.Equal("TXN", txn.Token);
        var form = _server.Only.Form();
        Assert.Equal("agent-client", form["client_id"]);
        Assert.Equal("agent-secret", form["client_secret"]);
        Assert.Equal("USER_ACCESS_TOKEN", form["subject_token"]);
        Assert.Null(_server.Only.Header("Authorization"));

        // An API-key agent has no OAuth credential for this call, and its key is never a subject token.
        _server.Reset();
        using var keyed = _server.NewAgent(configure: o => { o.ClientId = null; o.ClientSecret = null; o.ApiKey = "agk_3f0c9a"; });
        var error = await Assert.ThrowsAsync<LumoAuthConfigException>(() => keyed.RequestTransactionTokenAsync("USER_ACCESS_TOKEN"));
        Assert.DoesNotContain("agk_3f0c9a", error.ToString());
        Assert.Empty(_server.Requests);
    }

    [SkippableFact]
    public async Task TheVerifierAcceptsTheGoodTokenAndRefusesEveryChange()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var cases = Vector().GetProperty("verify_cases");
        var issuerUrl = cases.GetProperty("issuer").GetString()!;
        var goodHeader = cases.GetProperty("good_header");
        using var issuer = new TestIssuer(_server, goodHeader.GetProperty("alg").GetString()!, goodHeader.GetProperty("kid").GetString()!, issuerUrl);
        using var stranger = JwtSigningKey.Generate("ES256", goodHeader.GetProperty("kid").GetString()!);
        var time = new ManualTimeProvider();
        var now = Jwt.Now(time);
        var verifier = new TransactionTokenVerifier(new TransactionTokenVerifierOptions { Issuer = issuerUrl, HttpClient = _server.Client, TimeProvider = time });
        Assert.Equal(cases.GetProperty("audience").GetString(), verifier.Audience);

        object? Value(JsonElement value) => value.ValueKind == JsonValueKind.String && value.GetString()!.StartsWith("<now", StringComparison.Ordinal)
            ? now + (value.GetString() == "<now>" ? 0 : long.Parse(value.GetString()![4..^1].Replace(" ", "", StringComparison.Ordinal), System.Globalization.CultureInfo.InvariantCulture))
            : value;
        Dictionary<string, object?> Claims() => cases.GetProperty("good_claims").EnumerateObject().ToDictionary(p => p.Name, p => Value(p.Value));

        var good = issuer.Sign(Claims(), goodHeader.GetProperty("typ").GetString()!);
        var txn = await verifier.VerifyAsync(good);
        Assert.Equal("9f6c1c9e2a", txn.Txn);
        Assert.Equal("0195f3c2-0000-7000-8000-000000000001", txn.Subject);
        Assert.Equal("schedule-meeting", txn.Purpose);
        Assert.Equal("calendar:read", txn.Scope);
        Assert.True(txn.HasScope("calendar:read"));
        Assert.False(txn.HasScope("mail:send"));
        Assert.Equal("gateway-client", txn.RequestingWorkload);
        Assert.Null(txn.RequestIp);
        Assert.Equal(now, txn.IssuedAt!.Value.ToUnixTimeSeconds());
        Assert.Equal(now + 300, txn.ExpiresAt.ToUnixTimeSeconds());

        var ran = 0;
        foreach (var refused in cases.GetProperty("refused").EnumerateArray())
        {
            var header = new Dictionary<string, object?> { ["alg"] = goodHeader.GetProperty("alg").GetString(), ["typ"] = goodHeader.GetProperty("typ").GetString(), ["kid"] = goodHeader.GetProperty("kid").GetString() };
            var claims = Claims();
            var otherKey = false;
            foreach (var change in refused.GetProperty("change").EnumerateObject())
            {
                if (change.Name == "signature")
                {
                    otherKey = true;
                }
                else if (change.Name.StartsWith("header.", StringComparison.Ordinal))
                {
                    header[change.Name[7..]] = change.Value.GetString();
                }
                else
                {
                    claims[change.Name[7..]] = Value(change.Value);
                }
            }
            var alg = (string)header["alg"]!;
            var token = alg is "none" or "HS256"
                ? Jwt.Forge(header, claims)
                : issuer.Sign(claims, (string)header["typ"]!, otherKey ? stranger : null);
            await Assert.ThrowsAsync<LumoAuthTokenException>(() => verifier.VerifyAsync(token));
            ran++;
        }
        Assert.True(ran >= 9);

        // The leeway is 60 seconds at most, and the times are checked with it.
        await verifier.VerifyAsync(issuer.Sign(new Dictionary<string, object?>(Claims()) { ["exp"] = now - 30 }, "txn_token+jwt"));
        foreach (var (name, value) in new (string, object?)[] { ("iat", now + 120), ("nbf", now + 120), ("exp", "soon"), ("exp", null), ("txn", ""), ("sub", null), ("aud", null), ("iat", "now") })
        {
            var claims = Claims();
            claims[name] = value;
            await Assert.ThrowsAsync<LumoAuthTokenException>(() => verifier.VerifyAsync(issuer.Sign(claims, "txn_token+jwt")));
        }
        foreach (var typ in new[] { "TXN_TOKEN+JWT", "application/txn_token+jwt", "" })
        {
            await Assert.ThrowsAsync<LumoAuthTokenException>(() => verifier.VerifyAsync(issuer.Sign(Claims(), typ)));
        }
        foreach (var notAToken in new[] { "", "a.b", "not a token", good + ".x" })
        {
            await Assert.ThrowsAsync<LumoAuthTokenException>(() => verifier.VerifyAsync(notAToken));
        }
        Assert.Throws<LumoAuthConfigException>(() => new TransactionTokenVerifier(new TransactionTokenVerifierOptions { Issuer = issuerUrl, ClockSkew = TimeSpan.FromSeconds(61) }));

        // An access token verifier refuses a transaction token, and the other way round.
        var access = new AccessTokenVerifier(new AccessTokenVerifierOptions { Issuer = issuerUrl, Resource = verifier.Audience, HttpClient = _server.Client, TimeProvider = time });
        var wrongType = await Assert.ThrowsAsync<LumoAuthTokenException>(() => access.VerifyAsync(good));
        Assert.Equal(LumoAuthTokenException.Reasons.WrongType, wrongType.Reason);
        var asAccessToken = issuer.Sign(Claims(), "at+jwt");
        wrongType = await Assert.ThrowsAsync<LumoAuthTokenException>(() => verifier.VerifyAsync(asAccessToken));
        Assert.Equal(LumoAuthTokenException.Reasons.WrongType, wrongType.Reason);
    }
}
