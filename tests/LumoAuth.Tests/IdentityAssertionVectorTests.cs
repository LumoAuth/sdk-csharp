using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary><c>vectors/identity-assertion.json</c>: the request of an identity assertion (ID-JAG) and its redemption.</summary>
public sealed class IdentityAssertionVectorTests
{
    private const string Token = "/orgs/acme/api/v1/oauth/token";

    private readonly FakeServer _server = new();

    private static JsonElement Vector() => ContractFiles.Load("vectors/identity-assertion.json");

    private LumoAuthClient Application(Action<LumoAuthOptions>? more = null)
        => _server.NewClient(configure: o => { o.ClientId = "agent-app"; o.ClientSecret = "agent-app-secret"; more?.Invoke(o); });

    private static IOrderedEnumerable<KeyValuePair<string, string>> Expected(JsonElement form)
        => form.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!).OrderBy(p => p.Key, StringComparer.Ordinal);

    private static IOrderedEnumerable<KeyValuePair<string, string>> WithoutClient(IReadOnlyDictionary<string, string> form)
        => form.Where(p => p.Key is not ("client_id" or "client_secret")).ToDictionary(p => p.Key, p => p.Value).OrderBy(p => p.Key, StringComparer.Ordinal);

    private static IEnumerable<string>? Scopes(JsonElement input)
        => input.TryGetProperty("scope", out var scope) ? scope.EnumerateArray().Select(s => s.GetString()!) : null;

    [SkippableFact]
    public async Task TheRequestSendsTheFormOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        var constants = vector.GetProperty("constants");
        Assert.Equal(AuthResource.IdentityAssertionTokenType, constants.GetProperty("token_type").GetProperty("value").GetString());
        Assert.Equal(AuthResource.IdentityAssertionTyp, constants.GetProperty("assertion_type").GetProperty("value").GetString());
        Assert.Equal(AuthResource.JwtBearerGrant, constants.GetProperty("grant_type").GetProperty("value").GetString());
        Assert.Equal(AuthResource.IdentityAssertionGrantProfile, constants.GetProperty("grant_profile").GetProperty("value").GetString());
        var cases = vector.GetProperty("cases");
        using var lumo = Application();

        var full = cases.GetProperty("request");
        _server.On(Token, Reply.Json(full.GetProperty("answer").GetRawText()));
        var input = full.GetProperty("input");
        var assertion = await lumo.Auth.RequestIdentityAssertionAsync(input.GetProperty("id_token").GetString()!, input.GetProperty("audience").GetString()!, Scopes(input));

        Assert.Equal(Expected(full.GetProperty("form")), WithoutClient(_server.Only.Form()));
        Assert.Equal("agent-app", _server.Only.Form()["client_id"]);
        Assert.Equal("agent-app-secret", _server.Only.Form()["client_secret"]);
        Assert.Null(_server.Only.Header("Authorization"));
        Assert.Null(_server.Only.Header("X-API-Key"));
        var result = full.GetProperty("result");
        Assert.Equal(result.GetProperty("assertion").GetString(), assertion.Assertion);
        Assert.Equal(result.GetProperty("expires_in").GetInt32(), assertion.ExpiresIn);
        Assert.Equal(result.GetProperty("scope").GetString(), assertion.Scope);
        Assert.Equal(result.GetProperty("audience").GetString(), assertion.Audience);
        Assert.Equal(new[] { "mcp:read", "mcp:write" }, assertion.Scopes);
        Assert.DoesNotContain(assertion.Assertion, assertion.ToString()); // not in the debug form

        // With a resource. The trailing slash of the audience is kept.
        var withResource = cases.GetProperty("request_with_resource");
        input = withResource.GetProperty("input");
        var second = await lumo.Auth.RequestIdentityAssertionAsync(input.GetProperty("id_token").GetString()!, input.GetProperty("audience").GetString()!, resource: input.GetProperty("resource").GetString());
        Assert.Equal(Expected(withResource.GetProperty("form")), WithoutClient(_server.Last.Form()));
        Assert.Equal("https://auth.wiki-app.example.com/", second.Audience);

        // An answer that is not an assertion.
        foreach (var body in new[]
                 {
                     cases.GetProperty("request_wrong_issued_type").GetProperty("answer").GetRawText(),
                     "{\"access_token\":\"A\"}",
                     "{\"issued_token_type\":\"urn:ietf:params:oauth:token-type:id-jag\"}",
                 })
        {
            _server.On(Token, Reply.Json(body));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestIdentityAssertionAsync("USER.ID.TOKEN", "https://auth.wiki-app.example.com"));
        }
        _server.On(Token, Reply.Json(400, new { error = "invalid_target" }));
        var refused = await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => lumo.Auth.RequestIdentityAssertionAsync("USER.ID.TOKEN", "https://auth.wiki-app.example.com"));
        Assert.Equal("invalid_target", refused.Code);
    }

    [SkippableFact]
    public async Task TheRedemptionSendsTheAssertionWithTheApplicationsCredential()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var cases = Vector().GetProperty("cases");
        var redeem = cases.GetProperty("redeem");
        _server.On(Token, Reply.Json(redeem.GetProperty("answer").GetRawText()));
        using var lumo = Application();

        var tokens = await lumo.Auth.RedeemIdentityAssertionAsync(redeem.GetProperty("input").GetProperty("assertion").GetString()!);

        Assert.Equal(Expected(redeem.GetProperty("form")), WithoutClient(_server.Only.Form()));
        Assert.Equal("agent-app", _server.Only.Form()["client_id"]);
        Assert.Null(_server.Only.Header("Authorization"));
        Assert.Null(_server.Only.Header("DPoP"));
        foreach (var never in new[] { "resource", "audience" })
        {
            Assert.DoesNotContain(never, _server.Only.Form().Keys);
        }
        var result = redeem.GetProperty("result");
        Assert.Equal(result.GetProperty("access_token").GetString(), tokens.AccessToken);
        Assert.Equal(result.GetProperty("token_type").GetString(), tokens.TokenType);
        Assert.Equal(result.GetProperty("expires_in").GetInt32(), tokens.ExpiresIn);
        Assert.Equal(result.GetProperty("scope").GetString(), tokens.Scope);
        Assert.Null(tokens.RefreshToken);

        // Fewer scopes, and the record that the request returned.
        var narrowed = cases.GetProperty("redeem_narrowed");
        await lumo.Auth.RedeemIdentityAssertionAsync(new IdentityAssertion("ID.JAG.VALUE"), Scopes(narrowed.GetProperty("input")));
        Assert.Equal(Expected(narrowed.GetProperty("form")), WithoutClient(_server.Last.Form()));

        // An error is not followed by a second attempt: an assertion works once.
        _server.Reset();
        _server.On(Token, Reply.Json(400, new { error = "invalid_grant" }));
        await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => lumo.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE"));
        _server.On(Token, Reply.Json(503, new { error = "temporarily_unavailable" }));
        await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => lumo.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE"));
        _server.On(Token, _ => throw new HttpRequestException("connection reset"));
        await Assert.ThrowsAsync<LumoAuthNetworkException>(() => lumo.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE"));
        Assert.Equal(3, _server.Requests.Count);
        _server.On(Token, Reply.Json(new { token_type = "Bearer" }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE"));
    }

    [Fact]
    public async Task WithADpopSignerTheRedemptionCarriesAProofAndRepeatsOnceForANonce()
    {
        using var dpop = DpopProofSigner.Generate();
        using var lumo = Application(o => o.Dpop = dpop);
        var calls = 0;
        _server.On(Token, _ => ++calls == 1
            ? Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "nonce-1")
            : Reply.Json(new { access_token = "ACCESS", token_type = "DPoP", expires_in = 3600 }));

        var tokens = await lumo.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE");

        Assert.Equal("DPoP", tokens.TokenType);
        Assert.Equal(2, _server.Requests.Count);
        Assert.All(_server.Requests, r => Assert.Equal("ID.JAG.VALUE", r.Form()["assertion"]));
        Assert.False(Jwt.Claims(_server.Requests[0].Header("DPoP")!).TryGetProperty("nonce", out _));
        Assert.Equal("nonce-1", Jwt.Claims(_server.Requests[1].Header("DPoP")!).GetProperty("nonce").GetString());
        Assert.False(Jwt.Claims(_server.Requests[1].Header("DPoP")!).TryGetProperty("ath", out _));
    }

    [SkippableFact]
    public async Task ABadInputOrAMissingCredentialMakesNoRequest()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        using var lumo = Application();
        var ran = 0;
        foreach (var invalid in Vector().GetProperty("invalid_inputs").EnumerateArray())
        {
            var input = invalid.GetProperty("input");
            if (invalid.GetProperty("call").GetString() == "request")
            {
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RequestIdentityAssertionAsync(input.GetProperty("id_token").GetString()!, input.GetProperty("audience").GetString()!));
            }
            else
            {
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RedeemIdentityAssertionAsync(input.GetProperty("assertion").GetString()!));
            }
            ran++;
        }
        Assert.True(ran >= 3);
        // Both calls need a client credential.
        using var plain = _server.NewClient();
        var error = await Assert.ThrowsAsync<LumoAuthConfigException>(() => plain.Auth.RequestIdentityAssertionAsync("USER.ID.TOKEN", "https://auth.wiki-app.example.com"));
        Assert.Contains("LUMOAUTH_CLIENT_SECRET", error.Message);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => plain.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE"));
        using var half = _server.NewClient(configure: o => o.ClientId = "agent-app");
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => half.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE"));
        Assert.Empty(_server.Requests);
        // A client authentication of the call works without options.
        _server.On(Token, Reply.Json(new { access_token = "ACCESS", token_type = "Bearer" }));
        await plain.Auth.RedeemIdentityAssertionAsync("ID.JAG.VALUE", client: ClientAuthentication.SecretPost("agent-app-at-wiki", "s"));
        Assert.Equal("agent-app-at-wiki", _server.Only.Form()["client_id"]);
    }
}
