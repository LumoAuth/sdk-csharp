using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using LumoAuth.Web;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests.Web;

/// <summary>The framework-neutral sign-in with FAPI 2: PAR, a signed request object, private_key_jwt, JARM and DPoP.</summary>
public sealed class AuthorizationCodeFlowFapiTests : IDisposable
{
    private const string Api = "/orgs/acme/api/v1";
    private const string ClientId = "fapi-app";
    private const string Callback = "https://app.example.com/cb";
    private readonly FakeServer _server = new();
    private readonly TestIssuer _issuer;
    private readonly ClientAssertionSigner _signer = ClientAssertionSigner.Generate("ES256", "app-key");
    private readonly DpopProofSigner _dpop = DpopProofSigner.Generate();

    public AuthorizationCodeFlowFapiTests()
    {
        _issuer = new TestIssuer(_server);
        _server.On(Api + "/oauth/par", Reply.Json(201, new { request_uri = "urn:ietf:params:oauth:request_uri:p1", expires_in = 60 }));
        _server.On(Api + "/oauth/userinfo", request => request.Header("Authorization")?.StartsWith("DPoP ", StringComparison.Ordinal) == true
            ? Reply.Json(new { sub = "u1", email = "ada@acme.com" })
            : Reply.Json(401, new { error = "invalid_token" }));
    }

    public void Dispose()
    {
        _issuer.Dispose();
        _signer.Dispose();
        _dpop.Dispose();
    }

    private AuthorizationCodeFlow Flow(string? responseMode = "jwt") => new(_server.NewClient(), ClientId, Callback)
    {
        Client = ClientAuthentication.PrivateKeyJwt(ClientId, _signer),
        UsePushedAuthorization = true,
        RequestObjectKey = _signer.Key,
        ResponseMode = responseMode,
        Dpop = _dpop,
        Scope = "openid offline_access",
    };

    private string Jarm(AuthorizationCodeFlow.PendingLogin login, string? code = "the-code", string? aud = ClientId)
        => _issuer.Sign(new { code, state = login.State, iss = _issuer.Issuer, aud, exp = Jwt.Now() + 600 }, "JWT");

    [Fact]
    public async Task AFapi2SignInPushesASignedRequestAndBindsTheTokens()
    {
        var flow = Flow();
        Assert.Throws<LumoAuthConfigException>(() => flow.Start());
        var login = await flow.StartAsync("/pay", new object[] { new { type = "payment_initiation", actions = new[] { "initiate" } } });

        // The URL carries only client_id and request_uri.
        var query = System.Web.HttpUtility.ParseQueryString(new Uri(login.AuthorizationUrl).Query);
        Assert.Equal(new[] { "client_id", "request_uri" }, query.AllKeys.OrderBy(k => k, StringComparer.Ordinal));
        // The push: a request object signed with the app key, a client assertion, a DPoP proof.
        var par = _server.Requests.Single(r => r.Path == Api + "/oauth/par");
        var form = par.Form();
        Assert.Equal(new[] { "client_assertion", "client_assertion_type", "client_id", "request" }, form.Keys.OrderBy(k => k, StringComparer.Ordinal));
        Assert.True(Jws.Verify(Jws.Decode(form["request"]), _signer.Jwk));
        var claims = Jwt.Claims(form["request"]);
        Assert.Equal("jwt", claims.GetProperty("response_mode").GetString());
        Assert.Equal(login.State, claims.GetProperty("state").GetString());
        Assert.Equal(JsonValueKind.Array, claims.GetProperty("authorization_details").ValueKind);
        Assert.Equal("payment_initiation", claims.GetProperty("authorization_details")[0].GetProperty("type").GetString());
        Assert.NotNull(par.Header("DPoP"));

        // The callback: a signed answer; the exchange with a new assertion and a proof of the same key; UserInfo with DPoP.
        _server.Queue(Api + "/oauth/token",
            Reply.Json(new { access_token = "at-1", token_type = "DPoP", expires_in = 3600, refresh_token = "rt-1", id_token = "the-id-token",
                             authorization_details = new object[] { new { type = "payment_initiation", actions = new[] { "initiate" }, extra = 1 } } }),
            Reply.Json(new { access_token = "at-2", token_type = "DPoP", expires_in = 3600 }));
        var user = await flow.CompleteAsync(login, new Dictionary<string, string?> { ["response"] = Jarm(login) });
        Assert.Equal("ada@acme.com", user.User.Email);
        Assert.Equal("payment_initiation", user.Tokens.AuthorizationDetails.Single().GetProperty("type").GetString());
        Assert.Equal(1, user.Tokens.AuthorizationDetails.Single().GetProperty("extra").GetInt32());
        var exchange = _server.Requests.First(r => r.Path == Api + "/oauth/token");
        Assert.Equal("the-code", exchange.Form()["code"]);
        Assert.Equal(login.CodeVerifier, exchange.Form()["code_verifier"]);
        Assert.False(exchange.Form().ContainsKey("client_secret"));
        Assert.NotEqual(Jwt.Claims(form["client_assertion"]).GetProperty("jti").GetString(), Jwt.Claims(exchange.Form()["client_assertion"]).GetProperty("jti").GetString());
        Assert.Equal(Jwt.Header(par.Header("DPoP")!).GetProperty("jwk").GetProperty("x").GetString(), Jwt.Header(exchange.Header("DPoP")!).GetProperty("jwk").GetProperty("x").GetString());
        var userinfo = _server.Requests.Single(r => r.Path == Api + "/oauth/userinfo");
        Assert.Equal("DPoP at-1", userinfo.Header("Authorization"));
        Assert.Equal(DpopProofSigner.AccessTokenHash("at-1"), Jwt.Claims(userinfo.Header("DPoP")!).GetProperty("ath").GetString());

        // The refresh: an assertion and a proof; the answer has no ID token, so the sign-in's one is kept.
        var renewed = await flow.RefreshAsync(user);
        Assert.Equal("at-2", renewed!.Tokens.AccessToken);
        Assert.Equal("rt-1", renewed.Tokens.RefreshToken);
        Assert.Equal("the-id-token", renewed.Tokens.IdToken);
        var refresh = _server.Requests.Last(r => r.Path == Api + "/oauth/token");
        Assert.True(refresh.Form().ContainsKey("client_assertion"));
        Assert.NotNull(refresh.Header("DPoP"));

        // Checks as the user carry the bound token with DPoP; the revocation authenticates with an assertion.
        _server.On("/api/v1/authz/check", Reply.Json(new { allowed = true }));
        await flow.ClientFor(renewed).Permissions.CheckAsync("payments.initiate");
        Assert.Equal("DPoP at-2", _server.Last.Header("Authorization"));
        _server.On(Api + "/oauth/revoke", Reply.Empty(200));
        await flow.RevokeAsync(renewed);
        Assert.True(_server.Last.Form().ContainsKey("client_assertion"));
        Assert.False(_server.Last.Form().ContainsKey("client_secret"));
    }

    [Fact]
    public async Task AnUnsignedOrForeignAnswerIsRefusedBeforeTheCodeIsUsed()
    {
        var flow = Flow();
        var login = await flow.StartAsync();
        var unsigned = await Assert.ThrowsAsync<LumoAuthTokenException>(() => flow.CompleteAsync(login, new Dictionary<string, string?> { ["code"] = "c", ["state"] = login.State }));
        Assert.Equal(LumoAuthTokenException.Reasons.Missing, unsigned.Reason);
        await Assert.ThrowsAsync<LumoAuthTokenException>(() => flow.CompleteAsync(login, new Dictionary<string, string?> { ["response"] = Jarm(login, aud: "another-app") }));
        var other = login with { State = "another-state" };
        Assert.Equal(LumoAuthTokenException.Reasons.WrongState,
            (await Assert.ThrowsAsync<LumoAuthTokenException>(() => flow.CompleteAsync(other, new Dictionary<string, string?> { ["response"] = Jarm(login) }))).Reason);
        // A signed refusal is the provider's error.
        var refused = _issuer.Sign(new { error = "access_denied", error_description = "no", state = login.State, iss = _issuer.Issuer, aud = ClientId, exp = Jwt.Now() + 600 }, "JWT");
        var error = await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => flow.CompleteAsync(login, new Dictionary<string, string?> { ["response"] = refused }));
        Assert.Equal("access_denied", error.Code);
        Assert.DoesNotContain(_server.Requests, r => r.Path == Api + "/oauth/token");
    }

    [Fact]
    public async Task ANonceRetryOfTheExchangeSignsANewAssertion()
    {
        var flow = Flow();
        var login = await flow.StartAsync();
        _server.Queue(Api + "/oauth/token",
            Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "n-1"),
            Reply.Json(new { access_token = "at-1", token_type = "DPoP", expires_in = 3600 }));
        await flow.CompleteAsync(login, new Dictionary<string, string?> { ["response"] = Jarm(login) });
        var attempts = _server.Requests.Where(r => r.Path == Api + "/oauth/token").ToArray();
        Assert.Equal(2, attempts.Length);
        Assert.NotEqual(Jwt.Claims(attempts[0].Form()["client_assertion"]).GetProperty("jti").GetString(), Jwt.Claims(attempts[1].Form()["client_assertion"]).GetProperty("jti").GetString());
        Assert.Equal("n-1", Jwt.Claims(attempts[1].Header("DPoP")!).GetProperty("nonce").GetString());
    }

    [Fact]
    public async Task APlainAnswerOfAnotherIssuerIsRefused()
    {
        var flow = new AuthorizationCodeFlow(_server.NewClient(), "web-client", Callback) { ClientSecret = "s" };
        var login = flow.Start();
        var e = await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() =>
            flow.CompleteAsync(login, new Dictionary<string, string?> { ["code"] = "c", ["state"] = login.State, ["iss"] = "https://evil.example" }));
        Assert.Equal("invalid_issuer", e.Code);
        Assert.Empty(_server.Requests);
        Assert.Throws<LumoAuthConfigException>(() => new AuthorizationCodeFlow(_server.NewClient(), "a", Callback) { RequestObjectKey = _signer.Key }.StartAsync().GetAwaiter().GetResult());
    }
}

/// <summary>RFC 9396 authorization_details in every user-authorization call, answer and verifier.</summary>
public class AuthorizationDetailsTests
{
    private const string Api = "/orgs/acme/api/v1";
    private static readonly object[] Payment = { new { type = "payment_initiation", actions = new[] { "initiate" }, instructedAmount = new { currency = "EUR", amount = "123.50" } } };
    private readonly FakeServer _server = new();

    [Fact]
    public async Task EveryUserAuthorizationCallSendsIt()
    {
        using var lumo = _server.NewClient();
        var request = new AuthorizationUrlRequest("app", "https://app/cb") { AuthorizationDetails = Payment };
        var url = new Uri(lumo.Auth.AuthorizationUrl(request));
        var fromUrl = JsonDocument.Parse(System.Web.HttpUtility.ParseQueryString(url.Query)["authorization_details"]!).RootElement;
        Assert.Equal("payment_initiation", fromUrl[0].GetProperty("type").GetString());
        Assert.Equal("123.50", fromUrl[0].GetProperty("instructedAmount").GetProperty("amount").GetString());

        _server.On(Api + "/oauth/par", Reply.Json(201, new { request_uri = "urn:x", expires_in = 60 }));
        await lumo.Auth.PushAuthorizationRequestAsync(request);
        Assert.Equal("payment_initiation", JsonDocument.Parse(_server.Last.Form()["authorization_details"]).RootElement[0].GetProperty("type").GetString());

        using var key = JwtSigningKey.Generate();
        var claims = Jwt.Claims(lumo.Auth.CreateRequestObject(request, new RequestObjectOptions { Key = key }));
        Assert.Equal(JsonValueKind.Array, claims.GetProperty("authorization_details").ValueKind);

        _server.On(Api + "/oauth/device_authorization", Reply.Json(new { device_code = "d", user_code = "U", verification_uri = "https://v", expires_in = 600, interval = 5 }));
        await lumo.Auth.DeviceAuthorizationAsync(new DeviceAuthorizationRequest { ClientId = "cli", AuthorizationDetails = Payment });
        Assert.StartsWith("[{\"type\":\"payment_initiation\"", _server.Last.Form()["authorization_details"]);

        // An application's CIBA request does not take it: LumoAuth would ignore it there (only an agent's request reads it).
        _server.On(Api + "/oauth/bc-authorize", Reply.Json(new { auth_req_id = "r", expires_in = 60, interval = 5 }));
        await lumo.Auth.BackchannelAuthorizeAsync(new BackchannelAuthenticationRequest { LoginHint = "ada@acme.com" }, ClientAuthentication.SecretPost("app", "s"));
        Assert.False(_server.Last.Form().ContainsKey("authorization_details"));
        var count = _server.Requests.Count;
        var refused = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.BackchannelAuthorizeAsync(new BackchannelAuthenticationRequest
        {
            LoginHint = "ada@acme.com",
            Extra = new Dictionary<string, string> { ["authorization_details"] = "[{\"type\":\"payment_initiation\"}]" },
        }, ClientAuthentication.SecretPost("app", "s")));
        Assert.Contains("LumoAgent.Approvals.RequireAsync", refused.Message, StringComparison.Ordinal);
        Assert.Equal(count, _server.Requests.Count);

        // Nothing is sent when the list is empty.
        Assert.DoesNotContain("authorization_details", lumo.Auth.AuthorizationUrl(request with { AuthorizationDetails = Array.Empty<object>() }), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ATokenRequestAsksForAllNoneOrPartOfTheGrant()
    {
        using var lumo = _server.NewClient();
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "at" }));
        await lumo.Auth.RefreshTokenAsync(new RefreshTokenRequest("rt", "app"));
        Assert.False(_server.Last.Form().ContainsKey("authorization_details"));                // null: the whole grant
        await lumo.Auth.RefreshTokenAsync(new RefreshTokenRequest("rt", "app") { AuthorizationDetails = Array.Empty<object>() });
        Assert.Equal("[]", _server.Last.Form()["authorization_details"]);                        // empty: none
        await lumo.Auth.RefreshTokenAsync(new RefreshTokenRequest("rt", "app") { AuthorizationDetails = Payment });
        Assert.StartsWith("[{\"type\":\"payment_initiation\"", _server.Last.Form()["authorization_details"]);
        await lumo.Auth.ExchangeCodeAsync(new CodeExchangeRequest("c", "https://app/cb", "app") { AuthorizationDetails = Payment });
        Assert.True(_server.Last.Form().ContainsKey("authorization_details"));

        // The flow's refresh takes the subset too.
        var flow = new LumoAuth.Web.AuthorizationCodeFlow(lumo, "app", "https://app/cb");
        var session = new LumoAuth.Web.AuthorizationCodeFlow.SignedIn(new UserInfo(), new TokenResponse { AccessToken = "a", RefreshToken = "rt" }, null);
        await flow.RefreshAsync(session, Array.Empty<object>());
        Assert.Equal("[]", _server.Last.Form()["authorization_details"]);
    }

    [Fact]
    public async Task ARefusalOfTheEntriesIsAnApiErrorWithItsCode()
    {
        using var lumo = _server.NewClient();
        _server.On(Api + "/oauth/par", Reply.Json(400, new { error = "invalid_authorization_details", error_description = "unknown type" }));
        var e = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.Auth.PushAuthorizationRequestAsync(new AuthorizationUrlRequest("app", "https://app/cb") { AuthorizationDetails = Payment }));
        Assert.Equal("invalid_authorization_details", e.Code);
        Assert.Equal(400, e.StatusCode);
        Assert.IsNotType<LumoAuthAuthenticationException>(e);
    }

    [Fact]
    public async Task OnlyAListOfObjectsWithATypeIsSent()
    {
        using var lumo = _server.NewClient();
        Assert.Throws<LumoAuthValidationException>(() => lumo.Auth.AuthorizationUrl(new AuthorizationUrlRequest("a", "https://b") { AuthorizationDetails = new object[] { new { actions = new[] { "x" } } } }));
        Assert.Throws<LumoAuthValidationException>(() => lumo.Auth.AuthorizationUrl(new AuthorizationUrlRequest("a", "https://b") { AuthorizationDetails = new object[] { new { type = "" } } }));
        Assert.Throws<LumoAuthValidationException>(() => lumo.Auth.AuthorizationUrl(new AuthorizationUrlRequest("a", "https://b") { AuthorizationDetails = new object[] { "payment" } }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.DeviceAuthorizationAsync(new DeviceAuthorizationRequest { ClientId = "c", AuthorizationDetails = new object[] { 42 } }));
        Assert.Empty(_server.Requests);
        // Any type name passes: LumoAuth checks the types.
        Assert.Contains("authorization_details", lumo.Auth.AuthorizationUrl(new AuthorizationUrlRequest("a", "https://b") { AuthorizationDetails = new object[] { new { type = "anything-the-server-knows" } } }), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnswersAndVerifiersExposeIt()
    {
        using var lumo = _server.NewClient();
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "at", authorization_details = new object[] { new { type = "payment_initiation", custom = new { a = 1 } }, "not-an-object" } }));
        var tokens = await lumo.Auth.ClientCredentialsAsync("c", "s");
        Assert.Single(tokens.AuthorizationDetails);
        Assert.Equal(1, tokens.AuthorizationDetails[0].GetProperty("custom").GetProperty("a").GetInt32());
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "at", authorization_details = "garbage" }));
        Assert.Empty((await lumo.Auth.ClientCredentialsAsync("c", "s")).AuthorizationDetails);

        _server.On(Api + "/oauth/introspect", Reply.Json(new { active = true, authorization_details = new object[] { new { type = "account_access", locations = new[] { "https://bank.example" } } } }));
        var info = await lumo.Auth.IntrospectAsync("t", ClientAuthentication.SecretBasic("c", "s"));
        Assert.Equal("account_access", info.AuthorizationDetails.Single().GetProperty("type").GetString());

        var server = new FakeServer();
        using var issuer = new TestIssuer(server);
        var verifier = new LumoAuth.Tokens.AccessTokenVerifier(new LumoAuth.Tokens.AccessTokenVerifierOptions { Issuer = issuer.Issuer, Resource = "https://api", HttpClient = server.Client });
        var claims = await verifier.VerifyAsync(issuer.Sign(new
        {
            iss = issuer.Issuer, aud = "https://api", sub = "u1", exp = Jwt.Now() + 300,
            authorization_details = new object[] { new { type = "payment_initiation", identifier = "INV-1" } },
        }));
        Assert.Equal("INV-1", claims.AuthorizationDetails.Single().GetProperty("identifier").GetString());
    }
}
