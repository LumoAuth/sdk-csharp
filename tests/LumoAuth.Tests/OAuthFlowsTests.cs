using System.Text;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class OAuthFlowsTests
{
    private const string Api = "/orgs/acme/api/v1";
    private const string Token = Api + "/oauth/token";
    private readonly FakeServer _server = new();

    private LumoAuthClient Lumo(Action<LumoAuthOptions>? configure = null) => _server.NewClient(configure: configure);

    private static Reply OAuthError(string error, int status = 400) => Reply.Json(status, new { error, error_description = error + " (test)" });

    private static Reply Tokens(string accessToken = "at-1", string type = "Bearer") => Reply.Json(new { access_token = accessToken, token_type = type, expires_in = 3600, refresh_token = "rt-1", scope = "openid" });

    // ── device authorization ──────────────────────────────────────────

    [Fact]
    public async Task APublicClientStartsTheDeviceFlowWithItsClientIdOnly()
    {
        _server.On(Api + "/oauth/device_authorization", Reply.Json(new
        {
            device_code = "dc-secret", user_code = "WDJB-MJHT", verification_uri = "https://lumo.test/device",
            verification_uri_complete = "https://lumo.test/device?user_code=WDJB-MJHT", expires_in = 600, interval = 5,
        }));
        var device = await Lumo().Auth.DeviceAuthorizationAsync(new DeviceAuthorizationRequest { ClientId = "cli", Scopes = new[] { "openid", "offline_access" }, Resource = "https://api.example.com" });
        var sent = _server.Only;
        Assert.Equal("POST", sent.Method);
        Assert.Equal(new Dictionary<string, string> { ["client_id"] = "cli", ["scope"] = "openid offline_access", ["resource"] = "https://api.example.com" }, sent.Form());
        Assert.Null(sent.Header("X-API-Key"));
        Assert.Null(sent.Header("Authorization"));
        Assert.Equal("WDJB-MJHT", device.UserCode);
        Assert.Equal("https://lumo.test/device?user_code=WDJB-MJHT", device.VerificationUriComplete);
        Assert.Equal(600, device.ExpiresIn);
        Assert.Equal(5, device.Interval);
        Assert.DoesNotContain("dc-secret", device.ToString(), StringComparison.Ordinal);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Auth.DeviceAuthorizationAsync(new DeviceAuthorizationRequest()));
    }

    [Fact]
    public async Task AConfidentialClientAuthenticatesTheDeviceRequest()
    {
        _server.On(Api + "/oauth/device_authorization", Reply.Json(new { device_code = "dc", user_code = "A-B", verification_uri = "https://lumo.test/device", expires_in = 600, interval = 5 }));
        await Lumo().Auth.DeviceAuthorizationAsync(new DeviceAuthorizationRequest { Client = ClientAuthentication.SecretBasic("tv-app", "s3cret") });
        // HTTP Basic names the client; no client_id in the body.
        Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("tv-app:s3cret")), _server.Only.Header("Authorization"));
        Assert.False(_server.Only.Form().ContainsKey("client_id"));
    }

    [Fact]
    public async Task PollingWaitsTheIntervalAddsFiveSecondsOnSlowDownAndKeepsPollingWhilePending()
    {
        var time = new ManualTimeProvider();
        _server.Queue(Token, OAuthError("authorization_pending"), OAuthError("slow_down"), OAuthError("authorization_pending"), Tokens());
        var device = new DeviceAuthorization { DeviceCode = "dc", UserCode = "A-B", VerificationUri = "https://lumo.test/device", ExpiresIn = 600, Interval = 5 };
        var tokens = await Lumo().Auth.PollDeviceTokenAsync(device, new TokenPollOptions { ClientId = "cli", TimeProvider = time });
        Assert.Equal("at-1", tokens.AccessToken);
        Assert.Equal(new[] { 5, 5, 10, 10 }, time.Delays.Select(d => (int)d.TotalSeconds));
        Assert.Equal(4, _server.Requests.Count);
        Assert.All(_server.Requests, r => Assert.Equal(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code", ["device_code"] = "dc", ["client_id"] = "cli",
        }, r.Form()));
    }

    [Fact]
    public async Task ARefusalAndAnExpiryAreTheApprovalErrors()
    {
        var time = new ManualTimeProvider();
        _server.Queue(Token, OAuthError("authorization_pending"), OAuthError("access_denied"));
        var denied = await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => Lumo().Auth.PollDeviceTokenAsync("dc", new TokenPollOptions { ClientId = "cli", TimeProvider = time }));
        Assert.Equal("access_denied", denied.OAuthError);
        Assert.Equal(ApprovalResult.StatusDenied, denied.Approval.Status);
        Assert.IsAssignableFrom<LumoAuthPermissionDeniedException>(denied.InnerException);

        _server.Queue(Token, OAuthError("expired_token"));
        var expired = await Assert.ThrowsAsync<LumoAuthApprovalTimeoutException>(() => Lumo().Auth.PollDeviceTokenAsync("dc", new TokenPollOptions { ClientId = "cli", TimeProvider = time }));
        Assert.Equal("expired_token", expired.OAuthError);

        // Other errors are the usual API errors.
        _server.Queue(Token, OAuthError("invalid_grant"));
        var other = await Assert.ThrowsAsync<LumoAuthApiException>(() => Lumo().Auth.PollDeviceTokenAsync("dc", new TokenPollOptions { ClientId = "cli", TimeProvider = time }));
        Assert.Equal("invalid_grant", other.Code);
        _server.Queue(Token, OAuthError("invalid_client", 401));
        await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => Lumo().Auth.PollDeviceTokenAsync("dc", new TokenPollOptions { ClientId = "cli", TimeProvider = time }));
    }

    [Fact]
    public async Task PollingStopsAtTheDeadline()
    {
        var time = new ManualTimeProvider();
        _server.On(Token, OAuthError("authorization_pending"));
        var e = await Assert.ThrowsAsync<LumoAuthApprovalTimeoutException>(() =>
            Lumo().Auth.PollDeviceTokenAsync("dc", new TokenPollOptions { ClientId = "cli", Interval = TimeSpan.FromSeconds(5), ExpiresIn = TimeSpan.FromSeconds(12), TimeProvider = time }));
        Assert.Equal("deadline", e.OAuthError);
        Assert.Equal(2, _server.Requests.Count);
        Assert.Equal(new[] { 5, 5 }, time.Delays.Select(d => (int)d.TotalSeconds));
    }

    [Fact]
    public async Task PollingCanBeCancelled()
    {
        _server.On(Token, OAuthError("authorization_pending"));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Lumo().Auth.PollDeviceTokenAsync("dc", new TokenPollOptions { ClientId = "cli", Interval = TimeSpan.FromSeconds(30) }, cts.Token));
    }

    // ── CIBA ──────────────────────────────────────────────────────────

    [Fact]
    public async Task CibaNamesTheUserAndPollsWithTheCibaGrant()
    {
        _server.On(Api + "/oauth/bc-authorize", Reply.Json(new { auth_req_id = "req-secret", expires_in = 300, interval = 2 }));
        var client = ClientAuthentication.SecretPost("back-office", "s3cret");
        var request = new BackchannelAuthenticationRequest
        {
            LoginHint = "ada@acme.com", Scopes = new[] { "openid", "payments:approve" }, BindingMessage = "Order 7741", RequestedExpiry = 120, AcrValues = "mfa",
        };
        var started = await Lumo().Auth.BackchannelAuthorizeAsync(request, client);
        Assert.Equal(new Dictionary<string, string>
        {
            ["scope"] = "openid payments:approve", ["login_hint"] = "ada@acme.com", ["binding_message"] = "Order 7741", ["acr_values"] = "mfa",
            ["requested_expiry"] = "120", ["client_id"] = "back-office", ["client_secret"] = "s3cret",
        }, _server.Only.Form());
        Assert.DoesNotContain("req-secret", started.ToString(), StringComparison.Ordinal);

        var time = new ManualTimeProvider();
        _server.Reset();
        _server.Queue(Token, OAuthError("authorization_pending"), Tokens("ciba-at"));
        var tokens = await Lumo().Auth.PollBackchannelTokenAsync(started, new TokenPollOptions { Client = client, TimeProvider = time });
        Assert.Equal("ciba-at", tokens.AccessToken);
        Assert.Equal(new[] { 2, 2 }, time.Delays.Select(d => (int)d.TotalSeconds));
        Assert.Equal("urn:openid:params:grant-type:ciba", _server.Last.Form()["grant_type"]);
        Assert.Equal("req-secret", _server.Last.Form()["auth_req_id"]);
        Assert.Equal("s3cret", _server.Last.Form()["client_secret"]);

        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Auth.BackchannelAuthorizeAsync(new BackchannelAuthenticationRequest(), client));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Lumo().Auth.BackchannelAuthorizeAsync(request with { IdTokenHint = "id" }, client));
        Assert.DoesNotContain("id-token-value", (request with { IdTokenHint = "id-token-value" }).ToString(), StringComparison.Ordinal);
    }

    // ── PAR ───────────────────────────────────────────────────────────

    [Fact]
    public async Task APushedRequestCarriesTheParametersAndTheUrlOnlyTheRequestUri()
    {
        _server.On(Api + "/oauth/par", Reply.Json(201, new { request_uri = "urn:ietf:params:oauth:request_uri:abc", expires_in = 60 }));
        var lumo = Lumo();
        var pushed = await lumo.Auth.PushAuthorizationRequestAsync(
            new AuthorizationUrlRequest("web-app", "https://app.example.com/cb") { State = "st", CodeChallenge = "ch", Nonce = "n1", ResponseMode = "jwt" },
            ClientAuthentication.SecretBasic("web-app", "s3cret"));
        Assert.Equal("urn:ietf:params:oauth:request_uri:abc", pushed.RequestUri);
        Assert.Equal(60, pushed.ExpiresIn);
        var form = _server.Only.Form();
        Assert.Equal("code", form["response_type"]);
        Assert.Equal("https://app.example.com/cb", form["redirect_uri"]);
        Assert.Equal("openid profile email", form["scope"]);
        Assert.Equal("st", form["state"]);
        Assert.Equal("ch", form["code_challenge"]);
        Assert.Equal("S256", form["code_challenge_method"]);
        Assert.Equal("n1", form["nonce"]);
        Assert.Equal("jwt", form["response_mode"]);
        Assert.False(form.ContainsKey("client_id"));
        Assert.StartsWith("Basic ", _server.Only.Header("Authorization"));
        Assert.Null(_server.Only.Header("X-API-Key"));

        var url = new Uri(lumo.Auth.AuthorizationUrl("web-app", pushed.RequestUri));
        Assert.Equal(Url + Api + "/oauth/authorize", url.GetLeftPart(UriPartial.Path));
        Assert.Equal("?client_id=web-app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc", url.Query);

        // A public client sends its client ID; a request object goes as `request`.
        _server.Reset();
        await lumo.Auth.PushAuthorizationRequestAsync(new AuthorizationUrlRequest("spa", "https://spa.example.com/cb"));
        Assert.Equal("spa", _server.Only.Form()["client_id"]);
        _server.Reset();
        await lumo.Auth.PushAuthorizationRequestAsync("spa", "a.b.c");
        Assert.Equal(new Dictionary<string, string> { ["client_id"] = "spa", ["request"] = "a.b.c" }, _server.Only.Form());
        // A client authentication for another client is refused before any request.
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.PushAuthorizationRequestAsync(new AuthorizationUrlRequest("spa", "https://spa.example.com/cb"), ClientAuthentication.SecretPost("other", "s")));
    }

    [Fact]
    public async Task WithADpopSignerThePushedRequestCarriesAProof()
    {
        using var dpop = DpopProofSigner.Generate();
        _server.On(Api + "/oauth/par", Reply.Json(201, new { request_uri = "urn:x", expires_in = 60 }));
        await Lumo(o => o.Dpop = dpop).Auth.PushAuthorizationRequestAsync(new AuthorizationUrlRequest("spa", "https://spa.example.com/cb"));
        var proof = Jwt.Claims(_server.Only.Header("DPoP")!);
        Assert.Equal("POST", proof.GetProperty("htm").GetString());
        Assert.Equal(Url + Api + "/oauth/par", proof.GetProperty("htu").GetString());
        Assert.False(proof.TryGetProperty("ath", out _));
    }

    // ── introspection ─────────────────────────────────────────────────

    [Fact]
    public async Task IntrospectionAuthenticatesAndAnInactiveTokenIsAResult()
    {
        _server.Queue(Api + "/oauth/introspect",
            Reply.Json(new { active = true, scope = "openid invoices:read", client_id = "api", sub = "u1", exp = 2000000000, aud = new[] { "https://a", "https://b" }, act = new { sub = "agent_agt_1" } }),
            Reply.Json(new { active = false }));
        var client = ClientAuthentication.SecretBasic("api", "s3cret");
        var active = await Lumo().Auth.IntrospectAsync("tok", client, "access_token");
        Assert.True(active.Active);
        Assert.Equal(new[] { "openid", "invoices:read" }, active.Scopes);
        Assert.Equal(new[] { "https://a", "https://b" }, active.Aud);
        Assert.Equal("agent_agt_1", active.Act!.Value.GetProperty("sub").GetString());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(2000000000), active.ExpiresAt);
        Assert.Equal(new Dictionary<string, string> { ["token"] = "tok", ["token_type_hint"] = "access_token" }, _server.Requests[0].Form());
        Assert.StartsWith("Basic ", _server.Requests[0].Header("Authorization"));
        var inactive = await Lumo().Auth.IntrospectAsync("tok", client);
        Assert.False(inactive.Active);
        Assert.Empty(inactive.Aud);

        _server.On(Api + "/oauth/introspect", Reply.Json(new { active = true, aud = "https://single" }));
        Assert.Equal(new[] { "https://single" }, (await Lumo().Auth.IntrospectAsync("tok", client)).Aud);
        _server.On(Api + "/oauth/introspect", OAuthError("invalid_client", 401));
        await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => Lumo().Auth.IntrospectAsync("tok", client));
    }

    // ── dynamic client registration ──────────────────────────────────

    [Fact]
    public async Task RegistrationSendsTheMetadataAndTheInitialAccessToken()
    {
        _server.On(Api + "/connect/register", Reply.Json(201, new
        {
            client_id = "lumo_new", client_secret = "sec-value", registration_access_token = "rat-value",
            registration_client_uri = Url + Api + "/connect/register/lumo_new", client_name = "Invoice CLI", token_endpoint_auth_method = "client_secret_basic",
        }));
        using var jwk = JwtSigningKey.Generate();
        var registration = await Lumo().Auth.RegisterClientAsync(new ClientMetadata
        {
            ClientName = "Invoice CLI", RedirectUris = new[] { "http://127.0.0.1:8765/cb" }, GrantTypes = new[] { "authorization_code" },
            TokenEndpointAuthMethod = "client_secret_basic", Jwks = jwk.Jwks, Extra = new Dictionary<string, object?> { ["software_id"] = "invoice-cli" },
        }, "iat-value");
        var sent = _server.Only;
        Assert.Equal("Bearer iat-value", sent.Header("Authorization"));
        Assert.Null(sent.Header("X-API-Key"));
        var body = sent.Json();
        Assert.Equal("Invoice CLI", body.GetProperty("client_name").GetString());
        Assert.Equal("http://127.0.0.1:8765/cb", body.GetProperty("redirect_uris")[0].GetString());
        Assert.Equal("invoice-cli", body.GetProperty("software_id").GetString());
        Assert.Equal("EC", body.GetProperty("jwks").GetProperty("keys")[0].GetProperty("kty").GetString());
        Assert.False(body.TryGetProperty("scope", out _));
        Assert.Equal("lumo_new", registration.ClientId);
        Assert.Equal("rat-value", registration.RegistrationAccessToken);
        var printed = registration.ToString();
        Assert.DoesNotContain("sec-value", printed, StringComparison.Ordinal);
        Assert.DoesNotContain("rat-value", printed, StringComparison.Ordinal);

        // Without an initial access token, the client's own credential goes along (an API key with admin:clients:register).
        _server.Reset();
        await Lumo().Auth.RegisterClientAsync(new ClientMetadata { ClientName = "x" });
        Assert.Equal("test-key", _server.Only.Header("X-API-Key"));

        _server.On(Api + "/connect/register/lumo_new", Reply.Json(new { client_id = "lumo_new", client_name = "Invoice CLI" }));
        _server.Reset();
        var stored = await Lumo().Auth.GetClientConfigurationAsync("lumo_new", "rat-value");
        Assert.Equal("GET", _server.Only.Method);
        Assert.Equal("Bearer rat-value", _server.Only.Header("Authorization"));
        Assert.Null(_server.Only.Header("X-API-Key"));
        Assert.Equal("Invoice CLI", stored.ClientName);
    }

    // ── JAR and JARM ──────────────────────────────────────────────────

    [Fact]
    public void ARequestObjectIsSignedWithTheAuthorizeParameters()
    {
        var time = new ManualTimeProvider();
        using var key = JwtSigningKey.Generate("PS256", "app-key");
        var jwt = Lumo().Auth.CreateRequestObject(new AuthorizationUrlRequest("fapi-app", "https://app.example.com/cb") { State = "st", CodeChallenge = "ch", ResponseMode = "jwt" },
            new RequestObjectOptions { Key = key, TimeProvider = time });
        var header = Jwt.Header(jwt);
        Assert.Equal("oauth-authz-req+jwt", header.GetProperty("typ").GetString());
        Assert.Equal("PS256", header.GetProperty("alg").GetString());
        Assert.Equal("app-key", header.GetProperty("kid").GetString());
        var claims = Jwt.Claims(jwt);
        Assert.Equal("fapi-app", claims.GetProperty("iss").GetString());
        Assert.Equal("fapi-app", claims.GetProperty("client_id").GetString());
        Assert.Equal(Url + Api, claims.GetProperty("aud").GetString());
        Assert.Equal("https://app.example.com/cb", claims.GetProperty("redirect_uri").GetString());
        Assert.Equal("st", claims.GetProperty("state").GetString());
        Assert.Equal("jwt", claims.GetProperty("response_mode").GetString());
        Assert.Equal(Jwt.Now(time), claims.GetProperty("nbf").GetInt64());
        Assert.Equal(300, claims.GetProperty("exp").GetInt64() - claims.GetProperty("nbf").GetInt64());
        Assert.False(string.IsNullOrEmpty(claims.GetProperty("jti").GetString()));
        Assert.True(Jws.Verify(Jws.Decode(jwt), key.PublicJwk));
        Assert.Throws<LumoAuthValidationException>(() => Lumo().Auth.CreateRequestObject(new AuthorizationUrlRequest("a", "https://b"), new RequestObjectOptions { Key = key, Lifetime = TimeSpan.FromMinutes(11) }));
    }

    [Fact]
    public async Task ASignedAuthorizationResponseIsVerifiedBeforeItsCodeIsUsed()
    {
        using var issuer = new TestIssuer(_server, "ES256", "acme-es256");
        var now = Jwt.Now();
        string Response(object claims, JwtSigningKey? key = null) => issuer.Sign(claims, "JWT", key);
        var lumo = Lumo();
        var options = new AuthorizationResponseOptions { ClientId = "fapi-app", ExpectedState = "st" };

        var ok = await lumo.Auth.VerifyAuthorizationResponseAsync(Response(new { code = "the-code", state = "st", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }), options);
        Assert.Equal("the-code", ok.Code);
        Assert.Equal("st", ok.State);
        Assert.False(ok.IsError);
        Assert.DoesNotContain("the-code", ok.ToString(), StringComparison.Ordinal);

        var refused = await lumo.Auth.VerifyAuthorizationResponseAsync(Response(new { error = "access_denied", error_description = "no", state = "st", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }), options);
        Assert.True(refused.IsError);
        Assert.Equal("access_denied", refused.Error);

        async Task Refused(string reason, string response, AuthorizationResponseOptions? with = null)
        {
            var e = await Assert.ThrowsAsync<LumoAuthTokenException>(() => lumo.Auth.VerifyAuthorizationResponseAsync(response, with ?? options));
            Assert.Equal(reason, e.Reason);
        }
        await Refused(LumoAuthTokenException.Reasons.WrongIssuer, Response(new { code = "c", state = "st", iss = "https://evil.test", aud = "fapi-app", exp = now + 600 }));
        await Refused(LumoAuthTokenException.Reasons.WrongAudience, Response(new { code = "c", state = "st", iss = issuer.Issuer, aud = "other-app", exp = now + 600 }));
        await Refused(LumoAuthTokenException.Reasons.Expired, Response(new { code = "c", state = "st", iss = issuer.Issuer, aud = "fapi-app", exp = now - 120 }));
        await Refused(LumoAuthTokenException.Reasons.Expired, Response(new { code = "c", state = "st", iss = issuer.Issuer, aud = "fapi-app" }));
        await Refused(LumoAuthTokenException.Reasons.WrongState, Response(new { code = "c", state = "other", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }));
        await Refused(LumoAuthTokenException.Reasons.MissingClaim, Response(new { sub = "u", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }));
        await Refused(LumoAuthTokenException.Reasons.BadAlgorithm, Jwt.Forge(new { alg = "none", kid = "acme-es256" }, new { code = "c", state = "st", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }));
        await Refused(LumoAuthTokenException.Reasons.BadAlgorithm, Jwt.Forge(new { alg = "HS256", kid = "acme-es256" }, new { code = "c", state = "st", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }));
        using var stranger = JwtSigningKey.Generate("ES256", "acme-es256");
        await Refused(LumoAuthTokenException.Reasons.BadSignature, Response(new { code = "c", state = "st", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }, stranger));
        await Refused(LumoAuthTokenException.Reasons.Malformed, "not-a-jwt");
        // The keys can be pinned.
        var pinned = options with { Jwks = issuer.Key.Jwks };
        Assert.Equal("c", (await lumo.Auth.VerifyAuthorizationResponseAsync(Response(new { code = "c", state = "st", iss = issuer.Issuer, aud = "fapi-app", exp = now + 600 }), pinned)).Code);
    }

    // ── attestation-based client authentication ──────────────────────

    [Fact]
    public async Task AttestationHeadersCarryANewProofSignedWithTheInstanceKey()
    {
        using var instanceKey = JwtSigningKey.Generate("ES256", "instance");
        var attestation = Jwt.Forge(new { alg = "ES256", typ = "oauth-client-attestation+jwt" }, new { iss = "https://attester.example.com", sub = "mobile-app", cnf = new { jwk = instanceKey.PublicJwk } });
        var headers = Lumo().Auth.ClientAttestationHeaders(attestation, instanceKey, challenge: "ch-1");
        Assert.Equal(attestation, headers["OAuth-Client-Attestation"]);
        var pop = headers["OAuth-Client-Attestation-PoP"];
        Assert.Equal("oauth-client-attestation-pop+jwt", Jwt.Header(pop).GetProperty("typ").GetString());
        Assert.False(Jwt.Header(pop).TryGetProperty("kid", out _));
        var claims = Jwt.Claims(pop);
        Assert.Equal("mobile-app", claims.GetProperty("iss").GetString());
        Assert.Equal(Url + Api, claims.GetProperty("aud").GetString());
        Assert.Equal("ch-1", claims.GetProperty("challenge").GetString());
        Assert.InRange(claims.GetProperty("exp").GetInt64() - claims.GetProperty("iat").GetInt64(), 1, 600);
        Assert.True(Jws.Verify(Jws.Decode(pop), instanceKey.PublicJwk with { Kid = null }));
        Assert.NotEqual(Jwt.Claims(Lumo().Auth.ClientAttestationHeaders(attestation, instanceKey)["OAuth-Client-Attestation-PoP"]).GetProperty("jti").GetString(), claims.GetProperty("jti").GetString());

        // As the client authentication of a token request: both headers, and client_id in the body.
        _server.On(Token, Tokens());
        await Lumo().Auth.ClientCredentialsAsync(ClientAuthentication.Attestation(attestation, instanceKey));
        Assert.Equal(attestation, _server.Only.Header("OAuth-Client-Attestation"));
        Assert.NotNull(_server.Only.Header("OAuth-Client-Attestation-PoP"));
        Assert.Equal("mobile-app", _server.Only.Form()["client_id"]);
        Assert.Throws<LumoAuthValidationException>(() => ClientAuthentication.Attestation("not-a-jwt", instanceKey));

        // A DPoP nonce retry (here on PAR) carries a new proof of possession: each jti is accepted once.
        using var dpop = DpopProofSigner.Generate();
        _server.Reset();
        _server.Queue(Api + "/oauth/par",
            Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "par-nonce"),
            Reply.Json(201, new { request_uri = "urn:z", expires_in = 60 }));
        await Lumo(o => o.Dpop = dpop).Auth.PushAuthorizationRequestAsync(new AuthorizationUrlRequest("mobile-app", "com.acme.app:/cb"), ClientAuthentication.Attestation(attestation, instanceKey));
        var pops = _server.Requests.Select(r => Jwt.Claims(r.Header("OAuth-Client-Attestation-PoP")!).GetProperty("jti").GetString()).ToArray();
        Assert.Equal(2, pops.Length);
        Assert.NotEqual(pops[0], pops[1]);
        Assert.All(_server.Requests, r => Assert.Equal("mobile-app", r.Form()["client_id"]));
    }

    // ── private_key_jwt for an application ───────────────────────────

    [Fact]
    public async Task AnApplicationAuthenticatesWithASignedAssertion()
    {
        using var signer = ClientAssertionSigner.Generate("RS256", "app-key");
        _server.On(Token, Tokens());
        await Lumo().Auth.ClientCredentialsAsync(ClientAuthentication.PrivateKeyJwt("backend-app", signer), new[] { "reports:read" });
        var form = _server.Only.Form();
        Assert.Equal("client_credentials", form["grant_type"]);
        Assert.Equal("backend-app", form["client_id"]);
        Assert.Equal("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form["client_assertion_type"]);
        Assert.False(form.ContainsKey("client_secret"));
        var claims = Jwt.Claims(form["client_assertion"]);
        Assert.Equal("backend-app", claims.GetProperty("sub").GetString());
        Assert.Equal(Url + Api, claims.GetProperty("aud").GetString());
        Assert.True(Jws.Verify(Jws.Decode(form["client_assertion"]), signer.Jwk));

        // The code exchange and the refresh take a client authentication too; on a custom domain the audience is the domain.
        _server.Reset();
        using var custom = new LumoAuthClient(new LumoAuthOptions { CustomDomain = "auth.acme.com", ApiKey = "k", HttpClient = _server.Client });
        _server.On("/api/v1/oauth/token", Tokens());
        await custom.Auth.ExchangeCodeAsync(new CodeExchangeRequest("code-1", "https://app/cb", "backend-app") { Client = ClientAuthentication.PrivateKeyJwt("backend-app", signer), CodeVerifier = "v" });
        Assert.Equal("https://auth.acme.com", Jwt.Claims(_server.Only.Form()["client_assertion"]).GetProperty("aud").GetString());
        Assert.Equal("v", _server.Only.Form()["code_verifier"]);
        _server.Reset();
        await custom.Auth.RefreshTokenAsync(new RefreshTokenRequest("rt", "backend-app") { Client = ClientAuthentication.PrivateKeyJwt("backend-app", signer) });
        Assert.True(_server.Only.Form().ContainsKey("client_assertion"));
    }

    // ── error mapping ─────────────────────────────────────────────────

    [Theory]
    [InlineData("invalid_client", 400, typeof(LumoAuthAuthenticationException))]
    [InlineData("invalid_client", 401, typeof(LumoAuthAuthenticationException))]
    [InlineData("unauthorized_client", 400, typeof(LumoAuthPermissionDeniedException))]
    [InlineData("unauthorized_client", 403, typeof(LumoAuthPermissionDeniedException))]
    [InlineData("access_denied", 400, typeof(LumoAuthPermissionDeniedException))]
    [InlineData("access_denied", 403, typeof(LumoAuthPermissionDeniedException))]
    [InlineData("invalid_grant", 400, typeof(LumoAuthApiException))]
    public async Task TheClassOfAnOAuthErrorDoesNotChangeWithTheStatus(string error, int status, Type expected)
    {
        _server.On(Token, OAuthError(error, status));
        var e = await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => Lumo().Auth.ClientCredentialsAsync("c", "s"));
        Assert.Equal(expected, e.GetType());
        Assert.Equal(error, e.Code);
        Assert.Equal(status, e.StatusCode);
    }
}
