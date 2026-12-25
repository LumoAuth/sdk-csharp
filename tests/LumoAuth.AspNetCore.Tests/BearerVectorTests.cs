using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// <c>vectors/resource-server-bearer.json</c>: the bearer scheme verifies every token locally, requires an audience,
/// and answers 401, 403 or 503 without saying which check failed.
/// </summary>
public class BearerVectorTests
{
    private const string Origin = "http://localhost";

    private static JsonElement Vector() => ContractFiles.Load("vectors/resource-server-bearer.json");

    private static readonly Dictionary<string, string?> VectorOrg = new()
    {
        ["LumoAuth:BaseUrl"] = "https://app.lumoauth.dev",
        ["LumoAuth:OrgId"] = "acme",
        ["LumoAuth:Audience"] = "https://api.acme.com",
    };

    private static TestApp App(Action<LumoAuthBearerOptions>? options = null, ListLoggerProvider? logs = null, Dictionary<string, string?>? config = null)
    {
        var app = NewApp(options, logs, config);
        // The discovery document of the vector's organization.
        app.Server.On("/orgs/acme/api/v1/.well-known/openid-configuration", Reply.Json(new { issuer = Issuer, jwks_uri = Issuer + "/.well-known/jwks.json" }));
        return app;
    }

    private static TestApp NewApp(Action<LumoAuthBearerOptions>? options, ListLoggerProvider? logs, Dictionary<string, string?>? config)
        => new(config ?? VectorOrg, bearer: false, configure: b =>
        {
            if (logs is not null)
            {
                b.Logging.AddProvider(logs);
                b.Logging.SetMinimumLevel(LogLevel.Trace);
            }
            b.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer(options);
        }, endpoints: app =>
        {
            app.MapGet("/orders", (ClaimsPrincipal user) => string.Join(",", user.GetScopes())).RequireAuthorization();
            app.MapGet("/claims", (ClaimsPrincipal user) => string.Join("\n", user.Claims.Select(c => c.Type + "=" + c.Value))).RequireAuthorization();
            app.MapGet("/token", async (HttpContext context) => await Microsoft.AspNetCore.Authentication.AuthenticationHttpContextExtensions.GetTokenAsync(context, "access_token") ?? "").RequireAuthorization();
        });

    /// <summary>A value of the vector: the placeholders for times and for the proof key's thumbprint are filled in.</summary>
    private static object? Fill(JsonElement value, string thumbprint)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                return value.GetString() switch
                {
                    "<now>" => now,
                    "<now + 600>" => now + 600,
                    "<now - 120>" => now - 120,
                    "<thumbprint of the proof key>" or "<thumbprint>" => thumbprint,
                    var text => text,
                };
            case JsonValueKind.Object:
                return value.EnumerateObject().ToDictionary(p => p.Name, p => Fill(p.Value, thumbprint));
            case JsonValueKind.Array:
                return value.EnumerateArray().Select(v => Fill(v, thumbprint)).ToArray();
            case JsonValueKind.Null:
                return null;
            default:
                return JsonSerializer.Deserialize<object>(value.GetRawText());
        }
    }

    /// <summary>The token of one case: the good token of the vector with the case's change.</summary>
    private static string TokenOf(JsonElement vector, JsonElement testCase, string thumbprint)
    {
        if (testCase.TryGetProperty("token", out var literal))
        {
            return literal.GetString()!;
        }
        var header = vector.GetProperty("good_header").EnumerateObject().ToDictionary(p => p.Name, p => (object?)p.Value.GetString());
        var claims = vector.GetProperty("good_claims").EnumerateObject().ToDictionary(p => p.Name, p => Fill(p.Value, thumbprint));
        var otherKey = false;
        if (testCase.TryGetProperty("change", out var change))
        {
            foreach (var entry in change.EnumerateObject())
            {
                if (entry.Name == "signature")
                {
                    otherKey = true;
                }
                else if (entry.Name.StartsWith("header.", StringComparison.Ordinal))
                {
                    header[entry.Name["header.".Length..]] = entry.Value.GetString();
                }
                else if (entry.Value.ValueKind == JsonValueKind.Null)
                {
                    claims.Remove(entry.Name["claims.".Length..]);
                }
                else
                {
                    claims[entry.Name["claims.".Length..]] = Fill(entry.Value, thumbprint);
                }
            }
        }
        var alg = (string)header["alg"]!;
        if (alg != "ES256")
        {
            // What an attacker can send without the key: "none", or an HMAC over the public key.
            return Jwt.Forge(header, claims);
        }
        Assert.Equal(TestApp.SigningKey.KeyId, header["kid"]);
        var extra = header.Where(h => h.Key is not ("alg" or "kid")).ToDictionary(h => h.Key, h => h.Value);
        if (otherKey)
        {
            using var other = JwtSigningKey.Generate("ES256", TestApp.SigningKey.KeyId);
            return other.CreateJwt(extra, claims);
        }
        return TestApp.SigningKey.CreateJwt(extra, claims);
    }

    private static async Task<HttpResponseMessage> SendAsync(TestApp app, string token, string scheme, string? proof, string path = "/orders?page=2")
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.TryAddWithoutValidation("Authorization", scheme + " " + token);
        if (proof is not null)
        {
            request.Headers.TryAddWithoutValidation("DPoP", proof);
        }
        return await app.Client.SendAsync(request);
    }

    private static string Sign(object claims, string typ = "at+jwt")
        => TestApp.SigningKey.CreateJwt(new Dictionary<string, object?> { ["typ"] = typ }, claims);

    private const string Issuer = "https://app.lumoauth.dev/orgs/acme/api/v1";

    private static long Now() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    [Fact]
    public async Task TheRequestCasesOfTheVector()
    {
        if (ContractFiles.Dir() is null)
        {
            return; // the sdk-contract checkout is not next to this repository
        }
        var vector = Vector().GetProperty("request_cases");
        Assert.Equal(VectorOrg["LumoAuth:Audience"], vector.GetProperty("audience").GetString());
        var cases = vector.GetProperty("accepted").EnumerateArray().Concat(vector.GetProperty("refused").EnumerateArray()).ToArray();
        Assert.True(cases.Length >= 22);
        foreach (var testCase in cases)
        {
            var name = testCase.GetProperty("name").GetString()!;
            var expected = testCase.GetProperty("status").GetInt32();
            var required = testCase.TryGetProperty("required_scopes", out var scopes) ? scopes.EnumerateArray().Select(s => s.GetString()!).ToArray() : Array.Empty<string>();
            await using var app = App(o => o.RequiredScopes = required);
            Assert.Equal(vector.GetProperty("issuer").GetString(), app.App.Services.GetRequiredService<LumoAuthClient>().Issuer);
            if (testCase.TryGetProperty("jwks", out var jwks) && jwks.GetString() == "unreachable")
            {
                app.Server.On("/orgs/acme/api/v1/.well-known/jwks.json", _ => throw new HttpRequestException("connection refused"));
            }
            using var proofKey = DpopProofSigner.Generate();
            using var otherKey = DpopProofSigner.Generate();
            var token = TokenOf(vector, testCase, proofKey.Thumbprint);
            var scheme = testCase.TryGetProperty("scheme", out var s) ? s.GetString()! : "Bearer";
            var url = Origin + "/orders";
            var kind = testCase.TryGetProperty("proof", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
            var proof = kind switch
            {
                null => null,
                "valid" or "the same jti again" => proofKey.CreateProof("GET", url, token),
                "signed with another key" => otherKey.CreateProof("GET", url, token),
                "htu of another path" => proofKey.CreateProof("GET", Origin + "/invoices", token),
                "no ath" => proofKey.CreateProof("GET", url),
                _ => throw new InvalidOperationException("unknown proof in the vector: " + kind),
            };
            if (kind == "the same jti again")
            {
                using var first = await SendAsync(app, token, scheme, proof);
                Assert.Equal(HttpStatusCode.OK, first.StatusCode);
            }

            using var response = await SendAsync(app, token, scheme, proof);
            Assert.True(expected == (int)response.StatusCode, $"{name}: expected {expected}, got {(int)response.StatusCode}");
            var challenge = response.Headers.WwwAuthenticate.ToString();
            var body = await response.Content.ReadAsStringAsync();
            switch (expected)
            {
                case 200:
                    Assert.Equal("orders:read", body);
                    break;
                case 401:
                    var bound = testCase.TryGetProperty("change", out var change) && change.TryGetProperty("claims.cnf", out _);
                    Assert.Equal((bound ? "DPoP" : "Bearer") + " realm=\"LumoAuth\", error=\"invalid_token\"", challenge);
                    Assert.Equal("", body);
                    break;
                case 403:
                    Assert.Equal("Bearer realm=\"LumoAuth\", error=\"insufficient_scope\", scope=\"orders:write\"", challenge);
                    break;
                case 503:
                    Assert.Equal("", challenge);
                    Assert.Equal("{\"error\":\"temporarily_unavailable\"}", body);
                    Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
                    break;
            }
            // The answer never echoes the token, and neither UserInfo nor introspection is asked about it.
            Assert.DoesNotContain(token, challenge + body);
            Assert.DoesNotContain(app.Server.Requests, r => r.Path.EndsWith("/oauth/userinfo", StringComparison.Ordinal) || r.Path.EndsWith("/oauth/introspect", StringComparison.Ordinal));
        }
    }

    /// <summary>Starts an application and returns the audience that its bearer scheme has, or the start-up error.</summary>
    private static async Task<(string? Audience, Exception? Error)> StartAsync(string? option, string? env, bool section = false)
    {
        var previous = Environment.GetEnvironmentVariable("LUMOAUTH_AUDIENCE");
        Environment.SetEnvironmentVariable("LUMOAUTH_AUDIENCE", env);
        try
        {
            var config = new Dictionary<string, string?>(VectorOrg) { ["LumoAuth:Audience"] = section ? "https://section.example" : null };
            await using var app = App(o => o.Audience = option, config: config);
            var options = app.App.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<LumoAuthBearerOptions>>().Get(LumoAuthDefaults.BearerScheme);
            return (options.Audience, null);
        }
        catch (Exception e)
        {
            return (null, e);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_AUDIENCE", previous);
        }
    }

    [Fact]
    public async Task TheStartUpCasesOfTheVector()
    {
        if (ContractFiles.Dir() is null)
        {
            return; // the sdk-contract checkout is not next to this repository
        }
        foreach (var testCase in Vector().GetProperty("startup_cases").EnumerateArray())
        {
            var option = testCase.GetProperty("audience").ValueKind == JsonValueKind.Null ? null : testCase.GetProperty("audience").GetString();
            var env = testCase.GetProperty("env_LUMOAUTH_AUDIENCE").ValueKind == JsonValueKind.Null ? null : testCase.GetProperty("env_LUMOAUTH_AUDIENCE").GetString();
            var result = testCase.GetProperty("result").GetString()!;
            var (audience, failure) = await StartAsync(option, env);
            if (result.StartsWith("LumoAuthConfigError", StringComparison.Ordinal))
            {
                var error = Assert.IsType<LumoAuthConfigException>(failure);
                Assert.Contains("Resource URI of this API", error.Message);
                Assert.Contains("LUMOAUTH_AUDIENCE", error.Message);
                Assert.Contains("o.Audience", error.Message);
            }
            else
            {
                Assert.Null(failure);
                Assert.Equal(result.Split("audience = ")[1].Split(' ')[0], audience);
            }
        }
    }

    [Fact]
    public async Task TheAudienceComesFromTheOptionThenTheSectionThenTheEnvironment()
    {
        Assert.Equal("https://option.example", (await StartAsync("https://option.example", "https://env.example", section: true)).Audience);
        Assert.Equal("https://section.example", (await StartAsync(null, "https://env.example", section: true)).Audience);
        Assert.Equal("https://env.example", (await StartAsync(null, "https://env.example")).Audience);
        Assert.Equal("https://env.example", (await StartAsync("  ", "https://env.example")).Audience);
        Assert.IsType<LumoAuthConfigException>((await StartAsync(null, "   ")).Error);
    }

    [Fact]
    public async Task AnApplicationWithoutTheBearerSchemeNeedsNoAudience()
    {
        // OpenID Connect sign-in only: no bearer scheme, so no audience and no start-up failure.
        var server = new FakeServer();
        await using var app = new TestApp(
            new() { ["LumoAuth:Audience"] = null, ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:ClientSecret"] = "web-secret" },
            builder => builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc => { oidc.RequireHttpsMetadata = false; oidc.BackchannelHttpHandler = server; }),
            bearer: false, server: server);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);

        // The client alone, with no LumoAuth authentication scheme at all.
        await using var plain = new TestApp(new() { ["LumoAuth:Audience"] = null }, bearer: false, configure: b => b.Services.AddAuthentication());
        using var home = await plain.GetAsync("/public");
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
    }

    [Fact]
    public async Task ATokenForLumoAuthsOwnApiIsRefusedAlthoughUserInfoWouldAcceptIt()
    {
        // The defect of earlier releases: any token that UserInfo accepted was a principal of this API.
        await using var app = App();
        var token = Sign(new { iss = Issuer, aud = Issuer, sub = "u1", scope = "openid profile", iat = Now(), exp = Now() + 600 });
        app.Server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "u1", email = "ada@acme.com", roles = new[] { "admin" } }));
        using var response = await SendAsync(app, token, "Bearer", null);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain(app.Server.Requests, r => r.Path.EndsWith("/oauth/userinfo", StringComparison.Ordinal));

        // An opaque token is refused without any request for it.
        var before = app.Server.Requests.Count;
        using var opaque = await SendAsync(app, "lmat_opaque", "Bearer", null);
        Assert.Equal(HttpStatusCode.Unauthorized, opaque.StatusCode);
        Assert.Equal(before, app.Server.Requests.Count);
    }

    [Fact]
    public async Task TheTypeIsAtJwtOrItsLongNameAndNoOtherValue()
    {
        await using var app = App();
        var claims = new { iss = Issuer, aud = "https://api.acme.com", sub = "u1", scope = "orders:read", iat = Now(), exp = Now() + 600 };
        foreach (var typ in new[] { "AT+JWT", "at+JWT", "Application/at+jwt", "application/AT+JWT", "jwt", "JWT", "application/jwt", "at+jwt ", "application/at+jwt;v=1", "" })
        {
            using var response = await SendAsync(app, Sign(claims, typ), "Bearer", null);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }
        foreach (var typ in new[] { "at+jwt", "application/at+jwt" })
        {
            using var good = await SendAsync(app, Sign(claims, typ), "Bearer", null);
            Assert.Equal(HttpStatusCode.OK, good.StatusCode);
        }
    }

    [Fact]
    public async Task ThePrincipalComesFromTheVerifiedClaims()
    {
        await using var app = App();
        var token = Sign(new Dictionary<string, object?>
        {
            ["iss"] = Issuer, ["aud"] = "https://api.acme.com", ["sub"] = "0195f3c2-0000-7000-8000-000000000001",
            ["client_id"] = "client_abc", ["scope"] = "orders:read orders:write", ["iat"] = Now(), ["exp"] = Now() + 600,
            ["roles"] = new[] { "ROLE_TENANT_ROLE_EDITOR" }, ["email"] = "ada@acme.com",
            ["act"] = new { sub = "agent_agt_1", act = new { sub = "agent_agt_0" } },
            ["authorization_details"] = new[] { new { type = "payment", amount = 5 } },
        });
        using var response = await SendAsync(app, token, "Bearer", null, "/claims");
        var claims = (await response.Content.ReadAsStringAsync()).Split('\n');
        Assert.Contains("sub=0195f3c2-0000-7000-8000-000000000001", claims);
        Assert.Contains("scope=orders:read", claims);
        Assert.Contains("scope=orders:write", claims);
        Assert.Contains("client_id=client_abc", claims);
        Assert.Contains("roles=ROLE_TENANT_ROLE_EDITOR", claims);
        Assert.Contains("roles=editor", claims);
        Assert.Contains("agent_id=agt_1", claims);
        Assert.Contains("act={\"sub\":\"agent_agt_1\",\"act\":{\"sub\":\"agent_agt_0\"}}", claims);
        Assert.Contains("authorization_details=[{\"type\":\"payment\",\"amount\":5}]", claims);
        Assert.Contains(ClaimTypes.Email + "=ada@acme.com", claims);

        // The raw token is available to the handler.
        using var saved = await SendAsync(app, token, "Bearer", null, "/token");
        Assert.Equal(token, await saved.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task RequireDpopRefusesATokenThatIsNotBound()
    {
        await using var app = App(o => o.RequireDpop = true);
        var token = Sign(new { iss = Issuer, aud = "https://api.acme.com", sub = "u1", scope = "orders:read", iat = Now(), exp = Now() + 600 });
        using var response = await SendAsync(app, token, "Bearer", null);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("DPoP realm=\"LumoAuth\", error=\"invalid_token\"", response.Headers.WwwAuthenticate.ToString());
        using var none = await app.GetAsync("/orders");
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.Equal("DPoP realm=\"LumoAuth\"", none.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task ThePublicOriginIsUsedForTheProofBehindAProxy()
    {
        using var proofKey = DpopProofSigner.Generate();
        var token = Sign(new
        {
            iss = Issuer, aud = "https://api.acme.com", sub = "u1", scope = "orders:read", iat = Now(), exp = Now() + 600,
            cnf = new { jkt = proofKey.Thumbprint },
        });
        await using var app = App(o => o.PublicOrigin = "https://api.acme.com/");
        using var good = await SendAsync(app, token, "DPoP", proofKey.CreateProof("GET", "https://api.acme.com/orders", token));
        Assert.Equal(HttpStatusCode.OK, good.StatusCode);
        // A proof for the internal address is not a proof for the public one.
        using var inner = await SendAsync(app, token, "DPoP", proofKey.CreateProof("GET", Origin + "/orders", token));
        Assert.Equal(HttpStatusCode.Unauthorized, inner.StatusCode);
        // An old proof is refused: the window is 60 seconds.
        using var old = new DpopProofSigner(JwtSigningKey.FromPem(proofKey.ExportPrivateKeyPem()), new ManualTimeProvider(DateTimeOffset.UtcNow.AddSeconds(-90)));
        using var stale = await SendAsync(app, token, "DPoP", old.CreateProof("GET", "https://api.acme.com/orders", token));
        Assert.Equal(HttpStatusCode.Unauthorized, stale.StatusCode);

        var bad = await Record.ExceptionAsync(async () => { await using var _ = App(o => o.PublicOrigin = "https://api.acme.com/v1"); });
        Assert.IsType<LumoAuthConfigException>(bad);
    }

    [Fact]
    public async Task AnUnknownKeyIdCausesAtMostOneFetchOfTheKeySetIn30Seconds()
    {
        await using var app = App();
        using var unknown = JwtSigningKey.Generate("ES256", "key-unknown");
        var token = unknown.CreateJwt(new Dictionary<string, object?> { ["typ"] = "at+jwt" },
            new { iss = Issuer, aud = "https://api.acme.com", sub = "u1", iat = Now(), exp = Now() + 600 });
        for (var i = 0; i < 5; i++)
        {
            using var response = await SendAsync(app, token, "Bearer", null);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }
        Assert.Single(app.Server.Requests, r => r.Path.EndsWith("/jwks.json", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheLogNamesTheReasonAndNeverTheToken()
    {
        var logs = new ListLoggerProvider();
        await using var app = App(logs: logs);
        var token = Sign(new { iss = Issuer, aud = "https://billing.acme.com", sub = "u1", iat = Now(), exp = Now() + 600 });
        using var response = await SendAsync(app, token, "Bearer", null);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(logs.Messages, m => m.Contains("TOKEN_WRONG_AUDIENCE"));
        Assert.DoesNotContain(logs.Messages, m => m.Contains(token) || m.Contains(token.Split('.')[2]));
    }

    [Fact]
    public async Task ATokenForThisApiAloneIsCheckedAtLumoAuthWithTheApiKey()
    {
        var logs = new ListLoggerProvider();
        await using var app = App(logs: logs);
        var token = Sign(new { iss = Issuer, aud = "https://api.acme.com", sub = "u1", scope = "orders:read", iat = Now(), exp = Now() + 600 });

        using var allowed = await SendAsync(app, token, "Bearer", null, "/edit");
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        var check = app.Server.Requests.Single(r => r.Path == "/api/v1/authz/check");
        // The caller's token is for this API. It is never sent to LumoAuth.
        Assert.Null(check.Header("Authorization"));
        Assert.Equal("test-key", check.Header("X-API-Key"));
        Assert.Equal("u1", check.Json().GetProperty("subject").GetProperty("id").GetString());

        using var denied = await SendAsync(app, token, "Bearer", null, "/abac/7");
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.DoesNotContain(app.Server.Requests, r => r.Path.EndsWith("/abac/check", StringComparison.Ordinal));
        Assert.Contains(logs.Messages, m => m.Contains("for this API alone"));
        Assert.DoesNotContain(app.Server.Requests, r => r.Header("Authorization")?.Contains(token, StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task UserInfoClaimsAreAnOptInThatRunsAfterTheVerification()
    {
        await using var app = new TestApp(bearer: false, configure: b =>
            b.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer(o => o.UserInfoClaims = true));
        using var me = await app.GetAsync("/me", "user-token");
        Assert.Equal("u1|member,ROLE_TENANT_ROLE_EDITOR,editor||ada@acme.com|False", await me.Content.ReadAsStringAsync());
        Assert.Single(app.Server.Requests, r => r.Path.EndsWith("/oauth/userinfo", StringComparison.Ordinal));

        // A token that fails the local verification is refused before UserInfo is asked.
        app.Server.Reset();
        using var refused = await app.GetAsync("/me", "opaque-token");
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Empty(app.Server.Requests);

        // UserInfo names another subject: the request is refused.
        app.Server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "u-other", roles = new[] { "admin" } }));
        using var other = await app.GetAsync("/admin", "user-token");
        Assert.Equal(HttpStatusCode.Unauthorized, other.StatusCode);

        // LumoAuth no longer accepts the token: refused. LumoAuth is down: 503.
        app.Server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(401, new { error = "invalid_token" }));
        using var revoked = await app.GetAsync("/me", "user-token");
        Assert.Equal(HttpStatusCode.Unauthorized, revoked.StatusCode);
        app.Server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(500, new { error = "boom" }));
        using var down = await app.GetAsync("/me", "user-token");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, down.StatusCode);
    }

    [Fact]
    public void TheServersAudienceRuleIsMirrored()
    {
        Assert.True(LumoAuthBearerHandler.OrgApiAccepts(Array.Empty<string>(), Issuer, "acme"));
        Assert.True(LumoAuthBearerHandler.OrgApiAccepts(new[] { "acme" }, Issuer, "acme"));
        Assert.True(LumoAuthBearerHandler.OrgApiAccepts(new[] { "client_abc" }, Issuer, "acme"));
        Assert.True(LumoAuthBearerHandler.OrgApiAccepts(new[] { Issuer + "/" }, Issuer, "acme"));
        Assert.True(LumoAuthBearerHandler.OrgApiAccepts(new[] { "https://api.acme.com", Issuer + "/scim" }, Issuer, "acme"));
        Assert.False(LumoAuthBearerHandler.OrgApiAccepts(new[] { "https://api.acme.com" }, Issuer, "acme"));
        Assert.False(LumoAuthBearerHandler.OrgApiAccepts(new[] { Issuer + "-evil" }, Issuer, "acme"));
        Assert.False(LumoAuthBearerHandler.OrgApiAccepts(new[] { "https://app.lumoauth.dev/orgs/other/api/v1" }, Issuer, "acme"));
    }

    // ── vectors/dpop-proof.json in the bearer scheme ──────────────────

    private static JsonElement ProofVector() => ContractFiles.Load("vectors/dpop-proof.json");

    private static string BoundToken(JwtSigningKey key)
        => Sign(new { iss = Issuer, aud = "https://api.acme.com", sub = "u1", scope = "orders:read", iat = Now(), exp = Now() + 600, cnf = new { jkt = key.Thumbprint } });

    /// <summary>A proof with the jti and the iat that a case names. A jti of <c>null</c> is a proof without the claim.</summary>
    private static string ProofOf(JwtSigningKey key, string token, JsonElement? jti, long iat)
    {
        var claims = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["htm"] = "GET", ["htu"] = Origin + "/orders", ["iat"] = iat, ["ath"] = DpopProofSigner.AccessTokenHash(token),
        };
        if (jti is { ValueKind: not JsonValueKind.Null })
        {
            claims["jti"] = jti.Value;
        }
        var jwk = key.PublicJwk with { Kid = null, Alg = null, Use = null };
        return key.CreateJwt(new Dictionary<string, object?> { ["typ"] = DpopProofSigner.ProofTyp, ["kid"] = null, ["jwk"] = jwk }, claims);
    }

    private static JsonElement JsonText(string value) => JsonSerializer.SerializeToElement(value);

    private static async Task<bool> Accepted(TestApp app, string token, string proof)
    {
        using var response = await SendAsync(app, token, "DPoP", proof);
        if (response.StatusCode == HttpStatusCode.OK)
        {
            return true;
        }
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        // The refusal says only that the credential is not valid.
        Assert.Equal("DPoP realm=\"LumoAuth\", error=\"invalid_token\"", response.Headers.WwwAuthenticate.ToString());
        Assert.Equal("", await response.Content.ReadAsStringAsync());
        return false;
    }

    [Fact]
    public async Task TheJtiCasesOfTheProofVector()
    {
        if (ContractFiles.Dir() is null)
        {
            return;
        }
        await using var app = App();
        using var key = JwtSigningKey.Generate();
        var token = BoundToken(key);
        var cases = ProofVector().GetProperty("jti_cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 7);
        foreach (var testCase in cases)
        {
            var accepted = await Accepted(app, token, ProofOf(key, token, testCase.GetProperty("jti"), Now()));
            Assert.True(testCase.GetProperty("accepted").GetBoolean() == accepted, testCase.GetProperty("why").GetString());
        }
        Assert.True(await Accepted(app, token, ProofOf(key, token, JsonText(new string('b', 512)), Now())));
        Assert.False(await Accepted(app, token, ProofOf(key, token, JsonText(new string('b', 513)), Now())));
    }

    [Fact]
    public async Task TheIatCasesOfTheProofVector()
    {
        if (ContractFiles.Dir() is null)
        {
            return;
        }
        using var key = JwtSigningKey.Generate();
        var cases = ProofVector().GetProperty("iat_cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 8);
        var n = 0;
        foreach (var testCase in cases)
        {
            var offset = testCase.GetProperty("offset_seconds").GetInt32();
            // A case two seconds from the edge of the window: the test clock and the server clock are the same clock.
            var maxAge = testCase.TryGetProperty("max_age_seconds", out var m) ? m.GetInt32() : (int?)null;
            if (maxAge > 300)
            {
                // An option above 300 seconds stops the application at start-up, so no proof is accepted with it.
                Assert.False(testCase.GetProperty("accepted").GetBoolean());
                var refused = await Record.ExceptionAsync(async () =>
                {
                    await using var bad = App(o => o.DpopProofMaxAge = TimeSpan.FromSeconds(maxAge.Value));
                    using var _ = await bad.GetAsync("/orders");
                });
                Assert.IsType<LumoAuthConfigException>(refused);
                continue;
            }
            await using var app = App(o =>
            {
                if (maxAge is not null)
                {
                    o.DpopProofMaxAge = TimeSpan.FromSeconds(maxAge.Value);
                }
            });
            var token = BoundToken(key);
            // The application reads the system clock. A case one second from the edge is sent early in a second, so
            // that the clock does not reach the next second between the proof and the check.
            var intoTheSecond = DateTimeOffset.UtcNow.Millisecond;
            if (intoTheSecond > 500)
            {
                await Task.Delay(1005 - intoTheSecond);
            }
            var accepted = await Accepted(app, token, ProofOf(key, token, JsonText($"jti-of-iat-case-{n++:D4}"), Now() + offset));
            Assert.True(testCase.GetProperty("accepted").GetBoolean() == accepted, $"offset {offset}, max age {maxAge ?? 60}");
        }
    }

    private sealed class RecordingReplayCache : LumoAuth.Tokens.IDpopReplayCache
    {
        private readonly HashSet<string> _seen = new(StringComparer.Ordinal);

        public List<TimeSpan> Lifetimes { get; } = new();

        public bool Fails { get; set; }

        public bool TryAdd(string key, TimeSpan ttl)
        {
            if (Fails)
            {
                throw new InvalidOperationException("the cache is not reachable");
            }
            Lifetimes.Add(ttl);
            return _seen.Add(key);
        }
    }

    [Fact]
    public async Task TheReplayCasesOfTheProofVector()
    {
        if (ContractFiles.Dir() is null)
        {
            return;
        }
        var cases = ProofVector().GetProperty("replay_cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 3);
        var n = 0;
        foreach (var testCase in cases)
        {
            var cache = new RecordingReplayCache();
            await using var app = App(o => o.DpopReplayCache = cache);
            using var key = JwtSigningKey.Generate();
            using var otherKey = JwtSigningKey.Generate();
            var jti = JsonText($"jti-of-replay-case-{n++:D4}");
            var token = BoundToken(key);
            var iat = Now() + 30;
            Assert.True(await Accepted(app, token, ProofOf(key, token, jti, iat)));
            // The record lives for the whole window, so a second use is refused at every moment that the vector names.
            var secondAt = testCase.GetProperty("second_at").GetInt32() - testCase.GetProperty("first_at").GetInt32();
            Assert.True(cache.Lifetimes[0] > TimeSpan.FromSeconds(secondAt));
            Assert.Equal(TimeSpan.FromSeconds(120), cache.Lifetimes[0]);
            var other = testCase.TryGetProperty("other_key", out var o) && o.GetBoolean();
            var secondToken = other ? BoundToken(otherKey) : token;
            var accepted = await Accepted(app, secondToken, ProofOf(other ? otherKey : key, secondToken, jti, iat));
            Assert.True(testCase.GetProperty("accepted_second").GetBoolean() == accepted, $"second at {secondAt}, other key {other}");
        }

        // With a proof age of 300 seconds the record lives 360 seconds. A cache that fails refuses the proof.
        var shared = new RecordingReplayCache();
        await using var long5 = App(o => { o.DpopReplayCache = shared; o.DpopProofMaxAge = TimeSpan.FromSeconds(300); });
        using var proofKey = JwtSigningKey.Generate();
        var bound = BoundToken(proofKey);
        Assert.True(await Accepted(long5, bound, ProofOf(proofKey, bound, JsonText("jti-0123456789abcdef"), Now() - 200)));
        Assert.Equal(TimeSpan.FromSeconds(360), shared.Lifetimes.Single());
        shared.Fails = true;
        Assert.False(await Accepted(long5, bound, ProofOf(proofKey, bound, JsonText("jti-1123456789abcdef"), Now())));
    }

    [Fact]
    public async Task The401ChallengeNamesTheResourceMetadataWhenTheOptionIsSet()
    {
        const string metadata = "https://api.acme.com/.well-known/oauth-protected-resource";
        await using var app = App(o => o.ResourceMetadataUrl = metadata);
        using var none = await app.GetAsync("/orders");
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.Equal($"Bearer realm=\"LumoAuth\", resource_metadata=\"{metadata}\"", none.Headers.WwwAuthenticate.ToString());
        using var bad = await SendAsync(app, "not-a-token", "Bearer", null);
        Assert.Equal($"Bearer realm=\"LumoAuth\", error=\"invalid_token\", resource_metadata=\"{metadata}\"", bad.Headers.WwwAuthenticate.ToString());
        // A 403 is not a challenge to sign in, and it stays as it is.
        await using var scoped = App(o => { o.ResourceMetadataUrl = metadata; o.RequiredScopes = new[] { "orders:write" }; });
        var token = Sign(new { iss = Issuer, aud = "https://api.acme.com", sub = "u1", scope = "orders:read", iat = Now(), exp = Now() + 600 });
        using var forbidden = await SendAsync(scoped, token, "Bearer", null);
        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);
        Assert.DoesNotContain("resource_metadata", forbidden.Headers.WwwAuthenticate.ToString());

        // Without the option the challenge is as before.
        await using var plain = App();
        using var unset = await plain.GetAsync("/orders");
        Assert.Equal("Bearer realm=\"LumoAuth\"", unset.Headers.WwwAuthenticate.ToString());

        // A value that is not an absolute http(s) URL stops the application, and a quote cannot end the parameter early.
        foreach (var wrong in new[] { "/.well-known/oauth-protected-resource", "ftp://api.acme.com/x", "api.acme.com" })
        {
            var refused = await Record.ExceptionAsync(async () =>
            {
                await using var broken = App(o => o.ResourceMetadataUrl = wrong);
                using var _ = await broken.GetAsync("/orders");
            });
            Assert.IsType<LumoAuthConfigException>(refused);
        }
        Assert.DoesNotContain("\"", LumoAuthBearerOptions.MetadataUrl("https://api.acme.com/a\"b, error=\"x")!);
    }

    internal sealed class ListLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Messages { get; } = new();

        public ILogger CreateLogger(string categoryName) => new ListLogger(Messages);

        public void Dispose()
        {
        }

        private sealed class ListLogger(ConcurrentQueue<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => messages.Enqueue(formatter(state, exception) + (exception is null ? "" : " " + exception));
        }
    }
}
